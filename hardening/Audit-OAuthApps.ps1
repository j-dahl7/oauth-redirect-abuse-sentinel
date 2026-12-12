#Requires -Version 7.6
<#
.SYNOPSIS
    Reviews local app registrations and tenant service principals for permission and redirect-URI findings.

.DESCRIPTION
    Enumerates app registrations and service principals via Microsoft Graph to identify:
    - Apps with high-privilege delegated permissions
    - Granted application permissions, resolved through the resource service principal's appRoles
    - Apps with suspicious redirect URIs (non-HTTPS, free hosting, URL shorteners)
    - Apps with user-granted consent (vs admin-granted)
    - Multi-tenant apps registered in the tenant

.PARAMETER TenantId
    Azure AD tenant ID. If not specified, uses the current az login context.

.PARAMETER OutputPath
    Path to save the audit report CSV. Default: ./oauth-audit-report.csv

.EXAMPLE
    ./Audit-OAuthApps.ps1
    Runs the bounded read-only audit using the current login context.

.EXAMPLE
    ./Audit-OAuthApps.ps1 -OutputPath "./reports/oauth-audit.csv"
    Saves the report to a custom location.
#>

[CmdletBinding()]
param(
    [Parameter()]
    [string]$TenantId,

    [Parameter()]
    [string]$OutputPath = './oauth-audit-report.csv'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
. (Join-Path $PSScriptRoot '../scripts/Invoke-AzChecked.ps1')
. (Join-Path $PSScriptRoot '../scripts/Private-Report.ps1')

# Strict mode keeps required fields mandatory. Optional Graph fields can be
# omitted, including the final page's continuation and an app's platform data.
function Get-AuditField {
    param($Row, [string]$Name)
    if ($null -eq $Row) { return $null }
    $property = $Row.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return ,$property.Value
}

$script:RemainingDelaySeconds = 120
function Get-ThrottleDelay {
    param($RetryAfter, [int]$Attempt)
    if ($Attempt -ge 3) { throw 'Graph retry limit reached. Retry the complete audit later.' }
    if ($null -eq $RetryAfter) { return [int][Math]::Pow(2, $Attempt + 1) }
    # Graph specifies seconds. Never retry earlier than the service requested.
    $seconds = 0
    if ($RetryAfter -is [array] -or [string]$RetryAfter -notmatch '^[0-9]+$' -or
        -not [int]::TryParse([string]$RetryAfter, [ref]$seconds) -or $seconds -gt 30) {
        throw 'Graph supplied an invalid or excessive Retry-After. Retry the complete audit later.'
    }
    return [Math]::Max(1, $seconds)
}

function Wait-AuditRetry {
    param([int]$Seconds)
    if ($Seconds -gt $script:RemainingDelaySeconds) { throw 'Graph audit retry budget exhausted.' }
    $script:RemainingDelaySeconds -= $Seconds
    Start-Sleep -Seconds $Seconds
}

# Only call with a collection GET or the GET-only batch built below.
function Invoke-AuditRead {
    param([Parameter(Mandatory)][scriptblock]$Read)
    for ($attempt = 0; ; $attempt++) {
        try { $text = (& $Read) -join "`n" }
        catch {
            if ($_.Exception.Data['AzureCliRetryable'] -ne $true -or $_.Exception.Data['AzureCliThrottled'] -ne $true) { throw }
            Wait-AuditRetry (Get-ThrottleDelay $_.Exception.Data['RetryAfter'] $attempt)
            continue
        }
        try { $page = $text | ConvertFrom-Json -NoEnumerate -DateKind String -ErrorAction Stop }
        catch { throw 'Invalid JSON from Microsoft Graph. No audit report was written.' }
        if ($page -isnot [pscustomobject]) { throw 'Graph did not return a single collection envelope.' }
        return $page
    }
}

function Get-GraphCollection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Uri
    )

    $items = [System.Collections.Generic.List[object]]::new()
    $initialPath = ([Uri]$Uri).AbsolutePath
    $nextLink = $Uri
    $seenLinks = [System.Collections.Generic.HashSet[string]]::new()

    while ($nextLink) {
        if ($seenLinks.Count -ge 10000 -or -not $seenLinks.Add($nextLink)) {
            throw "Microsoft Graph returned a pagination cycle for '$Uri'"
        }

        $parsedNextLink = $null
        if (
            -not [Uri]::TryCreate($nextLink, [UriKind]::Absolute, [ref]$parsedNextLink) -or
            $parsedNextLink.Scheme -ne 'https' -or
            $parsedNextLink.Host -ne 'graph.microsoft.com' -or
            $parsedNextLink.UserInfo -or
            (-not $parsedNextLink.IsDefaultPort -and $parsedNextLink.Port -ne 443) -or
            $parsedNextLink.Fragment -or $parsedNextLink.AbsolutePath -cne $initialPath
        ) {
            throw "Microsoft Graph returned an unsafe pagination URL; refusing to forward credentials"
        }

        $response = Invoke-AuditRead { Invoke-AzChecked rest --method GET --url $nextLink }
        if (-not $response -or $response.value -isnot [array]) {
            throw 'Microsoft Graph returned an invalid collection response.'
        }
        $nextLink = Get-AuditField $response '@odata.nextLink'
        if ($null -ne $nextLink -and ($nextLink -isnot [string] -or [string]::IsNullOrWhiteSpace($nextLink))) {
            throw 'Microsoft Graph returned an invalid pagination link'
        }

        foreach ($item in $response.value) { $items.Add($item) }
    }

    return $items
}

$account = Invoke-AzChecked account show --output json | ConvertFrom-Json
if (-not $account) {
    throw "Azure CLI is not authenticated. Run 'az login' first."
}
if ($TenantId -and $account.tenantId -ne $TenantId) {
    throw "Current Azure CLI tenant '$($account.tenantId)' does not match requested tenant '$TenantId'."
}

Write-Host "`n=== OAuth Application Security Audit ===" -ForegroundColor Cyan
Write-Host "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Write-Host ""

# High-privilege scopes that warrant investigation
$HighPrivilegeScopes = @(
    'Mail.Read', 'Mail.ReadWrite', 'Mail.Send',
    'Files.ReadWrite.All', 'Files.Read.All',
    'User.ReadWrite.All', 'User.Read.All',
    'Directory.ReadWrite.All', 'Directory.Read.All',
    'Sites.ReadWrite.All', 'MailboxSettings.ReadWrite',
    'Contacts.ReadWrite', 'People.Read.All',
    'RoleManagement.ReadWrite.Directory',
    'Application.ReadWrite.All',
    'AppRoleAssignment.ReadWrite.All',
    'Policy.ReadWrite.ConditionalAccess'
)

# Suspicious redirect URI patterns
$SuspiciousPatterns = @(
    'ngrok.io', 'ngrok-free.app', 'ngrok-free.dev', 'ngrok.app', 'ngrok.dev', 'ngrok.pizza', 'workers.dev', 'pages.dev',
    'herokuapp.com', 'netlify.app', 'vercel.app',
    'github.io', 'gitlab.io', 'surge.sh', 'glitch.me', 'replit.dev',
    'powerappsportals.com',
    'trycloudflare.com', 'serveo.net', 'localtunnel.me', 'loca.lt',
    'bit.ly', 'tinyurl.com', 't.co', 'rebrand.ly',
    'webhook.site', 'requestbin.com', 'pipedream.com'
)

# --- Fetch App Registrations ---
Write-Host "[1/6] Fetching app registrations..." -ForegroundColor Yellow
$appList = @(Get-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/applications?$top=999&$select=id,appId,displayName,web,spa,publicClient,signInAudience,createdDateTime')
Write-Host "  Found $($appList.Count) app registrations"

# --- Fetch OAuth2 Permission Grants (delegated permissions) ---
Write-Host "[2/6] Fetching delegated permission grants..." -ForegroundColor Yellow
$grantList = @(Get-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/oauth2PermissionGrants')
Write-Host "  Found $($grantList.Count) permission grants"

# --- Fetch Service Principals ---
Write-Host "[3/6] Fetching service principals..." -ForegroundColor Yellow
$spList = @(Get-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/servicePrincipals?$top=100&$select=id,appId,displayName,appOwnerOrganizationId,servicePrincipalType,replyUrls,appRoles,signInAudience')
Write-Host "  Found $($spList.Count) service principals"

$spByAppId = @{}
$spById = @{}
foreach ($sp in $spList) {
    if (-not $sp.id -or -not [guid]::TryParse($sp.id, [ref]([guid]::Empty))) {
        throw 'Microsoft Graph returned a service principal without a valid object ID'
    }
    if ($spById.ContainsKey($sp.id)) { throw 'Duplicate service principal ID. Refusing an ambiguous inventory.' }
    $spById[$sp.id] = $sp
    if ($sp.appId) { $spByAppId[$sp.appId] = $sp }
}
$grantsByClientId = @{}
foreach ($grant in $grantList) {
    if (-not $grant.clientId -or -not $spById.ContainsKey($grant.clientId)) {
        throw 'A delegated grant client was absent from the service-principal inventory. Rerun after directory replication; refusing a partial report.'
    }
    if (-not $grantsByClientId.ContainsKey($grant.clientId)) {
        $grantsByClientId[$grant.clientId] = [System.Collections.Generic.List[object]]::new()
    }
    $grantsByClientId[$grant.clientId].Add($grant)
}

# Read every client relationship, not appRoleAssignedTo (which lists inbound grants).
# The batch envelope is POST, but every subrequest is GET. Responses can arrive
# out of order; require exactly one successful response per requested ID.
# Each collection keeps its own guarded nextLink and full pagination history.
Write-Host "[4/6] Fetching granted application permissions..." -ForegroundColor Yellow
$assignmentsBySpId = @{}
$pending = [System.Collections.Generic.Queue[object]]::new()
$visitedAssignmentLinks = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($sp in $spList) {
    $uri = 'https://graph.microsoft.com/v1.0/servicePrincipals/{0}/appRoleAssignments' -f $sp.id
    $assignmentsBySpId[$sp.id] = [System.Collections.Generic.List[object]]::new()
    $pending.Enqueue(@{ SpId = $sp.id; Uri = $uri; Page = 1 })
}
while ($pending.Count -gt 0) {
    $requests = [System.Collections.Generic.List[object]]::new()
    $byRequestId = @{}
    while ($pending.Count -gt 0 -and $requests.Count -lt 20) {
        $entry = $pending.Dequeue()
        $parsed = $null
        $expectedPath = '/v1.0/servicePrincipals/{0}/appRoleAssignments' -f $entry.SpId
        if ($entry.Page -gt 10000 -or -not $visitedAssignmentLinks.Add($entry.Uri) -or
            -not [Uri]::TryCreate($entry.Uri, [UriKind]::Absolute, [ref]$parsed) -or
            $parsed.Scheme -ne 'https' -or $parsed.Host -ne 'graph.microsoft.com' -or
            $parsed.Port -ne 443 -or $parsed.UserInfo -or $parsed.Fragment -or
            $parsed.AbsolutePath -cne $expectedPath) {
            throw 'Microsoft Graph returned an unsafe, cyclic, or excessive app-role pagination link.'
        }
        $requestId = [string]($requests.Count + 1)
        $byRequestId[$requestId] = $entry
        $requests.Add(@{ id = $requestId; method = 'GET'; url = $parsed.PathAndQuery.Substring('/v1.0'.Length) })
    }
    $batchAttempt = 0
    while ($requests.Count) {
        $batchPath = Join-Path ([IO.Path]::GetTempPath()) ("oauth-read-batch-$([guid]::NewGuid().ToString('N')).json")
        try {
            Write-OwnerOnlyReport -Path $batchPath -Content (@{ requests = @($requests) } | ConvertTo-Json -Depth 8)
            $batch = Invoke-AuditRead {
                Invoke-AzChecked rest --method POST --url 'https://graph.microsoft.com/v1.0/$batch' `
                    --headers 'Content-Type=application/json' --body "@$batchPath"
            }
        } finally {
            Remove-Item -LiteralPath $batchPath -Force -ErrorAction SilentlyContinue
        }
        if ($batch.responses -isnot [array] -or $batch.responses.Count -ne $requests.Count) {
            throw 'Microsoft Graph returned an incomplete batch response. No partial report was written.'
        }
        $responseIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $retryIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $delay = 0
        foreach ($response in $batch.responses) {
            $responseId = $response.id
            if ($responseId -isnot [string] -or -not $byRequestId.ContainsKey($responseId) -or
                -not $responseIds.Add($responseId) -or ($response.status -isnot [long] -and $response.status -isnot [int])) {
                throw 'Microsoft Graph returned an invalid batch response ID or status.'
            }
            if ($response.status -eq 429) {
                $headers = Get-AuditField $response 'headers'
                if ($null -ne $headers -and $headers -isnot [pscustomobject]) { throw 'Malformed batch headers.' }
                $seconds = Get-ThrottleDelay (Get-AuditField $headers 'Retry-After') $batchAttempt
                $delay = [Math]::Max($delay, $seconds)
                [void]$retryIds.Add($responseId)
                continue
            }
            if ($response.status -ne 200 -or $response.body.value -isnot [array]) {
                throw 'Microsoft Graph returned a failed or malformed batch item. No partial report was written.'
            }
            $entry = $byRequestId[$responseId]
            $byRequestId.Remove($responseId)
            foreach ($assignment in $response.body.value) {
                if ($assignment.principalId -ne $entry.SpId -or -not $assignment.resourceId -or -not $assignment.appRoleId) {
                    throw 'Microsoft Graph returned an invalid client app-role assignment. No partial report was written.'
                }
                $assignmentsBySpId[$entry.SpId].Add($assignment)
            }
            $link = Get-AuditField $response.body '@odata.nextLink'
            if ($null -ne $link -and ($link -isnot [string] -or [string]::IsNullOrWhiteSpace($link))) {
                throw 'Microsoft Graph returned an invalid app-role nextLink.'
            }
            if ($link) { $pending.Enqueue(@{ SpId = $entry.SpId; Uri = $link; Page = $entry.Page + 1 }) }
        }
        if (-not $retryIds.Count) { break }
        # Retry only the throttled subrequests, preserving their original IDs.
        $requests = @($requests | Where-Object { $retryIds.Contains($_.id) })
        Wait-AuditRetry $delay
        $batchAttempt++
    }
}

# Include registrations without a tenant SP, and SPs without a local registration
# (for example third-party enterprise apps and managed identities).
$subjects = @()
$includedSpIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($app in $appList) {
    $sp = if ($app.appId) { $spByAppId[$app.appId] } else { $null }
    if ($sp) { [void]$includedSpIds.Add($sp.id) }
    $subjects += [pscustomobject]@{ App = $app; Sp = $sp }
}
foreach ($sp in $spList) {
    if (-not $includedSpIds.Contains($sp.id)) {
        $subjects += [pscustomobject]@{ App = $null; Sp = $sp }
    }
}

# --- Analyze ---
Write-Host "[5/6] Analyzing..." -ForegroundColor Yellow
$findings = @()

foreach ($subject in $subjects) {
    $app = $subject.App
    $sp = $subject.Sp
    $identity = if ($app) { $app } else { $sp }
    $risks = @()
    $redirectUris = @()

    # Collect all redirect URIs
    foreach ($platform in 'web','spa','publicClient') {
        $urls = Get-AuditField (Get-AuditField $app $platform) 'redirectUris'
        if ($urls) { $redirectUris += $urls }
    }
    $replyUrls = Get-AuditField $sp 'replyUrls'
    if ($replyUrls) { $redirectUris += $replyUrls }
    $redirectUris = @($redirectUris | Select-Object -Unique)

    # Check for suspicious redirect URIs
    $suspiciousUris = @()
    foreach ($uri in $redirectUris) {
        $parsedUri = $null
        $validUri = [Uri]::TryCreate($uri, [UriKind]::Absolute, [ref]$parsedUri)
        # Only exact parsed loopback hosts are exempt, never path/query substrings.
        if ($validUri -and $parsedUri.Scheme -eq 'http' -and $parsedUri.Host.ToLowerInvariant() -notin @('localhost', '127.0.0.1', '[::1]')) {
            $suspiciousUris += $uri
            $risks += 'NON_HTTPS_REDIRECT'
        }
        # Known suspicious domains. Match the parsed host, not a substring of the
        # whole URI. A bare substring test flags any host that merely contains a
        # pattern - 't.co' matches 'tenant.contoso.com' and 'github.io' matches
        # 'mygithub.iolabs.com' - which buries real findings in false positives.
        $uriHost = $null
        try { $uriHost = ([System.Uri]$uri).Host } catch { $uriHost = $null }
        if ($uriHost) {
            $uriHost = $uriHost.TrimEnd('.').ToLowerInvariant()
            foreach ($pattern in $SuspiciousPatterns) {
                $needle = $pattern.ToLowerInvariant()
                # Exact host, or a subdomain of it.
                if ($uriHost -eq $needle -or $uriHost.EndsWith(".$needle")) {
                    $suspiciousUris += $uri
                    $risks += "SUSPICIOUS_DOMAIN:$pattern"
                    break
                }
            }
        }
    }

    # Check delegated permissions for this app
    $servicePrincipalId = Get-AuditField $sp 'id'
    $appGrants = if ($servicePrincipalId -and $grantsByClientId.ContainsKey($servicePrincipalId)) {
        @($grantsByClientId[$servicePrincipalId])
    } else {
        @()
    }
    $highPrivPerms = @()
    foreach ($grant in $appGrants) {
        $scopes = $grant.scope -split ' '
        foreach ($scope in $scopes) {
            if ($scope -in $HighPrivilegeScopes) {
                $highPrivPerms += $scope
                if ($grant.consentType -eq 'Principal') {
                    $risks += "USER_CONSENTED_HIGH_PRIV:$scope"
                } elseif ($grant.consentType -eq 'AllPrincipals') {
                    $risks += "ADMIN_CONSENTED_HIGH_PRIV:$scope"
                } else {
                    $risks += "UNKNOWN_CONSENT_HIGH_PRIV:$scope"
                }
            }
        }
    }

    # Every granted application permission is a review candidate, including
    # custom API roles. Known names are heuristics, not an effective-access proof.
    $applicationPermissions = @()
    if ($servicePrincipalId) {
        foreach ($assignment in $assignmentsBySpId[$servicePrincipalId]) {
            $resource = $spById[$assignment.resourceId]
            $role = @((Get-AuditField $resource 'appRoles') | Where-Object { $_ -and $_.id -eq $assignment.appRoleId })
            $roleValue = if ($assignment.appRoleId -eq '00000000-0000-0000-0000-000000000000') {
                'DEFAULT_ACCESS'
            } elseif ($role.Count -eq 1 -and (Get-AuditField $role[0] 'value')) {
                $role[0].value
            } else {
                'UNRESOLVED'
            }
            $applicationPermissions += "$($assignment.resourceId)/$($assignment.appRoleId):$roleValue"
            if ($roleValue -eq 'UNRESOLVED') {
                $risks += 'UNRESOLVED_APPLICATION_PERMISSION'
            } elseif ($roleValue -in $HighPrivilegeScopes) {
                $risks += "HIGH_PRIV_APPLICATION_PERMISSION:$roleValue"
            } else {
                $risks += 'APPLICATION_PERMISSION_REVIEW'
            }
        }
    }

    # Check if multi-tenant
    $audience = Get-AuditField $identity 'signInAudience'
    if ($audience -in @('AzureADMultipleOrgs', 'AzureADandPersonalMicrosoftAccount', 'PersonalMicrosoftAccount')) {
        $risks += "MULTI_TENANT:$audience"
    }

    # Build finding
    if ($risks.Count -gt 0) {
        $uniqueFlags = @($risks | Sort-Object -Unique)
        $findings += [PSCustomObject]@{
            AppName           = $identity.displayName
            AppId             = $identity.appId
            ObjectId          = $identity.id
            ObjectType        = if ($app) { 'ApplicationRegistration' } else { 'ServicePrincipal' }
            ServicePrincipalId = $servicePrincipalId
            ServicePrincipalType = Get-AuditField $sp 'servicePrincipalType'
            LocalRegistrationPresent = [bool]$app
            AppOwnerOrganizationId = Get-AuditField $sp 'appOwnerOrganizationId'
            CreatedDate       = Get-AuditField $app 'createdDateTime'
            SignInAudience    = $audience
            RedirectUriCount  = $redirectUris.Count
            SuspiciousUris    = ($suspiciousUris -join '; ')
            HighPrivilegePerms = ($highPrivPerms | Select-Object -Unique) -join '; '
            DelegatedPermissions = ($appGrants | ForEach-Object { "$($_.resourceId):$($_.scope) [$($_.consentType)]" }) -join '; '
            ApplicationPermissions = ($applicationPermissions | Select-Object -Unique) -join '; '
            RiskFlags         = $uniqueFlags -join '; '
            RiskScore         = $uniqueFlags.Count
            RiskHitCount      = $risks.Count
        }
    }
}

# --- Report ---
Write-Host "[6/6] Generating report..." -ForegroundColor Yellow
Write-Host ""

$outputDirectory = Split-Path -Parent $OutputPath
if ($outputDirectory -and -not (Test-Path -LiteralPath $outputDirectory)) {
    New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
}
if ($findings.Count -eq 0) {
    $header = '"AppName","AppId","ObjectId","ObjectType","ServicePrincipalId","ServicePrincipalType","LocalRegistrationPresent","AppOwnerOrganizationId","CreatedDate","SignInAudience","RedirectUriCount","SuspiciousUris","HighPrivilegePerms","DelegatedPermissions","ApplicationPermissions","RiskFlags","RiskScore","RiskHitCount"'
    Write-OwnerOnlyReport -Content ($header + [Environment]::NewLine) -Path $OutputPath
    Write-Host "No findings matched the documented audit checks. A new header-only CSV was written to $OutputPath. This is not a complete effective-access or safety assessment." -ForegroundColor Green
} else {
    $findings = @($findings | Sort-Object -Property RiskScore -Descending -Stable)
    # Quoting CSV does not stop spreadsheet formula interpretation. Neutralize
    # untrusted text only in the export; retain original values for analysis.
    $csvFindings = foreach ($finding in $findings) {
        $row = [ordered]@{}
        foreach ($property in $finding.PSObject.Properties) {
            $value = $property.Value
            if ($value -is [string] -and ($value -match '^\s*[=+@-]' -or $value -match '^[\t\r\n]')) {
                $value = "'$value"
            }
            $row[$property.Name] = $value
        }
        [pscustomobject]$row
    }
    $csvText = @($csvFindings | ConvertTo-Csv -NoTypeInformation) -join [Environment]::NewLine
    Write-OwnerOnlyReport -Content ($csvText + [Environment]::NewLine) -Path $OutputPath
    Write-Host "=== FINDINGS SUMMARY ===" -ForegroundColor Red
    Write-Host "Applications/service principals requiring review: $($findings.Count)" -ForegroundColor Red
    Write-Host ""

    # Summary table
    $findings | Select-Object AppName, RiskScore, @{N='TopRisk';E={($_.RiskFlags -split '; ')[0]}} |
        Format-Table -AutoSize

    Write-Host ""
    Write-Host "Full report saved to: $OutputPath" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "Top risk categories:" -ForegroundColor Yellow

    $allRisks = $findings.RiskFlags -split '; ' | Where-Object { $_ }
    $allRisks | Group-Object | Sort-Object Count -Descending | Select-Object Count, Name |
        Format-Table -AutoSize
}

Write-Host "`nAudit complete." -ForegroundColor Green
