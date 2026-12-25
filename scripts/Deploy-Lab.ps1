#Requires -Version 7.6

<#
.SYNOPSIS
    Deploys the OAuth Redirect Abuse Detection Lab.

.DESCRIPTION
    Deploys detection and hardening resources to an existing Microsoft Sentinel workspace:
    1. Sentinel analytics rules (4 scheduled rules for OAuth abuse detection),
       created disabled unless -EnableRules is supplied
    2. Five KQL hunting queries included in the repository for manual use
    3. Sentinel workbook (OAuth Security Dashboard)
    4. Optional OAuth hardening policies (user consent restrictions, CA policy)
    5. Runs the OAuth app audit

.PARAMETER ResourceGroup
    Resource group containing the Sentinel workspace.

.PARAMETER WorkspaceName
    Name of the Log Analytics workspace with Sentinel enabled.

.PARAMETER EnableRules
    Create or update the four analytics rules enabled. Without this switch the
    rules are created or updated disabled, so they do not run, raise alerts, or
    create incidents until an operator has reviewed the queries. A later run
    without this switch sets the lab's rules back to disabled. Not valid with
    -Destroy. Alias: -EnableSentinelRules.

.PARAMETER ApplyHardening
    Apply tenant-level OAuth hardening policies. Omitted by default so the lab deploys detection-only.

.PARAMETER ExcludedUserIds
    Entra user object IDs, such as emergency-access accounts, to exclude from the report-only Conditional Access policy.

.PARAMETER ConfirmTenantId
    Exact Entra tenant GUID expected from the active Azure CLI account. Required when ApplyHardening performs writes.

.PARAMETER HardeningManifestPath
    Owner-only local manifest used to prove CA ownership and restore the exact captured consent policy.

.PARAMETER SkipHardening
    Deprecated compatibility switch. If present, tenant hardening is skipped even when ApplyHardening is present.

.PARAMETER SkipAudit
    Skip running the OAuth app audit.

.PARAMETER Destroy
    Remove only the Sentinel analytics rules and workbook owned by this lab. The operation
    fails closed if a deterministic resource ID or ownership marker does not match.

.PARAMETER WhatIf
    Preview all changes without deploying.

.EXAMPLE
    ./Deploy-Lab.ps1 -ResourceGroup "rg-sentinel-lab" -WorkspaceName "law-sentinel-lab"
    Deploy the detection rules disabled, plus the workbook and audit, to an existing Sentinel workspace.

.EXAMPLE
    ./Deploy-Lab.ps1 -ResourceGroup "rg-sentinel-lab" -WorkspaceName "law-sentinel-lab" -EnableRules -SkipAudit
    After reviewing the queries, redeploy with the four analytics rules enabled.

.EXAMPLE
    ./Deploy-Lab.ps1 -ResourceGroup "rg-sentinel-lab" -WorkspaceName "law-sentinel-lab" -ApplyHardening -ConfirmTenantId "<tenant-guid>" -ExcludedUserIds @("<break-glass-object-guid>")
    Deploy detection content and apply tenant hardening policies.

.EXAMPLE
    ./Deploy-Lab.ps1 -ResourceGroup "rg-sentinel-lab" -WorkspaceName "law-sentinel-lab" -Destroy -WhatIf
    Preview removal of this lab's owned Sentinel resources.
#>

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)]
    [string]$ResourceGroup,

    [Parameter(Mandatory)]
    [string]$WorkspaceName,

    [Parameter()]
    [Alias('EnableSentinelRules')]
    [switch]$EnableRules,

    [Parameter()]
    [switch]$ApplyHardening,

    [Parameter()]
    [string[]]$ExcludedUserIds = @(),

    [Parameter()]
    [string]$ConfirmTenantId,

    [Parameter()]
    [string]$HardeningManifestPath,

    [Parameter()]
    [switch]$SkipHardening,

    [Parameter()]
    [switch]$SkipAudit,

    [Parameter()]
    [switch]$Destroy
)

$ErrorActionPreference = 'Stop'
$confirmed = [Collections.Generic.List[string]]::new()
$declined = [Collections.Generic.List[string]]::new()
function Assert-CompleteSentinelChanges {
    param([string]$Operation)
    if ($WhatIfPreference) { return }
    Write-Host "$Operation confirmed ($($confirmed.Count)) $($confirmed -join ', ')"
    if ($declined.Count) {
        $effect = if ($Operation -eq 'Cleanup') { 'still present' } else { 'unchanged' }
        throw "Partial $Operation. Skipped ($($declined.Count)), $effect - $($declined -join ', '). Inspect these resources before rerunning."
    }
}

$PSNativeCommandUseErrorActionPreference = $true
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$LabRoot = Split-Path -Parent $ScriptDir
. (Join-Path $ScriptDir 'Invoke-AzChecked.ps1')
$LabOwnerMarker = 'nine-lives-zero-trust:oauth-redirect-abuse-sentinel'
$LabWorkbookTitle = 'OAuth Security Dashboard'
if ([string]::IsNullOrWhiteSpace($HardeningManifestPath)) {
    $HardeningManifestPath = Join-Path $LabRoot '.oauth-hardening-manifest.json'
}
if ($Destroy -and $EnableRules) {
    throw '-EnableRules applies only to deployment and cannot be combined with -Destroy.'
}
# Safe default: the analytics rules are created or updated disabled. They run,
# raise alerts, and create incidents only after an explicit -EnableRules.
$RulesEnabled = [bool]$EnableRules
$ruleStateWord = if ($RulesEnabled) { 'enabled' } else { 'disabled' }

function Get-LabResourceGuid {
    param(
        [Parameter(Mandatory)]
        [string]$ResourceKey
    )

    $seed = "$workspaceId|$LabOwnerMarker|$ResourceKey"
    $hash = [System.Security.Cryptography.SHA256]::HashData(
        [System.Text.Encoding]::UTF8.GetBytes($seed)
    )
    return [guid]::new([byte[]]$hash[0..15]).ToString()
}

function Get-AllLabAlertRules {
    param([Parameter(Mandatory)][string]$WorkspaceId)

    # Read the entire collection before treating an ID or name as absent.
    # Continuations may change the query, never the ARM origin or workspace.
    $origin = $null
    $originUrl = Invoke-AzChecked cloud show --query endpoints.resourceManager --output tsv
    if (-not [uri]::TryCreate($originUrl, [System.UriKind]::Absolute, [ref]$origin) -or
        $origin.Scheme -ne 'https' -or $origin.Port -ne 443 -or
        $origin.UserInfo -or $origin.Query -or $origin.Fragment -or $origin.AbsolutePath -ne '/') {
        throw 'Alert-rule pagination requires a valid HTTPS resource-manager origin from the active Azure cloud.'
    }
    $initial = [uri]::new($origin, "$WorkspaceId/providers/Microsoft.SecurityInsights/alertRules?api-version=2024-03-01")
    $nextUrl = $initial.AbsoluteUri
    $visited = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $resourceIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $rules = [System.Collections.Generic.List[object]]::new()
    $pageCount = 0

    while ($nextUrl) {
        $pageCount++
        if ($pageCount -gt 100) {
            throw 'Alert-rule pagination exceeded 100 pages; refusing an incomplete inventory.'
        }
        $pageUri = $null
        if (-not [uri]::TryCreate($initial, $nextUrl, [ref]$pageUri) -or
            $pageUri.Scheme -ne 'https' -or $pageUri.Host -ne $origin.Host -or
            $pageUri.Port -ne 443 -or $pageUri.UserInfo -or $pageUri.Fragment -or
            $pageUri.AbsolutePath -ine $initial.AbsolutePath) {
            throw 'Alert-rule pagination left the trusted ARM collection; refusing the continuation.'
        }
        if (-not $visited.Add($pageUri.AbsoluteUri)) {
            throw 'Alert-rule pagination repeated a page; refusing an incomplete inventory.'
        }

        $page = Invoke-AzChecked rest --method GET --url $pageUri.AbsoluteUri 2>$null | ConvertFrom-Json
        if (-not $page -or $page.value -isnot [array]) {
            throw 'Alert-rule pagination returned an invalid value array; refusing an incomplete inventory.'
        }
        foreach ($rule in $page.value) {
            if (-not $rule -or $rule.name -isnot [string] -or
                [string]::IsNullOrWhiteSpace($rule.name) -or -not $resourceIds.Add($rule.name)) {
                throw 'Alert-rule pagination returned a missing or duplicate resource ID; refusing an ambiguous inventory.'
            }
            $rules.Add($rule)
        }
        if ($null -ne $page.nextLink -and $page.nextLink -isnot [string]) {
            throw 'Alert-rule pagination returned an invalid nextLink; refusing the continuation.'
        }
        $nextUrl = $page.nextLink
    }

    return $rules.ToArray()
}

Write-Host "`n=== OAuth Redirect Abuse Detection Lab ===" -ForegroundColor Cyan
Write-Host "Resource Group: $ResourceGroup"
Write-Host "Workspace:      $WorkspaceName"
if (-not $Destroy) {
    Write-Host "Rule state:     $(if ($RulesEnabled) { 'ENABLED by -EnableRules' } else { 'DISABLED (safe default; add -EnableRules to enable)' })"
}
Write-Host ""

# Combined deployment must reject unsafe tenant inputs before Sentinel changes.
$combinedApply = $ApplyHardening -and -not $SkipHardening -and -not $Destroy
if ($combinedApply -and -not $WhatIfPreference) {
    $account = Invoke-AzChecked account show --output json | ConvertFrom-Json -NoEnumerate
    $parsed = [guid]::Empty
    if ($account.tenantId -isnot [string] -or $ConfirmTenantId -ine $account.tenantId -or
        -not [guid]::TryParseExact($ConfirmTenantId, 'D', [ref]$parsed) -or $parsed -eq [guid]::Empty) {
        throw 'Tenant confirmation failed before Sentinel deployment. Verify -ConfirmTenantId and the active account.'
    }
    if (-not $ExcludedUserIds.Count) { throw 'Specify reviewed emergency-access user IDs before deployment.' }
    foreach ($userId in $ExcludedUserIds) {
        if (-not [guid]::TryParseExact($userId, 'D', [ref]$parsed) -or $parsed -eq [guid]::Empty) {
            throw 'Invalid emergency-access exclusion before Sentinel deployment.'
        }
    }
}

# Verify prerequisites
Write-Host "[0/5] Verifying prerequisites..." -ForegroundColor Yellow
$workspace = Invoke-AzChecked monitor log-analytics workspace show `
    --resource-group $ResourceGroup `
    --workspace-name $WorkspaceName 2>$null | ConvertFrom-Json

if (-not $workspace) {
    Write-Error "Workspace '$WorkspaceName' not found in resource group '$ResourceGroup'"
}

$workspaceId = $workspace.id
if ($combinedApply -and -not $WhatIfPreference) {
    if ($account.id -isnot [string] -or ($workspaceId -split '/')[2] -ne $account.id) {
        throw 'Workspace subscription does not match the confirmed account.'
    }
    # Check the manifest and policy evidence too. The actual apply rechecks all inputs.
    & "$LabRoot/hardening/Set-OAuthHardening.ps1" -ConfirmTenantId $ConfirmTenantId -ExcludedUserIds $ExcludedUserIds -ManifestPath $HardeningManifestPath -WhatIf
}
$customerId = $workspace.customerId
Write-Host "  Workspace ID: $customerId" -ForegroundColor DarkGray

# Check Sentinel is enabled
$sentinel = Invoke-AzChecked rest --method GET `
    --url "$workspaceId/providers/Microsoft.SecurityInsights/onboardingStates?api-version=2024-03-01" `
    2>$null | ConvertFrom-Json

if (-not $sentinel.value) {
    Write-Error "Microsoft Sentinel is not enabled on workspace '$WorkspaceName'"
}
Write-Host "  Sentinel: Enabled" -ForegroundColor Green

# --- Step 1: Validate and Deploy Analytics Rules ---
Write-Host "`n[1/5] $(if ($Destroy) { 'Validating owned Sentinel resources...' } else { 'Deploying Sentinel analytics rules...' })" -ForegroundColor Yellow

$rules = @(
    @{
        displayName = "LAB - OAuth Consent After Risky Sign-in"
        queryPeriod = "P3D"
        description = "Detects OAuth consent where the user session shows phishing risk indicators. ConsentOutcome says whether the consent was granted or Entra stopped it as risky."
        severity    = "High"
        query       = @"
// Keep full correlation history. Hourly runs overlap by an hour.
// Microsoft Entra says TimeGenerated on a sign-in record might not match the time of the sign-in. Compare event times instead.
// Both tables go back three days because an offline risk detection can take up to 48 hours.
// ConsentOutcome is "granted", or "blocked" when Entra stopped the consent as risky. Other failed consents are left out.
let PhishingWindow = 15m;
let RiskySignIns = SigninLogs
    | where TimeGenerated > ago(3d)
    | extend SignInIngested = ingestion_time(), SignInUserId = tolower(UserId)
    | where isnotempty(SignInUserId)
    | where RiskLevelDuringSignIn in ("high", "medium")
        or RiskEventTypes_V2 has_any ("unfamiliarFeatures", "anonymizedIPAddress", "nationStateIP", "authenticatorPhishing", "anomalousToken", "investigationsThreatIntelligence", "maliciousIPAddress", "suspiciousBrowser")
    | project SignInTime = coalesce(CreatedDateTime, TimeGenerated), SignInIngested, SignInUserId, DirectoryId = tolower(tostring(AADTenantId)), UserPrincipalName, IPAddress, RiskLevelDuringSignIn, RiskEventTypes_V2, CorrelationId;
AuditLogs
| where TimeGenerated > ago(3d)
| where OperationName == "Consent to application"
| extend ConsentTime = coalesce(ActivityDateTime, TimeGenerated), ConsentIngested = ingestion_time(), ConsentUserId = tolower(tostring(InitiatedBy.user.id))
| where isnotempty(ConsentUserId)
| extend ConsentInitiatedBy = tostring(InitiatedBy.user.userPrincipalName)
| extend AppDisplayName = tostring(TargetResources[0].displayName)
| extend TargetObjectId = tolower(tostring(TargetResources[0].id)),
    TargetType = tolower(tostring(TargetResources[0].type)),
    DirectoryId = tolower(tostring(AADTenantId))
| where isnotempty(TargetObjectId) and isnotempty(DirectoryId)
| where TargetType in ("application", "serviceprincipal")
| extend ConsentPermissions = tostring(TargetResources[0].modifiedProperties)
| extend ConsentReason = strcat(ResultReason, " ", tostring(TargetResources[0].modifiedProperties))
| extend ConsentOutcome = case(
    Result =~ "success", "granted",
    Result =~ "failure" and (ConsentReason contains "UserConsentBlockedForRiskyApps" or ConsentReason contains "Risky application detected"), "blocked",
    "")
| where isnotempty(ConsentOutcome)
| join kind=inner (RiskySignIns) on `$left.ConsentUserId == `$right.SignInUserId, DirectoryId
| where ConsentTime between (SignInTime .. (SignInTime + PhishingWindow))
| where max_of(ConsentIngested, SignInIngested) > ago(2h)
| project EvidenceKey = hash_sha256(tostring(pack_array(DirectoryId, TargetType, TargetObjectId, ConsentUserId, Id, TimeGenerated))),
    TimeGenerated,
    SignInTime, ConsentTime,
    ConsentOutcome,
    ConsentUserId,
    UserPrincipalName = ConsentInitiatedBy,
    AppDisplayName,
    DirectoryId, TargetType, TargetObjectId,
    ConsentPermissions,
    RiskLevel = RiskLevelDuringSignIn,
    RiskEvents = RiskEventTypes_V2,
    SourceIP = IPAddress
"@
        tactics        = @("InitialAccess")
        techniques     = @("T1566")
        subTechniques  = @()
        entityMappings = @(
            @{ entityType = 'Account'; fieldMappings = @(@{ identifier = 'AadUserId'; columnName = 'ConsentUserId' }) },
            @{ entityType = 'IP'; fieldMappings = @(@{ identifier = 'Address'; columnName = 'SourceIP' }) }
        )
        customDetails  = @{ EvidenceKey = 'EvidenceKey'; ConsentOutcome = 'ConsentOutcome' }
    },
    @{
        displayName = "LAB - Suspicious OAuth Redirect URI Registered"
        description = "Detects app registrations with redirect URIs pointing to free hosting, URL shorteners, or non-HTTPS endpoints other than supported loopback development hosts."
        severity    = "Medium"
        query       = @"
// Match exact hosts or their subdomains after parsing each absolute redirect URI.
let SuspiciousHostRegex = @"^([a-z0-9-]+\.)*(ngrok\.io|ngrok-free\.app|ngrok-free\.dev|ngrok\.app|ngrok\.dev|ngrok\.pizza|trycloudflare\.com|serveo\.net|localtunnel\.me|loca\.lt|workers\.dev|pages\.dev|herokuapp\.com|netlify\.app|vercel\.app|github\.io|gitlab\.io|surge\.sh|glitch\.me|replit\.dev|powerappsportals\.com|webhook\.site|requestbin\.com|pipedream\.com|bit\.ly|tinyurl\.com|t\.co|rebrand\.ly)`$";
let ApprovedHttpLoopbackHosts = dynamic(["localhost", "127.0.0.1"]);
AuditLogs
| where TimeGenerated > ago(1d)
| where ingestion_time() > ago(2h)
| where OperationName in ("Add application", "Update application")
| where Result =~ "success"
| mv-expand ModifiedProperty = TargetResources[0].modifiedProperties
| where ModifiedProperty.displayName == "AppAddress"
| extend NewAddressItems = parse_json(tostring(ModifiedProperty.newValue)),
    OldAddressItems = parse_json(tostring(ModifiedProperty.oldValue))
| extend NewAddressItems = iff(isnull(NewAddressItems), dynamic([]), NewAddressItems),
    OldAddressItems = iff(isnull(OldAddressItems), dynamic([]), OldAddressItems)
// AppAddress normally stores objects such as {"Address":"https://..."};
// legacy/exported records can contain bare strings. Normalize both shapes.
| extend NewAddressItems = array_concat(NewAddressItems, dynamic([null]))
| mv-apply NewAddressItem = NewAddressItems on (
    extend CandidateNewUri = case(
        gettype(NewAddressItem) == "dictionary", tostring(NewAddressItem.Address),
        gettype(NewAddressItem) == "string", tostring(NewAddressItem),
        "")
    | summarize NewRedirectUris = make_set_if(CandidateNewUri, isnotempty(CandidateNewUri))
)
// Append a null sentinel so an empty oldValue still produces an empty set.
| extend OldAddressItems = array_concat(OldAddressItems, dynamic([null]))
| mv-apply OldAddressItem = OldAddressItems on (
    extend CandidateOldUri = case(
        gettype(OldAddressItem) == "dictionary", tostring(OldAddressItem.Address),
        gettype(OldAddressItem) == "string", tostring(OldAddressItem),
        "")
    | summarize OldRedirectUris = make_set_if(CandidateOldUri, isnotempty(CandidateOldUri))
)
| extend AddedRedirectUris = set_difference(NewRedirectUris, OldRedirectUris)
| mv-expand RedirectUri = AddedRedirectUris to typeof(string)
| extend ParsedRedirectUri = parse_url(RedirectUri)
| extend RedirectScheme = tolower(tostring(ParsedRedirectUri.Scheme)),
    RedirectHost = trim_end(@"\.", tolower(tostring(ParsedRedirectUri.Host)))
| extend InitiatedByUserId = tostring(InitiatedBy.user.id)
| extend InitiatedByUser = tostring(InitiatedBy.user.userPrincipalName)
| extend InitiatedByApp = tostring(InitiatedBy.app.displayName)
| extend AppName = tostring(TargetResources[0].displayName)
| extend AppObjectId = tostring(TargetResources[0].id)
| where RedirectHost matches regex SuspiciousHostRegex
    or (RedirectScheme == "http" and RedirectHost !in~ (ApprovedHttpLoopbackHosts))
| project EvidenceKey = hash_sha256(tostring(pack_array(AADTenantId, AppObjectId, Id, TimeGenerated, RedirectUri))),
    TimeGenerated,
    OperationName,
    AppName,
    AppObjectId,
    NewRedirectUris,
    OldRedirectUris,
    RedirectUri,
    RedirectHost,
    InitiatedByUserId,
    InitiatedByUser,
    InitiatedByApp
"@
        tactics        = @("Persistence")
        techniques     = @("T1098")
        subTechniques  = @()
        entityMappings = @(
            @{ entityType = 'Account'; fieldMappings = @(@{ identifier = 'AadUserId'; columnName = 'InitiatedByUserId' }) },
            @{ entityType = 'URL'; fieldMappings = @(@{ identifier = 'Url'; columnName = 'RedirectUri' }) }
        )
        customDetails  = @{ EvidenceKey = 'EvidenceKey' }
    },
    @{
        displayName        = "LAB - OAuth Error Cluster by Application"
        resourceKey        = "rule:LAB - OAuth Error-Based Redirect Pattern"
        legacyDisplayNames = @("LAB - OAuth Error-Based Redirect Pattern")
        description = "Groups repeated OAuth errors by application as a triage lead. Error codes alone do not prove a redirect; correlate with URI changes, consent, ownership, and risk telemetry."
        severity    = "Medium"
        query       = @"
// Immutable application IDs only - display names are attacker-controlled and
// Entra does not reserve first-party names, so an attacker can register a
// multi-tenant app called "Microsoft Teams" and be excluded by this rule's own
// allowlist while running the exact flow the rule exists to catch.
//
// Populate from your own tenant rather than from a published list:
//   SigninLogs
//   | where AppDisplayName in ("Microsoft Office", "Azure Portal", "Microsoft Teams", "Outlook Mobile")
//   | summarize SeenAs = make_set(AppDisplayName) by AppId
//
// Left empty deliberately. An unfilled allowlist suppresses nothing, so the rule
// is noisier rather than blind; a wrong GUID pasted in from memory would be worse.
let ApprovedAppIds = dynamic([
    // "00000000-0000-0000-0000-000000000000",  // Microsoft Office
    // "00000000-0000-0000-0000-000000000000",  // Azure Portal
    // "00000000-0000-0000-0000-000000000000",  // Microsoft Teams
    // "00000000-0000-0000-0000-000000000000"   // Outlook Mobile
]);
SigninLogs
| where TimeGenerated > ago(1d)
| extend SourceIngested = ingestion_time()
| where ResultType in (
    "65001",   // User or administrator has not consented; interaction is required
    "65004",   // User declined consent
    "70011",   // Invalid scope or other OAuth parameter issue
    "70000",   // Invalid grant; broad authentication-flow failure
    "700016",  // Application not found in tenant
    "7000218", // Request body must contain client_assertion or client_secret
    "AADSTS65001",
    "AADSTS65004",
    "AADSTS70011",
    "AADSTS700016"
)
| extend AppName = AppDisplayName
| extend AppIdUsed = AppId
| where isempty(AppIdUsed) or AppIdUsed !in~ (ApprovedAppIds)
| summarize
    LastIngested = max(SourceIngested),
    ErrorCount = count(),
    DistinctUsers = dcount(UserPrincipalName),
    Users = make_set(UserPrincipalName, 10),
    ErrorCodes = make_set(ResultType),
    IPs = make_set(IPAddress, 10)
    by AADTenantId, AppName, AppIdUsed, bin(TimeGenerated, 1h)
| where LastIngested > ago(2h)
| where ErrorCount > 3 or DistinctUsers > 2
| project EvidenceKey = hash_sha256(tostring(pack_array(AADTenantId, AppIdUsed, AppName, TimeGenerated))),
    TimeGenerated,
    AppName,
    AppIdUsed,
    ErrorCount,
    DistinctUsers,
    Users,
    ErrorCodes,
    IPs
"@
        tactics        = @()
        techniques     = @()
        subTechniques  = @()
        entityMappings = @()
        customDetails  = @{ EvidenceKey = 'EvidenceKey' }
    },
    @{
        displayName = "LAB - Bulk OAuth Consent to Single App"
        description = "Detects three distinct users consenting to one OAuth app in a fixed UTC hour bin; a triage signal requiring investigation. Users whose consent Entra stopped as risky count too. GrantedUsers and BlockedUsers count the two groups."
        severity    = "High"
        query       = @"
// A user whose consent Entra stopped as risky counts toward the threshold. Other failed consents are left out.
// GrantedUsers and BlockedUsers count the two groups. ConsentOutcome is "granted", "blocked" or "granted and blocked".
let ConsentUserThreshold = 3;
let TimeWindow = 1h;
AuditLogs
| where TimeGenerated > ago(1d)
| extend SourceIngested = ingestion_time()
| where OperationName == "Consent to application"
| extend ConsentUserId = tolower(tostring(InitiatedBy.user.id)),
    ConsentUser = tostring(InitiatedBy.user.userPrincipalName)
| where isnotempty(ConsentUserId)
| extend AppDisplayName = tostring(TargetResources[0].displayName)
| extend TargetObjectId = tolower(tostring(TargetResources[0].id)),
    TargetType = tolower(tostring(TargetResources[0].type)),
    DirectoryId = tolower(tostring(AADTenantId))
| where isnotempty(TargetObjectId) and isnotempty(DirectoryId)
| where TargetType in ("application", "serviceprincipal")
| extend ConsentReason = strcat(ResultReason, " ", tostring(TargetResources[0].modifiedProperties))
| extend ConsentOutcome = case(
    Result =~ "success", "granted",
    Result =~ "failure" and (ConsentReason contains "UserConsentBlockedForRiskyApps" or ConsentReason contains "Risky application detected"), "blocked",
    "")
| where isnotempty(ConsentOutcome)
| summarize
    LastIngested = max(SourceIngested),
    AppDisplayNames = make_set(AppDisplayName, 10),
    ConsentEventCount = count(),
    DistinctConsentUsers = dcount(ConsentUserId),
    GrantedUsers = dcountif(ConsentUserId, ConsentOutcome == "granted"),
    BlockedUsers = dcountif(ConsentUserId, ConsentOutcome == "blocked"),
    ConsentUserIds = make_set(ConsentUserId, 20),
    ConsentUsers = make_set(ConsentUser, 20),
    FirstConsent = min(TimeGenerated),
    LastConsent = max(TimeGenerated)
    by DirectoryId, TargetType, TargetObjectId, bin(TimeGenerated, TimeWindow)
| where LastIngested > ago(2h)
| where DistinctConsentUsers >= ConsentUserThreshold
| project EvidenceKey = hash_sha256(tostring(pack_array(DirectoryId, TargetType, TargetObjectId, TimeGenerated))),
    TimeGenerated,
    DirectoryId, TargetType, TargetObjectId,
    AppDisplayNames,
    ConsentOutcome = case(BlockedUsers == 0, "granted", GrantedUsers == 0, "blocked", "granted and blocked"),
    ConsentEventCount,
    DistinctConsentUsers,
    GrantedUsers,
    BlockedUsers,
    ConsentUserIds,
    ConsentUsers,
    ConsentWindow = LastConsent - FirstConsent
"@
        tactics        = @("InitialAccess")
        techniques     = @("T1566")
        subTechniques  = @()
        entityMappings = @()
        customDetails  = @{ EvidenceKey = 'EvidenceKey'; ConsentOutcome = 'ConsentOutcome' }
    }
)

$existingRules = @(Get-AllLabAlertRules -WorkspaceId $workspaceId)
$subscriptionId = ($workspaceId -split '/')[2]
$existingWorkbooks = @(
    Invoke-AzChecked resource list --subscription $subscriptionId `
        --resource-group $ResourceGroup `
        --resource-type Microsoft.Insights/workbooks `
        2>$null | ConvertFrom-Json
)

$ownedRuleMarker = "[Owner: $LabOwnerMarker]"
$ruleStates = foreach ($rule in $rules) {
    $resourceKey = if ($rule.resourceKey) { [string]$rule.resourceKey } else { "rule:$($rule.displayName)" }
    $allowedDisplayNames = @($rule.displayName) + @($rule.legacyDisplayNames)
    $ruleId = Get-LabResourceGuid -ResourceKey $resourceKey
    $sameNameCollisions = @(
        $existingRules | Where-Object {
            $allowedDisplayNames -contains [string]$_.properties.displayName -and $_.name -ne $ruleId
        }
    )
    if ($sameNameCollisions.Count -gt 0) {
        throw "A non-lab analytics rule already uses display name '$($rule.displayName)'. Refusing to adopt, overwrite, or delete it."
    }

    $existingRule = $existingRules |
        Where-Object { $_.name -eq $ruleId } |
        Select-Object -First 1
    if ($existingRule) {
        $existingDisplayName = [string]$existingRule.properties.displayName
        $existingDescription = [string]$existingRule.properties.description
        if ($allowedDisplayNames -cnotcontains $existingDisplayName -or -not $existingDescription.Contains($ownedRuleMarker)) {
            throw "Refusing to overwrite or delete analytics rule '$ruleId': immutable ID, display name, or ownership marker does not match this lab."
        }
    }

    [pscustomobject]@{
        Definition = $rule
        ResourceId = $ruleId
        Existing   = $existingRule
    }
}

$workbookId = Get-LabResourceGuid -ResourceKey 'workbook'
$workbookTitleCollisions = @(
    $existingWorkbooks | Where-Object {
        ($_.properties.displayName -eq $LabWorkbookTitle -or $_.tags.'hidden-title' -eq $LabWorkbookTitle) -and
        $_.name -ne $workbookId
    }
)
if ($workbookTitleCollisions.Count -gt 0) {
    throw "A non-lab workbook already uses title '$LabWorkbookTitle'. Refusing to adopt, overwrite, or delete it."
}

$existingWorkbook = $existingWorkbooks |
    Where-Object { $_.name -eq $workbookId } |
    Select-Object -First 1
if ($existingWorkbook) {
    $existingWorkbookTitle = [string]$existingWorkbook.tags.'hidden-title'
    $existingWorkbookOwner = [string]$existingWorkbook.tags.'nlzt-owner'
    if ($existingWorkbookTitle -cne $LabWorkbookTitle -or $existingWorkbookOwner -cne $LabOwnerMarker) {
        throw "Refusing to overwrite or delete workbook '$workbookId': immutable ID, title, or ownership marker does not match this lab."
    }
}

$workbookResourceUrl = "/subscriptions/$subscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.Insights/workbooks/${workbookId}?api-version=2022-04-01"

if ($Destroy) {
    Write-Host "`n[2/2] Removing owned Sentinel resources..." -ForegroundColor Yellow
    foreach ($state in $ruleStates) {
        if (-not $state.Existing) {
            Write-Host "  Not found: $($state.Definition.displayName)" -ForegroundColor DarkGray
            continue
        }

        if ($PSCmdlet.ShouldProcess($state.Definition.displayName, 'Delete owned Sentinel analytics rule')) {
            $null = Invoke-AzChecked rest --method DELETE `
                --url "$workspaceId/providers/Microsoft.SecurityInsights/alertRules/$($state.ResourceId)?api-version=2024-03-01" `
                2>$null
            Write-Host "  Deleted: $($state.Definition.displayName)" -ForegroundColor Green
            $confirmed.Add($state.Definition.displayName)
        } elseif (-not $WhatIfPreference) {
            $declined.Add($state.Definition.displayName)
        }
    }

    if ($existingWorkbook) {
        if ($PSCmdlet.ShouldProcess($LabWorkbookTitle, 'Delete owned Sentinel workbook')) {
            $null = Invoke-AzChecked rest --method DELETE --url $workbookResourceUrl 2>$null
            Write-Host "  Deleted: $LabWorkbookTitle" -ForegroundColor Green
            $confirmed.Add($LabWorkbookTitle)
        } elseif (-not $WhatIfPreference) {
            $declined.Add($LabWorkbookTitle)
        }
    } else {
        Write-Host "  Not found: $LabWorkbookTitle" -ForegroundColor DarkGray
    }

    Assert-CompleteSentinelChanges -Operation 'Cleanup'
    $cleanupLabel = if ($WhatIfPreference) {
        'Cleanup preview complete; no resources were deleted.'
    } else {
        'Owned Sentinel resources destroyed.'
    }
    Write-Host "`n$cleanupLabel" -ForegroundColor Green
    return
}

foreach ($state in $ruleStates) {
    $rule = $state.Definition
    Write-Host "  Deploying: $($rule.displayName)"
    if (-not $RulesEnabled -and $state.Existing -and $state.Existing.properties.enabled -eq $true) {
        Write-Host "    Currently enabled; deploying without -EnableRules sets it to disabled." -ForegroundColor Yellow
    }

    $ruleBody = @{
        kind       = "Scheduled"
        properties = @{
            displayName           = $rule.displayName
            description           = "$($rule.description) $ownedRuleMarker"
            severity              = $rule.severity
            query                 = $rule.query
            queryFrequency        = "PT1H"
            queryPeriod           = if ($rule.queryPeriod) { $rule.queryPeriod } else { "P1D" }
            triggerOperator       = "GreaterThan"
            triggerThreshold      = 0
            suppressionDuration   = "PT5H"
            suppressionEnabled    = $false
            tactics               = $rule.tactics
            techniques            = $rule.techniques
            eventGroupingSettings = @{ aggregationKind = "AlertPerResult" }
            entityMappings        = $rule.entityMappings
            customDetails         = $rule.customDetails
            enabled               = $RulesEnabled
            incidentConfiguration = @{
                createIncident        = $true
                groupingConfiguration = @{
                    enabled               = $true
                    reopenClosedIncident  = $false
                    lookbackDuration      = "PT5H"
                    matchingMethod        = "Selected"
                    groupByCustomDetails  = @("EvidenceKey")
                }
            }
        }
    } | ConvertTo-Json -Depth 10

    $ruleId = $state.ResourceId
    $ruleAction = if ($state.Existing) { "Updated" } else { "Created" }

    if ($PSCmdlet.ShouldProcess($rule.displayName, "$ruleAction Sentinel analytics rule ($ruleStateWord)")) {
        $bodyFile = New-TemporaryFile -Confirm:$false
        try {
            [System.IO.File]::WriteAllText($bodyFile.FullName, $ruleBody, [System.Text.Encoding]::UTF8)
            $result = Invoke-AzChecked rest --method PUT `
                --url "$workspaceId/providers/Microsoft.SecurityInsights/alertRules/${ruleId}?api-version=2024-03-01" `
                --body "@$($bodyFile.FullName)" `
                --headers 'Content-Type=application/json' 2>$null | ConvertFrom-Json

            if (-not $result.name) {
                throw "Sentinel did not return an analytics rule resource"
            }
            # The summary reports the rule state, so require the service to echo it.
            if ($result.properties.enabled -isnot [bool] -or $result.properties.enabled -ne $RulesEnabled) {
                throw "Sentinel did not confirm analytics rule '$($rule.displayName)' as $ruleStateWord. Inspect the rule in the workspace before relying on its state."
            }
            Write-Host "    ${ruleAction}: $($result.name) ($ruleStateWord)" -ForegroundColor Green
        }
        finally {
            Remove-Item $bodyFile.FullName -Confirm:$false -ErrorAction SilentlyContinue
        }
        $confirmed.Add($rule.displayName)
    } elseif (-not $WhatIfPreference) {
        $declined.Add($rule.displayName)
    }
}

# --- Step 2: Deploy Workbook ---
Write-Host "`n[2/5] Deploying Sentinel workbook..." -ForegroundColor Yellow

$workbookContent = @'
{
  "version": "Notebook/1.0",
  "items": [
    {
      "type": 1,
      "content": { "json": "# OAuth Security Dashboard\nMonitors OAuth application activity, granted and blocked consent, and redirect abuse indicators.\n\n**Reference:** [Microsoft Security Blog - OAuth Redirect Abuse](https://www.microsoft.com/en-us/security/blog/2026/03/02/oauth-redirection-abuse-enables-phishing-malware-delivery/)" },
      "name": "header"
    },
    {
      "type": 9,
      "content": {
        "version": "KqlParameterItem/1.0",
        "parameters": [
          { "id": "timerange", "version": "KqlParameterItem/1.0", "name": "TimeRange", "label": "Time range", "type": 4,
            "isRequired": true, "isGlobal": true, "value": { "durationMs": 604800000 }, "timeContext": { "durationMs": 604800000 },
            "typeSettings": { "allowCustom": true, "selectableValues": [{"durationMs":86400000},{"durationMs":604800000},{"durationMs":2592000000}] } }
        ]
      },
      "name": "parameters"
    },
    {
      "type": 3,
      "content": {
        "version": "KqlItem/1.0",
        "query": "AuditLogs\n| where OperationName == \"Consent to application\"\n| extend ConsentReason = strcat(ResultReason, \" \", tostring(TargetResources[0].modifiedProperties))\n| extend ConsentOutcome = case(Result =~ \"success\", \"granted\", Result =~ \"failure\" and (ConsentReason contains \"UserConsentBlockedForRiskyApps\" or ConsentReason contains \"Risky application detected\"), \"blocked\", \"\")\n| where isnotempty(ConsentOutcome)\n| extend User = tostring(InitiatedBy.user.userPrincipalName)\n| extend App = strcat(tostring(TargetResources[0].displayName), \" (\", ConsentOutcome, \")\")\n| summarize Consents = count() by bin(TimeGenerated, 1d), App\n| render timechart",
        "timeContextFromParameter": "TimeRange",
        "size": 1,
        "title": "OAuth Consents Over Time (granted and blocked)",
        "queryType": 0,
        "visualization": "timechart"
      },
      "name": "consent-timeline"
    },
    {
      "type": 3,
      "content": {
        "version": "KqlItem/1.0",
        "query": "let ApprovedAppIds = dynamic([]);\nSigninLogs\n| where ResultType in (\"65001\",\"65004\",\"70011\",\"700016\",\"70000\",\"7000218\",\"AADSTS65001\",\"AADSTS65004\",\"AADSTS70011\",\"AADSTS700016\")\n| extend AppIdUsed = AppId\n| where isempty(AppIdUsed) or AppIdUsed !in~ (ApprovedAppIds)\n| summarize Errors = count() by AppDisplayName, AppId, ResultType\n| sort by Errors desc",
        "timeContextFromParameter": "TimeRange",
        "size": 1,
        "title": "OAuth Error Patterns by Application",
        "queryType": 0,
        "visualization": "table"
      },
      "name": "error-redirects"
    },
    {
      "type": 3,
      "content": {
        "version": "KqlItem/1.0",
        "query": "AuditLogs\n| where OperationName in (\"Add application\", \"Update application\")\n| where Result =~ \"success\"\n| mv-expand ModifiedProperty = TargetResources[0].modifiedProperties\n| where ModifiedProperty.displayName == \"AppAddress\"\n| extend RedirectUris = tostring(ModifiedProperty.newValue)\n| extend AppName = tostring(TargetResources[0].displayName)\n| extend ModifiedBy = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))\n| project TimeGenerated, AppName, RedirectUris, ModifiedBy\n| sort by TimeGenerated desc",
        "timeContextFromParameter": "TimeRange",
        "size": 1,
        "title": "Recent Redirect URI Changes",
        "queryType": 0,
        "visualization": "table"
      },
      "name": "redirect-changes"
    },
    {
      "type": 3,
      "content": {
        "version": "KqlItem/1.0",
        "query": "AuditLogs\n| where OperationName == \"Consent to application\"\n| extend ConsentReason = strcat(ResultReason, \" \", tostring(TargetResources[0].modifiedProperties))\n| extend ConsentOutcome = case(Result =~ \"success\", \"granted\", Result =~ \"failure\" and (ConsentReason contains \"UserConsentBlockedForRiskyApps\" or ConsentReason contains \"Risky application detected\"), \"blocked\", \"\")\n| where isnotempty(ConsentOutcome)\n| extend User = tostring(InitiatedBy.user.userPrincipalName)\n| extend App = strcat(tostring(TargetResources[0].displayName), \" (\", ConsentOutcome, \")\")\n| summarize ConsentCount = count() by App\n| sort by ConsentCount desc\n| take 10",
        "timeContextFromParameter": "TimeRange",
        "size": 1,
        "title": "Top 10 Apps by Consent Count (granted and blocked)",
        "queryType": 0,
        "visualization": "barchart"
      },
      "name": "top-consent-apps"
    }
  ],
  "fallbackResourceIds": []
}
'@

$workbookObject = $workbookContent | ConvertFrom-Json
$workbookObject.fallbackResourceIds = @($workspaceId)
$workbookContent = $workbookObject | ConvertTo-Json -Depth 30

$workbookAction = if ($existingWorkbook) { "Updated" } else { "Created" }
$workbookBody = @{
    location   = $workspace.location
    kind       = "shared"
    tags       = @{
        'hidden-title' = $LabWorkbookTitle
        'nlzt-owner'   = $LabOwnerMarker
    }
    properties = @{
        displayName    = $LabWorkbookTitle
        serializedData = $workbookContent
        category       = "sentinel"
        sourceId       = $workspaceId
    }
} | ConvertTo-Json -Depth 10

if ($PSCmdlet.ShouldProcess($LabWorkbookTitle, "$workbookAction Sentinel workbook")) {
    $bodyFile = New-TemporaryFile -Confirm:$false
    try {
        [System.IO.File]::WriteAllText($bodyFile.FullName, $workbookBody, [System.Text.Encoding]::UTF8)
        $wbResult = Invoke-AzChecked rest --method PUT `
            --url $workbookResourceUrl `
            --body "@$($bodyFile.FullName)" `
            --headers 'Content-Type=application/json' 2>$null | ConvertFrom-Json

        if ($wbResult.name) {
            Write-Host "  Workbook $($workbookAction.ToLower()): $($wbResult.properties.displayName)" -ForegroundColor Green
        } else {
            throw "Azure did not return a workbook resource"
        }
    }
    finally {
        Remove-Item $bodyFile.FullName -Confirm:$false -ErrorAction SilentlyContinue
    }
    $confirmed.Add($LabWorkbookTitle)
} elseif (-not $WhatIfPreference) {
    $declined.Add($LabWorkbookTitle)
}

Assert-CompleteSentinelChanges -Operation 'Deployment'

# --- Step 3: Apply Hardening ---
if ($ApplyHardening -and -not $SkipHardening) {
    Write-Host "`n[3/5] Applying OAuth hardening..." -ForegroundColor Yellow
    & "$LabRoot/hardening/Set-OAuthHardening.ps1" `
        -ConfirmTenantId $ConfirmTenantId `
        -ExcludedUserIds $ExcludedUserIds `
        -ManifestPath $HardeningManifestPath `
        -WhatIf:$WhatIfPreference
} else {
    Write-Host "`n[3/5] Skipping tenant hardening (add -ApplyHardening to apply)" -ForegroundColor DarkGray
}

# --- Step 4: Run Audit ---
if (-not $SkipAudit -and -not $WhatIfPreference) {
    Write-Host "`n[4/5] Running OAuth app audit..." -ForegroundColor Yellow
    & "$LabRoot/hardening/Audit-OAuthApps.ps1" -OutputPath "$LabRoot/oauth-audit-report.csv"
} else {
    Write-Host "`n[4/5] Skipping audit (disabled explicitly or during -WhatIf preview)" -ForegroundColor DarkGray
}

# --- Step 5: Summary ---
$completionLabel = if ($WhatIfPreference) { 'Deployment preview complete; no changes applied.' } else { 'Deployment complete!' }
Write-Host "`n[5/5] $completionLabel" -ForegroundColor Green
Write-Host ""
Write-Host "=== $(if ($WhatIfPreference) { 'Planned Resources' } else { 'Deployed Resources' }) ===" -ForegroundColor Cyan
Write-Host "  Analytics Rules: 4 scheduled rules"
if ($RulesEnabled) {
    Write-Host "  Rule state:      ENABLED by -EnableRules (hourly runs; each result requests an alert, with incident creation on)"
} else {
    Write-Host "  Rule state:      DISABLED (safe default; disabled rules do not run, raise alerts, or create incidents)"
}
Write-Host "  Workbook:        OAuth Security Dashboard"
if ($ApplyHardening -and -not $SkipHardening -and -not $WhatIfPreference) {
    Write-Host "  Hardening:       CA policy (report-only). User consent changes only if the tenant used the old open default, microsoft-user-default-legacy. See step 3."
}
if (-not $SkipAudit -and -not $WhatIfPreference) {
    Write-Host "  Audit Report:    $LabRoot/oauth-audit-report.csv"
}
Write-Host ""
Write-Host "Next steps:" -ForegroundColor Yellow
Write-Host "  1. Open Microsoft Sentinel > Configuration > Analytics to review the 4 LAB rules"
if ($RulesEnabled) {
    Write-Host "  2. -EnableRules deploys the rules enabled. To disable them, rerun without"
    Write-Host "     -EnableRules or disable each rule on the Active rules tab."
} else {
    Write-Host "  2. The rules deploy disabled. After reviewing the queries, enable them with:"
    Write-Host "       ./scripts/Deploy-Lab.ps1 -ResourceGroup '$ResourceGroup' -WorkspaceName '$WorkspaceName' -EnableRules -SkipAudit"
    Write-Host "     A rerun rewrites each rule from this repository; if you edited a rule in the"
    Write-Host "     portal, enable it on the Active rules tab instead. A later run without"
    Write-Host "     -EnableRules disables the rules again. Enable them before generating test"
    Write-Host "     activity: each rule alerts only on matches with rows ingested in the two hours before a run."
}
Write-Host "  3. Open Workbooks > 'OAuth Security Dashboard' to see the dashboard"
Write-Host "  4. Run the hunting queries in detection/hunting-queries.kql"
Write-Host "  5. Review the CA policy in Entra admin center (report-only mode)"
Write-Host ""
