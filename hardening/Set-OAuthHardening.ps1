#Requires -Version 7.6
<#
.SYNOPSIS
    Applies or rolls back explicitly owned OAuth hardening changes in Microsoft Entra ID.

.DESCRIPTION
    Restricts tenant user consent and creates one report-only Conditional Access (CA)
    policy. Cloud writes are fail-closed: the operator must confirm the exact tenant,
    supply reviewed emergency-access exclusions, and persist a local owner-only
    manifest. The manifest records the original consent policy, intended policy hashes,
    and the exact server-assigned CA policy ID. A same-named CA policy is never adopted.

    Rollback restores the exact captured consent collection and deletes only the exact
    CA policy ID in the manifest after verifying that its managed content has not drifted.

.PARAMETER ConfirmTenantId
    Exact Entra tenant GUID expected from the active Azure CLI account. Required for
    apply and rollback. This prevents a valid command from changing the wrong tenant.

.PARAMETER ExcludedUserIds
    One or more reviewed Entra user object IDs to exclude from the report-only CA policy.
    Actual apply fails closed when this list is empty or contains a non-GUID value.

.PARAMETER ManifestPath
    Path to the ownership and rollback manifest. It is created with owner-only access
    before the first Graph mutation and updated atomically after each completed stage.

.PARAMETER Rollback
    Restore the captured consent collection and delete only the exact owned CA policy.

.PARAMETER WhatIf
    Perform discovery and validation but skip the manifest and Graph writes.

.EXAMPLE
    ./Set-OAuthHardening.ps1 -ConfirmTenantId '<tenant-guid>' `
      -ExcludedUserIds @('<break-glass-object-guid>') -WhatIf

.EXAMPLE
    ./Set-OAuthHardening.ps1 -ConfirmTenantId '<tenant-guid>' `
      -ExcludedUserIds @('<break-glass-object-guid>')

.EXAMPLE
    ./Set-OAuthHardening.ps1 -ConfirmTenantId '<tenant-guid>' -Rollback
#>

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter()]
    [switch]$EnableConsentWorkflow,

    [Parameter()]
    [string]$ConfirmTenantId,

    [Parameter()]
    [string[]]$ExcludedUserIds = @(),

    [Parameter()]
    [string]$ManifestPath = (Join-Path $PSScriptRoot '../.oauth-hardening-manifest.json'),

    [Parameter()]
    [switch]$Rollback
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
. (Join-Path $PSScriptRoot '../scripts/Invoke-AzChecked.ps1')
. (Join-Path $PSScriptRoot '../scripts/Private-Report.ps1')
$ManifestOwner = 'nine-lives-zero-trust:oauth-redirect-abuse-sentinel'
$ManifestSchemaVersion = 1
$CaDisplayName = 'LAB - Require MFA for Risky OAuth Sign-ins'
$LegacyCaDisplayName = 'LAB - Block OAuth Consent from Risky Sign-ins'
$AuthorizationPolicyUrl = 'https://graph.microsoft.com/v1.0/policies/authorizationPolicy'
$ConditionalAccessPoliciesUrl = 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies'

function Get-Sha256Hex {
    param(
        [Parameter(Mandatory)]
        [string]$Value
    )

    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Value)
    return [Convert]::ToHexString(
        [System.Security.Cryptography.SHA256]::HashData($bytes)
    ).ToLowerInvariant()
}

function Get-NormalizedStringArray {
    param([AllowNull()][object]$Value)

    return @(
        @($Value) |
            ForEach-Object { ([string]$_).Trim().ToLowerInvariant() } |
            Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
            Sort-Object -Unique
    )
}

function Test-EquivalentStringArrays {
    param(
        [AllowNull()][object]$Left,
        [AllowNull()][object]$Right
    )

    $leftJson = @(Get-NormalizedStringArray $Left) | ConvertTo-Json -Compress
    $rightJson = @(Get-NormalizedStringArray $Right) | ConvertTo-Json -Compress
    return $leftJson -ceq $rightJson
}

function Get-ConsentCollectionState {
    param(
        [AllowNull()][object]$Current,
        [AllowNull()][object]$Original,
        [AllowNull()][object]$Intended,
        [Parameter(Mandatory)]
        [string]$Operation
    )

    $matchesOriginal = Test-EquivalentStringArrays $Current $Original
    $matchesIntended = Test-EquivalentStringArrays $Current $Intended
    if ($matchesOriginal -and $matchesIntended) {
        return 'both'
    }
    if ($matchesOriginal) {
        return 'original'
    }
    if ($matchesIntended) {
        return 'intended'
    }
    throw "Tenant consent policy drifted from both the manifest original and intended collections; refusing $Operation."
}

function Get-ConditionalAccessFingerprintObject {
    param(
        [Parameter(Mandatory)]
        [object]$Policy
    )

    # Normalize every writable scope/control field that can materially change who
    # the policy targets or what it requires. Missing and empty optional arrays are
    # equivalent; ordering is not meaningful in Graph policy collections.
    return [ordered]@{
        displayName = [string]$Policy.displayName
        state = [string]$Policy.state
        conditions = [ordered]@{
            users = [ordered]@{
                includeUsers = @(Get-NormalizedStringArray $Policy.conditions.users.includeUsers)
                excludeUsers = @(Get-NormalizedStringArray $Policy.conditions.users.excludeUsers)
                includeGroups = @(Get-NormalizedStringArray $Policy.conditions.users.includeGroups)
                excludeGroups = @(Get-NormalizedStringArray $Policy.conditions.users.excludeGroups)
                includeRoles = @(Get-NormalizedStringArray $Policy.conditions.users.includeRoles)
                excludeRoles = @(Get-NormalizedStringArray $Policy.conditions.users.excludeRoles)
                includeGuestTypes = [string]$Policy.conditions.users.includeGuestsOrExternalUsers.guestOrExternalUserTypes
                includeExternalTenantMembership = [string]$Policy.conditions.users.includeGuestsOrExternalUsers.externalTenants.membershipKind
                includeExternalTenantIds = @(Get-NormalizedStringArray $Policy.conditions.users.includeGuestsOrExternalUsers.externalTenants.members)
                excludeGuestTypes = [string]$Policy.conditions.users.excludeGuestsOrExternalUsers.guestOrExternalUserTypes
                excludeExternalTenantMembership = [string]$Policy.conditions.users.excludeGuestsOrExternalUsers.externalTenants.membershipKind
                excludeExternalTenantIds = @(Get-NormalizedStringArray $Policy.conditions.users.excludeGuestsOrExternalUsers.externalTenants.members)
            }
            clientApplications = [ordered]@{
                includeServicePrincipals = @(Get-NormalizedStringArray $Policy.conditions.clientApplications.includeServicePrincipals)
                excludeServicePrincipals = @(Get-NormalizedStringArray $Policy.conditions.clientApplications.excludeServicePrincipals)
                servicePrincipalFilterMode = [string]$Policy.conditions.clientApplications.servicePrincipalFilter.mode
                servicePrincipalFilterRule = [string]$Policy.conditions.clientApplications.servicePrincipalFilter.rule
            }
            applications = [ordered]@{
                includeApplications = @(Get-NormalizedStringArray $Policy.conditions.applications.includeApplications)
                excludeApplications = @(Get-NormalizedStringArray $Policy.conditions.applications.excludeApplications)
                includeUserActions = @(Get-NormalizedStringArray $Policy.conditions.applications.includeUserActions)
                includeAuthenticationContextClassReferences = @(Get-NormalizedStringArray $Policy.conditions.applications.includeAuthenticationContextClassReferences)
                applicationFilterMode = [string]$Policy.conditions.applications.applicationFilter.mode
                applicationFilterRule = [string]$Policy.conditions.applications.applicationFilter.rule
            }
            clientAppTypes = @(Get-NormalizedStringArray $Policy.conditions.clientAppTypes)
            signInRiskLevels = @(Get-NormalizedStringArray $Policy.conditions.signInRiskLevels)
            userRiskLevels = @(Get-NormalizedStringArray $Policy.conditions.userRiskLevels)
            servicePrincipalRiskLevels = @(Get-NormalizedStringArray $Policy.conditions.servicePrincipalRiskLevels)
            locations = [ordered]@{
                includeLocations = @(Get-NormalizedStringArray $Policy.conditions.locations.includeLocations)
                excludeLocations = @(Get-NormalizedStringArray $Policy.conditions.locations.excludeLocations)
            }
            platforms = [ordered]@{
                includePlatforms = @(Get-NormalizedStringArray $Policy.conditions.platforms.includePlatforms)
                excludePlatforms = @(Get-NormalizedStringArray $Policy.conditions.platforms.excludePlatforms)
            }
            devices = [ordered]@{
                mode = [string]$Policy.conditions.devices.deviceFilter.mode
                rule = [string]$Policy.conditions.devices.deviceFilter.rule
            }
            authenticationFlows = [ordered]@{
                transferMethods = [string]$Policy.conditions.authenticationFlows.transferMethods
            }
            insiderRiskLevels = [string]$Policy.conditions.insiderRiskLevels
        }
        grantControls = [ordered]@{
            operator = [string]$Policy.grantControls.operator
            builtInControls = @(Get-NormalizedStringArray $Policy.grantControls.builtInControls)
            customAuthenticationFactors = @(Get-NormalizedStringArray $Policy.grantControls.customAuthenticationFactors)
            termsOfUse = @(Get-NormalizedStringArray $Policy.grantControls.termsOfUse)
            authenticationStrengthId = [string]$Policy.grantControls.authenticationStrength.id
        }
        sessionControls = [ordered]@{
            signInFrequency = [ordered]@{
                authenticationType = [string]$Policy.sessionControls.signInFrequency.authenticationType
                frequencyInterval = [string]$Policy.sessionControls.signInFrequency.frequencyInterval
                isEnabled = [bool]$Policy.sessionControls.signInFrequency.isEnabled
                type = [string]$Policy.sessionControls.signInFrequency.type
                value = $Policy.sessionControls.signInFrequency.value
            }
            persistentBrowser = [ordered]@{
                isEnabled = [bool]$Policy.sessionControls.persistentBrowser.isEnabled
                mode = [string]$Policy.sessionControls.persistentBrowser.mode
            }
            applicationEnforcedRestrictionsEnabled = [bool]$Policy.sessionControls.applicationEnforcedRestrictions.isEnabled
            cloudAppSecurityEnabled = [bool]$Policy.sessionControls.cloudAppSecurity.isEnabled
            cloudAppSecurityType = [string]$Policy.sessionControls.cloudAppSecurity.cloudAppSecurityType
            continuousAccessEvaluationMode = [string]$Policy.sessionControls.continuousAccessEvaluation.mode
            disableResilienceDefaults = $Policy.sessionControls.disableResilienceDefaults
            secureSignInSessionEnabled = [bool]$Policy.sessionControls.secureSignInSession.isEnabled
        }
    }
}

function Get-ConditionalAccessHash {
    param(
        [Parameter(Mandatory)]
        [object]$Policy
    )

    $canonicalJson = Get-ConditionalAccessFingerprintObject $Policy |
        ConvertTo-Json -Depth 20 -Compress
    return Get-Sha256Hex $canonicalJson
}

function Set-OwnerOnlyFilePermissions {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    if ([System.Runtime.InteropServices.RuntimeInformation]::IsOSPlatform(
        [System.Runtime.InteropServices.OSPlatform]::Windows
    )) {
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $acl = [System.Security.AccessControl.FileSecurity]::new()
        $acl.SetOwner($identity.User)
        $acl.SetAccessRuleProtection($true, $false)
        $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
            $identity.User,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        $acl.AddAccessRule($rule)
        Set-Acl -LiteralPath $Path -AclObject $acl
    } else {
        $ownerMode = [System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite
        [System.IO.File]::SetUnixFileMode($Path, $ownerMode)
    }
}

function Assert-OwnerOnlyManifest {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    $item = Get-Item -LiteralPath $Path -Force
    if ($item.LinkType) {
        throw "Refusing manifest symlink/reparse point '$Path'."
    }

    if ([System.Runtime.InteropServices.RuntimeInformation]::IsOSPlatform(
        [System.Runtime.InteropServices.OSPlatform]::Windows
    )) {
        $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $acl = Get-Acl -LiteralPath $Path
        $ownerSid = $acl.GetOwner(
            [System.Security.Principal.SecurityIdentifier]
        ).Value
        if ($ownerSid -ne $currentSid) {
            throw "Manifest '$Path' is not owned by the current Windows identity."
        }
        $foreignAllowRules = @(
            $acl.Access | Where-Object {
                $_.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow -and
                $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value -ne $currentSid
            }
        )
        if ($foreignAllowRules.Count -gt 0) {
            throw "Manifest '$Path' grants access to a principal other than its owner."
        }
    } else {
        $mode = [System.IO.File]::GetUnixFileMode($Path)
        $nonOwnerBits =
            [System.IO.UnixFileMode]::GroupRead -bor
            [System.IO.UnixFileMode]::GroupWrite -bor
            [System.IO.UnixFileMode]::GroupExecute -bor
            [System.IO.UnixFileMode]::OtherRead -bor
            [System.IO.UnixFileMode]::OtherWrite -bor
            [System.IO.UnixFileMode]::OtherExecute
        if (($mode -band $nonOwnerBits) -ne 0) {
            throw "Manifest '$Path' is not owner-only (expected mode 0600)."
        }
    }
}

function Write-OwnerOnlyManifest {
    param(
        [Parameter(Mandatory)]
        [object]$Manifest,

        [Parameter(Mandatory)]
        [string]$Path
    )

    $fullPath = [System.IO.Path]::GetFullPath($Path)
    $directory = Split-Path -Parent $fullPath
    if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $directory -Force
    }

    $Manifest.updatedAtUtc = [DateTime]::UtcNow.ToString('o')
    $json = $Manifest | ConvertTo-Json -Depth 30

    $targetExists = Test-Path -LiteralPath $fullPath
    if ($targetExists) {
        Assert-OwnerOnlyManifest $fullPath
    }

    # Create owner-only before another process can open the staging file;
    # chmod/ACL updates cannot revoke an already-open foreign read handle.
    $temporaryPath = "$fullPath.$([guid]::NewGuid().ToString('N')).tmp"
    try {
        $stream = New-OwnerOnlyFileStream -Path $temporaryPath
        try {
            $stream.Flush($true)
        } finally {
            $stream.Dispose()
        }

        Assert-OwnerOnlyManifest $temporaryPath
        $contentStream = [System.IO.File]::Open(
            $temporaryPath,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Write,
            [System.IO.FileShare]::None
        )
        try {
            $manifestWriter = [System.IO.StreamWriter]::new(
                $contentStream,
                [System.Text.UTF8Encoding]::new($false),
                4096,
                $true
            )
            try {
                $manifestWriter.Write($json)
                $manifestWriter.Flush()
                $contentStream.Flush($true)
            } finally {
                $manifestWriter.Dispose()
            }
        } finally {
            $contentStream.Dispose()
        }
        Assert-OwnerOnlyManifest $temporaryPath

        if ($targetExists) {
            # Revalidate immediately before replacement. The final assertion
            # below also verifies the ACL/mode that survived the atomic move.
            Assert-OwnerOnlyManifest $fullPath
            [System.IO.File]::Move($temporaryPath, $fullPath, $true)
        } else {
            [System.IO.File]::Move($temporaryPath, $fullPath, $false)
        }
    } finally {
        Remove-Item -LiteralPath $temporaryPath -Force -Confirm:$false -ErrorAction SilentlyContinue
    }

    Assert-OwnerOnlyManifest $fullPath
}

function Read-OwnershipManifest {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    $fullPath = [System.IO.Path]::GetFullPath($Path)
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        return $null
    }

    Assert-OwnerOnlyManifest $fullPath
    $manifest = Get-Content -LiteralPath $fullPath -Raw | ConvertFrom-Json -NoEnumerate
    if ($manifest -isnot [pscustomobject] -or $manifest.state -isnot [string] -or $manifest.tenantId -isnot [string]) {
        throw 'Malformed ownership manifest.'
    }
    Assert-ConsentPolicyIdentity $manifest.authorizationPolicy
    Assert-ConsentArray $manifest.authorizationPolicy.originalPermissionGrantPoliciesAssigned
    Assert-ConsentArray $manifest.authorizationPolicy.intendedPermissionGrantPoliciesAssigned
    $intended = $manifest.authorizationPolicy.intendedPermissionGrantPoliciesAssigned
    $consentHash = Get-Sha256Hex (ConvertTo-Json -InputObject $intended -Compress)
    if ($manifest.authorizationPolicy.intendedHash -cne $consentHash) {
        throw 'Manifest consent hash does not match its intended policy collection.'
    }
    if ($manifest.conditionalAccess -isnot [pscustomobject] -or $manifest.conditionalAccess.displayName -cne $CaDisplayName -or
        $manifest.conditionalAccess.intendedHash -isnot [string] -or $manifest.conditionalAccess.intendedHash -notmatch '^[a-f0-9]{64}$') {
        throw 'Malformed Conditional Access ownership evidence.'
    }
    if ($manifest.schemaVersion -ne $ManifestSchemaVersion -or $manifest.owner -cne $ManifestOwner) {
        throw "Manifest '$fullPath' is not owned by this lab or uses an unsupported schema."
    }
    return $manifest
}

function Invoke-GraphJsonRequest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('PATCH', 'POST', 'DELETE')]
        [string]$Method,

        [Parameter(Mandatory)]
        [string]$Url,

        [Parameter()]
        [string]$JsonBody
    )

    if ($Method -eq 'DELETE') {
        return Invoke-AzChecked rest --method DELETE --url $Url
    }

    $bodyFile = [System.IO.FileInfo]::new((Join-Path ([IO.Path]::GetTempPath()) ("oauth-policy-$([guid]::NewGuid().ToString('N')).json")))
    $privateStream = New-OwnerOnlyFileStream -Path $bodyFile.FullName
    $privateStream.Dispose()
    try {
        Assert-OwnerOnlyManifest $bodyFile.FullName
        [System.IO.File]::WriteAllText(
            $bodyFile.FullName,
            $JsonBody,
            [System.Text.UTF8Encoding]::new($false)
        )
        return Invoke-AzChecked rest --method $Method `
            --url $Url `
            --body "@$($bodyFile.FullName)" `
            --headers 'Content-Type=application/json'
    } finally {
        Remove-Item -LiteralPath $bodyFile.FullName -Force -Confirm:$false -ErrorAction SilentlyContinue
    }
}

function Get-ExactConditionalAccessPolicy {
    param([string]$PolicyId)

    if ([string]::IsNullOrWhiteSpace($PolicyId)) {
        return $null
    }
    $parsedId = [guid]::Empty
    if (-not [guid]::TryParse($PolicyId, [ref]$parsedId) -or $parsedId -eq [guid]::Empty) {
        throw 'Manifest-owned Conditional Access policy ID is invalid.'
    }
    # A failed read, including HTTP 404, is not proof this operation deleted
    # the owned policy. Retain the manifest for investigation of external drift.
    return Invoke-AzChecked rest --method GET --url "$ConditionalAccessPoliciesUrl/$PolicyId" `
        2>$null | ConvertFrom-Json
}

function Assert-ConsentArray {
    param([AllowNull()][object]$Values)
    if ($Values -isnot [array]) { throw 'Missing or malformed permission grant policy array.' }
    foreach ($entry in $Values) {
        if ($entry -isnot [string] -or [string]::IsNullOrWhiteSpace($entry) -or $entry.Trim() -cne $entry) {
            throw 'Invalid permission grant policy identifier.'
        }
    }
}

function Assert-ConsentPolicyIdentity {
    param([object]$Policy)
    if ($Policy -isnot [pscustomobject] -or $Policy.id -isnot [string] -or $Policy.id -cne 'authorizationPolicy') {
        throw 'Missing or unexpected authorization policy ID.'
    }
}

function Get-AuthorizationPolicy {
    $policy = Invoke-AzChecked rest --method GET --url $AuthorizationPolicyUrl `
        2>$null | ConvertFrom-Json -NoEnumerate
    Assert-ConsentPolicyIdentity $policy
    if ($policy.defaultUserRolePermissions -isnot [pscustomobject]) {
        throw 'Missing or malformed default user role permissions.'
    }
    Assert-ConsentArray $policy.defaultUserRolePermissions.permissionGrantPoliciesAssigned
    return $policy
}

function Get-AllConditionalAccessPolicies {
    $nextUrl = $ConditionalAccessPoliciesUrl
    $visited = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $policyIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $policies = [System.Collections.Generic.List[object]]::new()
    while (-not [string]::IsNullOrWhiteSpace($nextUrl)) {
        if ($visited.Count -ge 1000 -or -not $visited.Add($nextUrl)) {
            throw 'Conditional Access policy pagination returned a repeated nextLink or exceeded 1000 pages.'
        }
        $parsedNextLink = $null
        if (-not [Uri]::TryCreate($nextUrl, [UriKind]::Absolute, [ref]$parsedNextLink) -or
            $parsedNextLink.Scheme -ne 'https' -or $parsedNextLink.Host -ne 'graph.microsoft.com' -or
            $parsedNextLink.UserInfo -or $parsedNextLink.Port -ne 443 -or $parsedNextLink.Fragment -or
            $parsedNextLink.AbsolutePath -cne '/v1.0/identity/conditionalAccess/policies') {
            throw 'Refusing unsafe Microsoft Graph Conditional Access pagination URL.'
        }
        $page = Invoke-AzChecked rest --method GET --url $nextUrl 2>$null | ConvertFrom-Json
        if (-not $page -or $page.value -isnot [array]) {
            throw 'Microsoft Graph returned an invalid Conditional Access collection.'
        }
        foreach ($policy in $page.value) {
            $policyId = [guid]::Empty
            if (-not $policy -or -not [guid]::TryParse([string]$policy.id, [ref]$policyId) -or
                $policyId -eq [guid]::Empty -or -not $policyIds.Add([string]$policy.id)) {
                throw 'Microsoft Graph returned a missing, invalid, or repeated Conditional Access policy ID.'
            }
            $policies.Add($policy)
        }
        $link = $page.'@odata.nextLink'
        if ($null -ne $link -and $link -isnot [string]) {
            throw 'Microsoft Graph returned an invalid Conditional Access nextLink.'
        }
        $nextUrl = $link
    }
    return @($policies)
}

function Get-IntendedConsentCollection {
    param([AllowEmptyCollection()][object[]]$Current)
    $selfPolicies = @($Current | Where-Object { $_ -like 'managePermissionGrantsForSelf.*' })
    if ($selfPolicies.Count -eq 0) { return $Current }
    # Microsoft maintains these two built-in policies and starts new tenants on them.
    # The first already requires an administrator for reading mail, calendars, chats,
    # and all files or sites. Default-low could allow some of these again if the tenant
    # classified them as low impact, so leave both policies unchanged.
    $managed = @('managePermissionGrantsForSelf.microsoft-user-default-recommended',
        'managePermissionGrantsForSelf.microsoft-user-default-allow-consent-apps')
    if (@($selfPolicies | Where-Object { $_ -notin $managed }).Count -eq 0) { return $Current }
    $supported = @('managePermissionGrantsForSelf.microsoft-user-default-legacy',
        'managePermissionGrantsForSelf.microsoft-user-default-low')
    if (@($selfPolicies | Where-Object { $_ -notin $supported }).Count -gt 0) {
        throw 'Custom user-consent policy detected; review its restrictions before changing it. No changes applied.'
    }
    # Preserve disabled user consent and every unrelated grant policy. Switching
    # a custom, possibly narrower policy to default-low could broaden access.
    return @($Current | Where-Object { $_ -notlike 'managePermissionGrantsForSelf.*' }) +
        'managePermissionGrantsForSelf.microsoft-user-default-low'
}

function Assert-ExactTenantConfirmation {
    param(
        [Parameter(Mandatory)]
        [string]$ActualTenantId,

        [AllowEmptyString()]
        [string]$ConfirmedTenantId,

        [switch]$Preview
    )

    $parsed = [guid]::Empty
    $validConfirmation =
        -not [string]::IsNullOrWhiteSpace($ConfirmedTenantId) -and
        [guid]::TryParse($ConfirmedTenantId, [ref]$parsed) -and
        $parsed -ne [guid]::Empty -and
        $ConfirmedTenantId -ieq $ActualTenantId

    if (-not $validConfirmation) {
        if ($Preview) {
            Write-Host "  [WHATIF] Apply/rollback would require -ConfirmTenantId '$ActualTenantId'." -ForegroundColor DarkYellow
            return $false
        }
        throw "Tenant confirmation failed. Re-run with -ConfirmTenantId '$ActualTenantId' after verifying the active tenant."
    }
    return $true
}

function Assert-ReviewedExclusions {
    param(
        [AllowNull()][string[]]$UserIds,
        [switch]$Preview
    )

    $normalized = @(Get-NormalizedStringArray $UserIds)
    $invalid = @(
        $normalized | Where-Object {
            $candidate = [guid]::Empty
            -not [guid]::TryParse($_, [ref]$candidate) -or $candidate -eq [guid]::Empty
        }
    )
    if ($normalized.Count -eq 0 -or $invalid.Count -gt 0 -or @($UserIds | Where-Object { [string]::IsNullOrWhiteSpace($_) }).Count -gt 0) {
        if ($Preview) {
            Write-Host '  [WHATIF] Actual apply would require at least one reviewed, non-zero emergency-access object GUID.' -ForegroundColor DarkYellow
            return @()
        }
        throw 'Apply requires at least one reviewed emergency-access object GUID in -ExcludedUserIds; empty, zero, and non-GUID values fail closed.'
    }
    return $normalized
}

function New-ConditionalAccessPolicyBody {
    param([string[]]$Exclusions)

    return [ordered]@{
        displayName = $CaDisplayName
        state = 'enabledForReportingButNotEnforced'
        conditions = [ordered]@{
            users = [ordered]@{
                includeUsers = @('All')
                excludeUsers = @($Exclusions)
            }
            applications = [ordered]@{
                includeApplications = @('All')
            }
            clientAppTypes = @('all')
            signInRiskLevels = @('high', 'medium')
        }
        grantControls = [ordered]@{
            operator = 'OR'
            builtInControls = @('mfa')
        }
        sessionControls = [ordered]@{
            signInFrequency = [ordered]@{
                authenticationType = 'primaryAndSecondaryAuthentication'
                frequencyInterval = 'everyTime'
                isEnabled = $true
            }
        }
    }
}

function Assert-NoForeignNameCollision {
    param(
        [object[]]$Policies,
        [AllowNull()][string]$OwnedPolicyId
    )

    $collisions = @(
        $Policies | Where-Object {
            $_.displayName -in @($CaDisplayName, $LegacyCaDisplayName) -and
            ([string]::IsNullOrWhiteSpace($OwnedPolicyId) -or $_.id -ne $OwnedPolicyId)
        }
    )
    if ($collisions.Count -gt 0) {
        $labels = $collisions | ForEach-Object { "$($_.displayName) [$($_.id)]" }
        throw "A same-named Conditional Access policy is not the exact manifest-owned ID. Refusing to adopt or overwrite it: $($labels -join ', ')"
    }
}

function Assert-OwnedPolicyUnchanged {
    param(
        [Parameter(Mandatory)]
        [object]$Policy,
        [Parameter(Mandatory)]
        [string]$ExpectedId,
        [Parameter(Mandatory)]
        [string]$ExpectedHash
    )

    if ($Policy.id -cne $ExpectedId -or $Policy.displayName -cne $CaDisplayName) {
        throw 'Conditional Access policy immutable ID or display name does not match the ownership manifest.'
    }
    $actualHash = Get-ConditionalAccessHash $Policy
    if ($actualHash -cne $ExpectedHash) {
        throw "Conditional Access policy '$ExpectedId' drifted from the manifest-intended content; refusing to update or delete it."
    }
}

function Invoke-HardeningRollback {
    param(
        [Parameter(Mandatory)]
        [object]$Manifest,
        [Parameter(Mandatory)]
        [object]$AuthorizationPolicy,
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$AllPolicies,
        [Parameter(Mandatory)]
        [string]$ResolvedManifestPath
    )

    $ownedPolicyId = [string]$Manifest.conditionalAccess.id
    Assert-NoForeignNameCollision -Policies $AllPolicies -OwnedPolicyId $ownedPolicyId
    $ownedPolicy = if (-not [string]::IsNullOrWhiteSpace($ownedPolicyId)) {
        Get-ExactConditionalAccessPolicy $ownedPolicyId
    } else {
        $null
    }
    if (-not [string]::IsNullOrWhiteSpace($ownedPolicyId) -and -not $ownedPolicy) {
        throw "Graph omitted manifest-owned Conditional Access policy '$ownedPolicyId'; refusing rollback."
    }
    if ($ownedPolicy) {
        Assert-OwnedPolicyUnchanged `
            -Policy $ownedPolicy `
            -ExpectedId $ownedPolicyId `
            -ExpectedHash ([string]$Manifest.conditionalAccess.intendedHash)
    }

    $currentConsent = @($AuthorizationPolicy.defaultUserRolePermissions.permissionGrantPoliciesAssigned)
    $originalConsent = @($Manifest.authorizationPolicy.originalPermissionGrantPoliciesAssigned)
    $intendedConsent = @($Manifest.authorizationPolicy.intendedPermissionGrantPoliciesAssigned)
    $consentState = Get-ConsentCollectionState `
        -Current $currentConsent `
        -Original $originalConsent `
        -Intended $intendedConsent `
        -Operation 'rollback'

    if ($WhatIfPreference) {
        Write-Host '  [WHATIF] Would restore the exact captured consent-policy collection.' -ForegroundColor DarkYellow
        if ($ownedPolicy) {
            Write-Host "  [WHATIF] Would delete exact CA policy ID $ownedPolicyId after the drift check." -ForegroundColor DarkYellow
        }
        return
    }

    if ($consentState -eq 'intended') {
        if (-not $PSCmdlet.ShouldProcess(
            'Authorization Policy',
            'Restore exact captured permissionGrantPoliciesAssigned collection'
        )) {
            throw 'Consent-policy rollback was declined; the CA policy and manifest were left intact.'
        }
        $restoreBody = [ordered]@{
            defaultUserRolePermissions = [ordered]@{
                permissionGrantPoliciesAssigned = @($originalConsent)
            }
        } | ConvertTo-Json -Depth 8
        $preRestoreAuthorizationPolicy = Get-AuthorizationPolicy
        $preRestoreConsentState = Get-ConsentCollectionState `
            -Current @($preRestoreAuthorizationPolicy.defaultUserRolePermissions.permissionGrantPoliciesAssigned) `
            -Original $originalConsent `
            -Intended $intendedConsent `
            -Operation 'rollback'
        if ($preRestoreConsentState -eq 'intended') {
            $null = Invoke-GraphJsonRequest `
                -Method PATCH `
                -Url $AuthorizationPolicyUrl `
                -JsonBody $restoreBody
            $Manifest.state = 'rollback-consent-restored'
            Write-OwnerOnlyManifest -Manifest $Manifest -Path $ResolvedManifestPath
        }
    }

    # Verify the consent surface actually reached the exact original collection
    # before removing the independent CA control.
    $verifiedAuthorizationPolicy = Get-AuthorizationPolicy
    $verifiedConsentState = Get-ConsentCollectionState `
        -Current @($verifiedAuthorizationPolicy.defaultUserRolePermissions.permissionGrantPoliciesAssigned) `
        -Original $originalConsent `
        -Intended $intendedConsent `
        -Operation 'CA-policy deletion'
    if ($verifiedConsentState -notin @('original', 'both')) {
        throw 'Consent rollback was not observable as the exact original collection; refusing to delete the CA policy.'
    }

    if ($ownedPolicy) {
        # Re-read immediately before deletion so a change after the initial
        # preflight cannot be deleted under a stale hash decision.
        $ownedPolicy = Get-ExactConditionalAccessPolicy $ownedPolicyId
        if (-not $ownedPolicy) {
            throw "Graph omitted manifest-owned Conditional Access policy '$ownedPolicyId' immediately before deletion; refusing rollback."
        }
        Assert-OwnedPolicyUnchanged `
            -Policy $ownedPolicy `
            -ExpectedId $ownedPolicyId `
            -ExpectedHash ([string]$Manifest.conditionalAccess.intendedHash)
        if (-not $PSCmdlet.ShouldProcess(
            "Conditional Access policy $ownedPolicyId",
            'Delete exact manifest-owned policy'
        )) {
            throw 'CA-policy deletion was declined; the manifest was retained for an exact retry.'
        }
        try {
            $null = Invoke-GraphJsonRequest `
                -Method DELETE `
                -Url "$ConditionalAccessPoliciesUrl/$ownedPolicyId"
        } catch {
            $Manifest.state = 'rollback-consent-restored-ca-delete-failed'
            $Manifest.lastError = $_.Exception.Message
            Write-OwnerOnlyManifest -Manifest $Manifest -Path $ResolvedManifestPath
            throw
        }
    }

    $Manifest.state = 'rolled-back'
    $Manifest.rolledBackAtUtc = [DateTime]::UtcNow.ToString('o')
    $Manifest.lastError = $null
    Write-OwnerOnlyManifest -Manifest $Manifest -Path $ResolvedManifestPath
    Write-Host '  Restored captured consent settings and removed only the exact owned CA policy.' -ForegroundColor Green
}

Write-Host "`n=== OAuth Hardening Configuration ===" -ForegroundColor Cyan
Write-Host "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"

$account = Invoke-AzChecked account show 2>$null | ConvertFrom-Json
$actualTenantId = [string]$account.tenantId
if ([string]::IsNullOrWhiteSpace($actualTenantId)) {
    throw 'Azure CLI did not return an active Entra tenant. Run az login and select the intended subscription.'
}
$tenantConfirmed = Assert-ExactTenantConfirmation `
    -ActualTenantId $actualTenantId `
    -ConfirmedTenantId $ConfirmTenantId `
    -Preview:$WhatIfPreference
Write-Host "Tenant: $actualTenantId"

$resolvedManifestPath = [System.IO.Path]::GetFullPath($ManifestPath)
$manifest = Read-OwnershipManifest -Path $resolvedManifestPath
if ($manifest -and [string]$manifest.tenantId -cne $actualTenantId) {
    throw "Manifest tenant '$($manifest.tenantId)' does not match active tenant '$actualTenantId'."
}
if ($manifest -and $manifest.state -eq 'ca-create-uncertain') {
    throw 'A prior CA create request has an uncertain outcome. Inspect Conditional Access by immutable ID/audit history; neither apply nor rollback can continue until ownership is resolved.'
}
if ($manifest) {
    $validStates = @('prepared', 'applied')
    if ($Rollback) {
        $validStates += @('rollback-consent-restored', 'rollback-consent-restored-ca-delete-failed', 'rolled-back')
    }
    if ($manifest.state -cnotin $validStates) {
        throw 'Interrupted or unknown manifest state. Reconcile ownership and policy history manually before any changes.'
    }
    $caId = [guid]::Empty
    if ($manifest.state -ceq 'prepared') {
        if ($null -ne $manifest.conditionalAccess.id) { throw 'Prepared manifest contains an unexpected CA ID.' }
    } elseif ($manifest.state -cne 'rolled-back' -and (
        $manifest.conditionalAccess.id -isnot [string] -or
        -not [guid]::TryParseExact($manifest.conditionalAccess.id, 'D', [ref]$caId) -or $caId -eq [guid]::Empty
    )) { throw 'Manifest is missing a valid owned Conditional Access policy ID.' }
}
if ($Rollback -and $manifest -and $manifest.state -eq 'rolled-back') {
    Write-Host "  Manifest '$resolvedManifestPath' already records a completed rollback; no cloud changes are needed." -ForegroundColor Green
    return
}

$authorizationPolicy = Get-AuthorizationPolicy
$allPolicies = @(Get-AllConditionalAccessPolicies)

if ($Rollback) {
    if (-not $manifest) {
        throw "Rollback requires the owner-only manifest '$resolvedManifestPath'."
    }
    if (-not $tenantConfirmed -and $WhatIfPreference) {
        Write-Host '  [WHATIF] Tenant confirmation is missing; no rollback can be applied.' -ForegroundColor DarkYellow
    }
    Invoke-HardeningRollback `
        -Manifest $manifest `
        -AuthorizationPolicy $authorizationPolicy `
        -AllPolicies $allPolicies `
        -ResolvedManifestPath $resolvedManifestPath
    return
}

$reviewedExclusions = @(Assert-ReviewedExclusions `
    -UserIds $ExcludedUserIds `
    -Preview:$WhatIfPreference)
$caPolicyObject = New-ConditionalAccessPolicyBody -Exclusions $reviewedExclusions
$caPolicyJson = $caPolicyObject | ConvertTo-Json -Depth 20
$caPolicyHash = Get-ConditionalAccessHash $caPolicyObject

$currentConsent = @(
    $authorizationPolicy.defaultUserRolePermissions.permissionGrantPoliciesAssigned
)
$intendedConsent = @(Get-IntendedConsentCollection -Current $currentConsent)
$intendedConsent = @(Get-NormalizedStringArray $intendedConsent)

if ($manifest) {
    if ($manifest.state -eq 'rolled-back') {
        throw "Manifest '$resolvedManifestPath' is a completed rollback record. Archive it and choose a new manifest path for a new apply operation."
    }
    $safeIntended = @(Get-IntendedConsentCollection -Current @($manifest.authorizationPolicy.originalPermissionGrantPoliciesAssigned))
    if (-not (Test-EquivalentStringArrays $safeIntended $manifest.authorizationPolicy.intendedPermissionGrantPoliciesAssigned)) {
        throw 'Existing manifest would widen or discard consent settings under the current contract. Use its reviewed rollback before starting a new apply.'
    }
    if (-not (Test-EquivalentStringArrays $manifest.conditionalAccess.excludedUserIds $reviewedExclusions)) {
        throw 'ExcludedUserIds differ from the immutable ownership manifest. Roll back first; do not mutate an owned CA policy in place.'
    }
    if ([string]$manifest.conditionalAccess.intendedHash -cne $caPolicyHash) {
        throw 'The intended Conditional Access content differs from the ownership manifest. Roll back first; do not update the owned policy in place.'
    }
} else {
    Assert-NoForeignNameCollision -Policies $allPolicies -OwnedPolicyId $null
    $manifest = [pscustomobject]@{
        schemaVersion = $ManifestSchemaVersion
        owner = $ManifestOwner
        tenantId = $actualTenantId
        createdAtUtc = [DateTime]::UtcNow.ToString('o')
        updatedAtUtc = [DateTime]::UtcNow.ToString('o')
        appliedAtUtc = $null
        rolledBackAtUtc = $null
        state = 'prepared'
        authorizationPolicy = [pscustomobject]@{
            id = [string]$authorizationPolicy.id
            originalPermissionGrantPoliciesAssigned = @($currentConsent)
            intendedPermissionGrantPoliciesAssigned = @($intendedConsent)
            intendedHash = Get-Sha256Hex (
                ConvertTo-Json -InputObject @($intendedConsent) -Compress
            )
        }
        conditionalAccess = [pscustomobject]@{
            displayName = $CaDisplayName
            id = $null
            intendedHash = $caPolicyHash
            excludedUserIds = @($reviewedExclusions)
        }
        removedPolicyIds = @()
        lastError = $null
    }
}

$ownedPolicyId = [string]$manifest.conditionalAccess.id
Assert-NoForeignNameCollision -Policies $allPolicies -OwnedPolicyId $ownedPolicyId
$ownedPolicy = if (-not [string]::IsNullOrWhiteSpace($ownedPolicyId)) {
    Get-ExactConditionalAccessPolicy $ownedPolicyId
} else {
    $null
}
if (-not [string]::IsNullOrWhiteSpace($ownedPolicyId) -and -not $ownedPolicy) {
    throw "Graph omitted manifest-owned Conditional Access policy '$ownedPolicyId'; refusing apply."
}
if ($ownedPolicy) {
    Assert-OwnedPolicyUnchanged `
        -Policy $ownedPolicy `
        -ExpectedId $ownedPolicyId `
        -ExpectedHash ([string]$manifest.conditionalAccess.intendedHash)
}

$manifestOriginalConsent = @(
    $manifest.authorizationPolicy.originalPermissionGrantPoliciesAssigned
)
$manifestIntendedConsent = @(
    $manifest.authorizationPolicy.intendedPermissionGrantPoliciesAssigned
)
$consentState = Get-ConsentCollectionState `
    -Current $currentConsent `
    -Original $manifestOriginalConsent `
    -Intended $manifestIntendedConsent `
    -Operation 'apply'

if ($WhatIfPreference) {
    Write-Host "  [WHATIF] Would persist owner-only manifest: $resolvedManifestPath" -ForegroundColor DarkYellow
    Write-Host '  [WHATIF] Would create, never adopt, one report-only CA policy and record its exact ID.' -ForegroundColor DarkYellow
    if ($consentState -eq 'original') {
        Write-Host '  [WHATIF] Would then restrict user consent while preserving owned-resource grants.' -ForegroundColor DarkYellow
    } else {
        Write-Host '  [WHATIF] Would leave the user-consent policy unchanged.' -ForegroundColor DarkYellow
    }
    return
}

if (-not $tenantConfirmed) {
    throw 'Tenant confirmation is required before cloud writes.'
}

# This is deliberately before the first Graph mutation. Graph assigns CA policy
# IDs server-side; the prepared manifest records null, then the exact returned ID
# is atomically persisted before the authorization-policy write.
Write-OwnerOnlyManifest -Manifest $manifest -Path $resolvedManifestPath

# Obtain both approvals before a new CA policy can be created. A decline
# leaves a prepared receipt, never an interrupted ca-created rollback state.
$consentApproved = $false
if ($consentState -eq 'original') {
    if (-not $PSCmdlet.ShouldProcess(
        'Tenant authorization policy',
        'Restrict user consent to the reviewed default-low collection after verifying the report-only CA policy'
    )) {
        throw 'Consent-policy update was declined. No Graph policy changes were attempted in this run.'
    }
    $consentApproved = $true
}

if (-not $ownedPolicy) {
    if (-not $PSCmdlet.ShouldProcess('Conditional Access', "Create new policy: $CaDisplayName")) {
        throw 'CA-policy creation was declined; no tenant policy was changed.'
    }
    # A process interruption during POST must never authorize another creation.
    $manifest.state = 'ca-create-uncertain'
    Write-OwnerOnlyManifest -Manifest $manifest -Path $resolvedManifestPath
    $createdPolicyId = $null
    try {
        $created = Invoke-GraphJsonRequest `
            -Method POST `
            -Url $ConditionalAccessPoliciesUrl `
            -JsonBody $caPolicyJson | ConvertFrom-Json
        $parsedCreatedId = [guid]::Empty
        if (-not [guid]::TryParse([string]$created.id, [ref]$parsedCreatedId) -or $parsedCreatedId -eq [guid]::Empty) {
            throw 'Graph did not return a valid immutable ID of the created Conditional Access policy.'
        }
        $createdPolicyId = [string]$created.id
        $manifest.conditionalAccess.id = $createdPolicyId
        $manifest.state = 'ca-created'
        $manifest.lastError = $null
        Write-OwnerOnlyManifest -Manifest $manifest -Path $resolvedManifestPath
        $ownedPolicyId = $createdPolicyId
        $ownedPolicy = Get-ExactConditionalAccessPolicy $ownedPolicyId
        Assert-OwnedPolicyUnchanged `
            -Policy $ownedPolicy `
            -ExpectedId $ownedPolicyId `
            -ExpectedHash ([string]$manifest.conditionalAccess.intendedHash)
    } catch {
        $manifest.state = if ($createdPolicyId) { 'ca-create-uncertain' }
            elseif ($_.Exception.Data['DefinitiveRejection'] -eq $true) { 'prepared' }
            else { 'ca-create-uncertain' }
        $manifest.lastError = $_.Exception.Message
        if ($createdPolicyId) {
            # An uncertain read, a content change or a persistence failure is
            # never permission to delete. Preserve the ID even if saving fails.
            $manifest.conditionalAccess.id = $createdPolicyId
            Write-Warning "CA creation requires manual reconciliation for ID $createdPolicyId. No automatic deletion attempted."
        }
        try {
            Write-OwnerOnlyManifest -Manifest $manifest -Path $resolvedManifestPath
        } catch {
            # The original exception remains the actionable failure.
        }
        throw
    }
    Write-Host "  Created exact owned CA policy ID: $ownedPolicyId" -ForegroundColor Green
}

$latestAuthorizationPolicy = Get-AuthorizationPolicy
$consentState = Get-ConsentCollectionState `
    -Current @($latestAuthorizationPolicy.defaultUserRolePermissions.permissionGrantPoliciesAssigned) `
    -Original $manifestOriginalConsent `
    -Intended $manifestIntendedConsent `
    -Operation 'apply'

if ($consentState -eq 'original') {
    if (-not $consentApproved) {
        throw 'The consent plan changed after review. No consent update was attempted. Inspect the manifest and reconcile the CA policy manually.'
    }
    $consentBody = [ordered]@{
        defaultUserRolePermissions = [ordered]@{
            permissionGrantPoliciesAssigned = @($manifestIntendedConsent)
        }
    } | ConvertTo-Json -Depth 8
    try {
        $preWriteAuthorizationPolicy = Get-AuthorizationPolicy
        $preWriteConsentState = Get-ConsentCollectionState `
            -Current @($preWriteAuthorizationPolicy.defaultUserRolePermissions.permissionGrantPoliciesAssigned) `
            -Original $manifestOriginalConsent `
            -Intended $manifestIntendedConsent `
            -Operation 'apply'
        if ($preWriteConsentState -eq 'original') {
            $null = Invoke-GraphJsonRequest `
                -Method PATCH `
                -Url $AuthorizationPolicyUrl `
                -JsonBody $consentBody
        }

        $postWriteAuthorizationPolicy = Get-AuthorizationPolicy
        $postWriteConsentState = Get-ConsentCollectionState `
            -Current @($postWriteAuthorizationPolicy.defaultUserRolePermissions.permissionGrantPoliciesAssigned) `
            -Original $manifestOriginalConsent `
            -Intended $manifestIntendedConsent `
            -Operation 'apply verification'
        if ($postWriteConsentState -notin @('intended', 'both')) {
            throw 'Consent update was not observable as the exact intended collection.'
        }
    } catch {
        $applyError = $_
        $manifest.state = 'consent-update-failed'
        $manifest.lastError = $applyError.Exception.Message
        try {
            $exactPolicy = Get-ExactConditionalAccessPolicy $ownedPolicyId
            if ($exactPolicy) {
                Assert-OwnedPolicyUnchanged `
                    -Policy $exactPolicy `
                    -ExpectedId $ownedPolicyId `
                    -ExpectedHash ([string]$manifest.conditionalAccess.intendedHash)
                $null = Invoke-GraphJsonRequest `
                    -Method DELETE `
                    -Url "$ConditionalAccessPoliciesUrl/$ownedPolicyId"
                $manifest.removedPolicyIds = @($manifest.removedPolicyIds) + $ownedPolicyId
                $manifest.conditionalAccess.id = $null
                $manifest.state = 'prepared'
            }
        } catch {
            $manifest.state = 'consent-update-failed-ca-cleanup-required'
            $manifest.lastError = "$($applyError.Exception.Message) | CA cleanup: $($_.Exception.Message)"
        }
        Write-OwnerOnlyManifest -Manifest $manifest -Path $resolvedManifestPath
        throw $applyError
    }
}

$finalAuthorizationPolicy = Get-AuthorizationPolicy
$finalConsentState = Get-ConsentCollectionState `
    -Current @($finalAuthorizationPolicy.defaultUserRolePermissions.permissionGrantPoliciesAssigned) `
    -Original $manifestOriginalConsent `
    -Intended $manifestIntendedConsent `
    -Operation 'apply verification'
if ($finalConsentState -notin @('intended', 'both')) {
    throw 'Consent restriction is not the exact manifest-intended collection; refusing to report success.'
}
$ownedPolicy = Get-ExactConditionalAccessPolicy $ownedPolicyId
Assert-OwnedPolicyUnchanged `
    -Policy $ownedPolicy `
    -ExpectedId $ownedPolicyId `
    -ExpectedHash ([string]$manifest.conditionalAccess.intendedHash)

$manifest.state = 'applied'
$manifest.appliedAtUtc = [DateTime]::UtcNow.ToString('o')
$manifest.lastError = $null
Write-OwnerOnlyManifest -Manifest $manifest -Path $resolvedManifestPath

Write-Host '  User consent matches the reviewed intended collection (disabled consent and Microsoft-managed policies stay unchanged).' -ForegroundColor Green
Write-Host "  CA policy remains report-only; exact ID: $ownedPolicyId" -ForegroundColor Green
Write-Host "  Ownership/rollback manifest: $resolvedManifestPath" -ForegroundColor Green

if ($EnableConsentWorkflow) {
    Write-Host '  Admin consent workflow is configured separately in the Entra admin center:' -ForegroundColor Yellow
    Write-Host '  https://entra.microsoft.com/#view/Microsoft_AAD_IAM/ConsentPoliciesMenuBlade/~/AdminConsentSettings' -ForegroundColor Cyan
}

$legacyPolicies = @($allPolicies | Where-Object {
    $_.displayName -match 'Block.*Legacy' -or $_.displayName -match 'Block.*Basic'
})
if ($legacyPolicies.Count) {
    foreach ($candidate in $legacyPolicies) {
        Write-Warning "Legacy authentication candidate by name only - $($candidate.displayName) ($($candidate.state)). Review client types, grant controls, assignments and exclusions."
    }
} else {
    Write-Warning 'No candidate matched the legacy policy name pattern. Enforcement has not been assessed.'
}
