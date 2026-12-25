"""Offline review regressions: no Azure credentials or cloud requests."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
LOAD = r'''
$ErrorActionPreference='Stop'
$tokens=$null; $errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $env:LAB_ROOT 'hardening/Set-OAuthHardening.ps1'),[ref]$tokens,[ref]$errors)
foreach($definition in $ast.FindAll({param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst]},$false)) {
    Invoke-Expression $definition.Extent.Text
}
$ConditionalAccessPoliciesUrl='https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies'
'''


@unittest.skipUnless(shutil.which('pwsh'), 'PowerShell 7.6 required')
class ReviewRuntimeTests(unittest.TestCase):
    def run_ps(self, source, answers=None):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'test.ps1'
            path.write_text(source, encoding='utf-8')
            result = subprocess.run(['pwsh', '-NoProfile', *([] if answers else ['-NonInteractive']), '-File', str(path)], input=answers,
                env={**os.environ, 'LAB_ROOT': str(ROOT), 'REVIEW_TEMP': directory, 'NATIVE_PYTHON': sys.executable},
                capture_output=True, text=True, timeout=45)
            self.assertEqual(result.returncode, 0, result.stderr or result.stdout)

    def test_combined_tenant_mismatch_and_invalid_exclusions_prevent_all_writes(self):
        self.run_ps(r"""
$global:writes=0
function global:az {
    if (($args -join ' ') -eq 'account show --output json') { return '{"tenantId":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"}' }
    $global:writes++; throw 'Unexpected request'
}
foreach ($tenant in @('','aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb')) {
    $rejected=$false
    try { & (Join-Path $env:LAB_ROOT 'scripts/Deploy-Lab.ps1') -ResourceGroup lab-rg -WorkspaceName lab-law -ApplyHardening -ConfirmTenantId $tenant -ExcludedUserIds @('bad') }
    catch { $rejected=$_.Exception.Message -match 'Tenant confirmation failed|Invalid emergency-access exclusion' }
    if (-not $rejected -or $global:writes) { throw 'Unsafe combined preflight' }
}
""")

    def test_summary_claims_no_consent_restriction_when_the_managed_policy_stays(self):
        # A tenant on Microsoft's two managed consent policies. The run must leave
        # them alone, and the summary must not say that user consent was restricted.
        self.run_ps(r"""
$ErrorActionPreference='Stop'
$global:workspaceId='/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/lab-rg/providers/Microsoft.OperationalInsights/workspaces/lab-law'
$global:policy=$null; $global:patchCount=0; $global:postCount=0
function global:az {
    $global:LASTEXITCODE=0
    $request=$args -join ' '
    if ($request -match '^account show') { return '{"tenantId":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","id":"00000000-0000-0000-0000-000000000000"}' }
    if ($request -match '^monitor log-analytics workspace show') { return (@{id=$global:workspaceId;customerId='11111111-1111-1111-1111-111111111111';location='eastus'} | ConvertTo-Json -Compress) }
    if ($request -match 'onboardingStates') { return '{"value":[{"name":"default"}]}' }
    if ($request -match '^cloud show') { return 'https://management.azure.com/' }
    if ($request -match '--method GET' -and $request -match 'alertRules') { return '{"value":[]}' }
    if ($request -match '^resource list') { return '[]' }
    if ($request -match '--method PUT') {
        $url=[string]$args[([array]::IndexOf($args,'--url')+1)]
        $body=Get-Content -LiteralPath ([string]$args[([array]::IndexOf($args,'--body')+1)]).Substring(1) -Raw | ConvertFrom-Json
        if ($url -match '/(alertRules|workbooks)/([^/?]+)\?') {
            return (@{name=$Matches[2];properties=@{displayName=$body.properties.displayName;enabled=$body.properties.enabled}} | ConvertTo-Json -Compress)
        }
    }
    if ($request -match '--method GET' -and $request -match 'authorizationPolicy') {
        return '{"id":"authorizationPolicy","defaultUserRolePermissions":{"permissionGrantPoliciesAssigned":["ManagePermissionGrantsForSelf.microsoft-user-default-recommended","ManagePermissionGrantsForSelf.microsoft-user-default-allow-consent-apps"]}}'
    }
    if ($request -match '--method GET' -and $request -match 'policies/cccccccc') { return ($global:policy | ConvertTo-Json -Depth 30) }
    if ($request -match '--method GET') { return (@{value=@(if($global:policy){$global:policy})} | ConvertTo-Json -Depth 30) }
    if ($request -match '--method POST') {
        $global:postCount++
        $path=$args[([array]::IndexOf($args,'--body')+1)].Substring(1)
        $global:policy=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
        $global:policy | Add-Member id 'cccccccc-cccc-cccc-cccc-cccccccccccc'
        return ($global:policy | ConvertTo-Json -Depth 30)
    }
    if ($request -match '--method PATCH') { $global:patchCount++; throw 'A Microsoft-managed consent policy was changed' }
    throw 'Unexpected fixture call'
}
$output=& (Join-Path $env:LAB_ROOT 'scripts/Deploy-Lab.ps1') -Confirm:$false -ResourceGroup lab-rg -WorkspaceName lab-law -SkipAudit `
    -ApplyHardening -ConfirmTenantId 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' -ExcludedUserIds @('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb') `
    -HardeningManifestPath (Join-Path $env:REVIEW_TEMP 'manifest.json') 6>&1 3>$null | Out-String
if ($global:patchCount -or $global:postCount -ne 1) { throw 'Hardening did not leave the managed consent policy alone' }
if ($output -notmatch 'Deployment complete!' -or $output -notmatch 'Microsoft-managed policies stay unchanged') { throw "Hardening did not finish: $output" }
if ($output -match 'User consent restricted') { throw 'Summary reports a consent restriction that was not made' }
if ($output -notmatch 'Hardening:\s+CA policy \(report-only\)\. User consent changes only if the tenant used the old open default, microsoft-user-default-legacy\. See step 3\.') {
    throw "Summary does not say what happened to user consent: $output"
}
""")

    def test_authorization_policy_shape(self):
        self.run_ps(LOAD+r"""
function Invoke-AzChecked { return $script:body }
foreach ($script:body in @(
    '{}', '{"id":"wrong","defaultUserRolePermissions":{"permissionGrantPoliciesAssigned":[]}}',
    '{"id":"authorizationPolicy","defaultUserRolePermissions":{}}',
    '{"id":"authorizationPolicy","defaultUserRolePermissions":{"permissionGrantPoliciesAssigned":[""]}}',
    '{"id":"authorizationPolicy","defaultUserRolePermissions":{"permissionGrantPoliciesAssigned":"one"}}'
)) {
    $rejected=$false
    try { $null=Get-AuthorizationPolicy } catch { $rejected=$true }
    if (-not $rejected) { throw 'Accepted incomplete policy' }
}
""")

    def test_disabled_and_owned_resource_consent_are_preserved_custom_is_not_widened(self):
        self.run_ps(LOAD+r'''
if (@(Get-IntendedConsentCollection -Current @()).Count -ne 0) { throw 'Disabled consent was enabled' }
$owner='managePermissionGrantsForOwnedResource.custom'
if ((@(Get-IntendedConsentCollection -Current @($owner)) -join ',') -ne $owner) { throw 'Resource-owned grant changed' }
$result=@(Get-IntendedConsentCollection -Current @($owner,'managePermissionGrantsForSelf.microsoft-user-default-legacy'))
if ($result.Count -ne 2 -or $result -notcontains $owner -or $result -notcontains 'managePermissionGrantsForSelf.microsoft-user-default-low') { throw 'Known default restriction wrong' }
$managed=@($owner,'ManagePermissionGrantsForSelf.microsoft-user-default-recommended','ManagePermissionGrantsForSelf.microsoft-user-default-allow-consent-apps')
if ((@(Get-IntendedConsentCollection -Current $managed) -join ',') -ne ($managed -join ',')) { throw 'Microsoft-managed consent policy changed' }
$failed=$false
try { Get-IntendedConsentCollection -Current @('managePermissionGrantsForSelf.custom-restrictive') } catch { $failed=$true }
if (-not $failed) { throw 'Custom policy was widened' }
''')

    def test_ca_page_shapes_ids_and_continuation_are_validated_before_following(self):
        self.run_ps(LOAD+r'''
$global:readCount=0
function Invoke-AzChecked { $global:readCount++; return $global:response }
foreach($response in @('{"value":null}','{"value":{}}','{}','{"value":[{}]}',
    '{"value":[],"@odata.nextLink":{}}',
    '{"value":[],"@odata.nextLink":"https://graph.microsoft.com:444/v1.0/identity/conditionalAccess/policies"}',
    '{"value":[],"@odata.nextLink":"https://graph.microsoft.com/v1.0/users"}',
    '{"value":[],"@odata.nextLink":"https://user@graph.microsoft.com/v1.0/identity/conditionalAccess/policies"}',
    '{"value":[],"@odata.nextLink":"https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies"}')) {
    $global:response=$response; $global:readCount=0; $failed=$false
    try { Get-AllConditionalAccessPolicies } catch { $failed=$true }
    if (-not $failed -or $global:readCount -ne 1) { throw "Invalid CA page accepted or followed: $response" }
}
$global:response='{"value":[]}'
if (@(Get-AllConditionalAccessPolicies).Count -ne 0) { throw 'Empty CA collection invalid' }
''')

    def test_prepared_manifest_with_empty_ca_inventory_can_finish_no_write_rollback(self):
        self.run_ps('[CmdletBinding(SupportsShouldProcess)] param()\n'+LOAD+r'''
function Get-AuthorizationPolicy { return @{defaultUserRolePermissions=@{permissionGrantPoliciesAssigned=@()}} }
function Write-OwnerOnlyManifest { param($Manifest,$Path) }
function Invoke-GraphJsonRequest { throw 'Empty rollback attempted mutation' }
$manifest=[pscustomobject]@{conditionalAccess=@{id=$null};authorizationPolicy=@{originalPermissionGrantPoliciesAssigned=@();intendedPermissionGrantPoliciesAssigned=@()};state='prepared';lastError=$null;rolledBackAtUtc=$null}
Invoke-HardeningRollback -Manifest $manifest -AuthorizationPolicy (Get-AuthorizationPolicy) -AllPolicies @() -ResolvedManifestPath 'unused.json'
if ($manifest.state -ne 'rolled-back') { throw 'Prepared empty manifest did not finish' }
''')

    def test_native_transport_preserves_url_arguments_and_classifies_only_explicit_rejections(self):
        self.run_ps(r'''
$ErrorActionPreference='Stop'
. (Join-Path $env:LAB_ROOT 'scripts/Invoke-AzChecked.ps1')
function Get-Command { param($Name,$ErrorAction) return @{CommandType='Application';Source=$env:NATIVE_PYTHON} }
$url='https://graph.microsoft.com/v1.0/applications?$top=999&$select=id,appId'
$json=Invoke-AzChecked '-c' 'import json,sys; print(json.dumps(sys.argv[1:]))' $url 'quote " with spaces' | ConvertFrom-Json
if ($json[0] -cne $url -or $json[1] -cne 'quote " with spaces') { throw 'Native argument boundary changed' }
foreach($reason in @('Bad Request','Unauthorized','Forbidden','Internal Server Error','Gateway Timeout','timeout')) {
    $message=if($reason -eq 'timeout') {'connection timeout'} else {$reason+'({"error":{"code":"FixtureCode","message":"private-body"}})'}
    $failed=$null
    try { Invoke-AzChecked '-c' 'import sys; print(sys.argv[1],file=sys.stderr); sys.exit(1)' $message } catch { $failed=$_.Exception }
    if (-not $failed -or $failed.Message -match 'private-body') { throw 'Native failure escaped or leaked' }
    $expected=$reason -in @('Bad Request','Unauthorized','Forbidden')
    if ($failed.Data['DefinitiveRejection'] -ne $expected) { throw "Wrong rejection class for $reason" }
}
''')

    def test_private_report_is_atomic_and_permissions_precede_sensitive_content(self):
        self.run_ps(r'''
$ErrorActionPreference='Stop'
. (Join-Path $env:LAB_ROOT 'scripts/Private-Report.ps1')
$path=Join-Path $env:REVIEW_TEMP 'report.csv'
Write-OwnerOnlyReport -Path $path -Content 'first'
Write-OwnerOnlyReport -Path $path -Content 'second'
if ([IO.File]::ReadAllText($path) -ne 'second') { throw 'Private replacement failed' }
if ($IsWindows) {
    $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $other=@((Get-Acl -LiteralPath $path).Access | Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -ne $sid })
    if ($other.Count) { throw 'Report readable by other principals' }
} elseif (([int][IO.File]::GetUnixFileMode($path) -band 63) -ne 0) { throw 'Report has non-owner permissions' }
function New-OwnerOnlyFileStream { throw 'simulated private creation failure' }
try { Write-OwnerOnlyReport -Path $path -Content 'must-not-replace' } catch {}
if ([IO.File]::ReadAllText($path) -ne 'second') { throw 'Failed private write replaced report' }
''')

    def test_private_file_has_owner_only_os_permissions_at_creation(self):
        self.run_ps(r'''
$ErrorActionPreference='Stop'
. (Join-Path $env:LAB_ROOT 'scripts/Private-Report.ps1')
$path=Join-Path $env:REVIEW_TEMP 'initial-mode.csv'
function Set-OwnerOnlyFilePermissions { throw 'Initial privacy must not depend on later chmod/ACL updates' }
$stream=New-OwnerOnlyFileStream -Path $path
try {
    # Inspect the actual OS ACL/mode before any content or permission update.
    if ($IsWindows) {
        $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $acl=Get-Acl -LiteralPath $path
        if (-not $acl.AreAccessRulesProtected) { throw 'Initial ACL inherits access' }
        $other=@($acl.Access | Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -ne $sid })
        if ($other.Count) { throw 'Initial ACL grants another principal access' }
    } else {
        $mode=[int][IO.File]::GetUnixFileMode($path)
        if ($mode -ne 384) { throw "Initial mode is not 0600: $mode" }
    }
    $stream.WriteByte(65)
} finally { $stream.Dispose() }
if ([IO.File]::ReadAllText($path) -ne 'A') { throw 'Private stream not writable' }
$failed=$false
try { New-OwnerOnlyFileStream -Path $path } catch { $failed=$true }
if (-not $failed -or [IO.File]::ReadAllText($path) -ne 'A') { throw 'CreateNew overwrote an existing file' }
''')

    def test_post_create_drift_and_read_failure_prevent_deletion(self):
        self.run_ps(r'''
$ErrorActionPreference='Stop'
$global:policy=$null; $global:patchCount=0; $global:postCount=0; $global:deleteCount=0
function global:az {
    $global:LASTEXITCODE=0
    $request=$args -join ' '
    if ($request -match '^account show') { return '{"tenantId":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"}' }
    if ($request -match '--method GET' -and $request -match 'authorizationPolicy') {
        return '{"id":"authorizationPolicy","defaultUserRolePermissions":{"permissionGrantPoliciesAssigned":[]}}'
    }
    if ($request -match '--method GET' -and $request -match 'policies/cccccccc') { if ($global:fault -eq 'failed') { throw 'Read failed' }; $global:policy.state='enabled'; return ($global:policy | ConvertTo-Json -Depth 30) }
    if ($request -match '--method GET') { return (@{value=@(if($global:policy){$global:policy})} | ConvertTo-Json -Depth 30) }
    if ($request -match '--method POST') {
        $global:postCount++
        $path=$args[([array]::IndexOf($args,'--body')+1)].Substring(1)
        $global:policy=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
        $global:policy | Add-Member id 'cccccccc-cccc-cccc-cccc-cccccccccccc'
        return ($global:policy | ConvertTo-Json -Depth 30)
    }
    if ($request -match '--method DELETE') { $global:deleteCount++; $global:policy=$null; return }
    if ($request -match '--method PATCH') { $global:patchCount++; throw 'Disabled consent was changed' }
    throw 'Unexpected fixture call'
}
$script=Join-Path $env:LAB_ROOT 'hardening/Set-OAuthHardening.ps1'
$path=Join-Path $env:REVIEW_TEMP 'manifest.json'
foreach ($global:fault in @('failed','drift')) {
    $global:policy=$null
    $path=Join-Path $env:REVIEW_TEMP "$global:fault.json"
    $failed=$false
    try { & $script -Confirm:$false -ManifestPath $path -ConfirmTenantId 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' -ExcludedUserIds @('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb') }
    catch { $failed=$true }
    $record=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    if (-not $failed -or $global:deleteCount -or $global:patchCount -or $record.state -ne 'ca-create-uncertain' -or $record.conditionalAccess.id -ne 'cccccccc-cccc-cccc-cccc-cccccccccccc') { throw 'Failed to preserve uncertain creation' }
}
''')

    def test_tenant_consent_decline_never_strands_a_new_policy(self):
        self.run_ps(r"""
$ErrorActionPreference='Stop'
$global:writes=0
function global:az {
    $global:LASTEXITCODE=0
    $request=$args -join ' '
    if ($request -match '^account show') { return '{"tenantId":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"}' }
    if ($request -match '--method GET' -and $request -match 'authorizationPolicy') {
        return '{"id":"authorizationPolicy","defaultUserRolePermissions":{"permissionGrantPoliciesAssigned":["managePermissionGrantsForSelf.microsoft-user-default-legacy"]}}'
    }
    if ($request -match '--method GET') { return '{"value":[]}' }
    $global:writes++
    throw 'Unexpected mutation'
}
$script=Join-Path $env:LAB_ROOT 'hardening/Set-OAuthHardening.ps1'
$path=Join-Path $env:REVIEW_TEMP 'manifest.json'
$declined=$false
try { & $script -ManifestPath $path -ConfirmTenantId 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' -ExcludedUserIds @('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb') }
catch { $declined=$_.Exception.Message -match 'Consent-policy update was declined' }
$record=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
if (-not $declined -or $global:writes -or $record.state -ne 'prepared' -or $record.conditionalAccess.id) {
    throw 'Consent approval did not precede Graph writes.'
}
""", answers="n\n")

    def test_disabled_consent_survives_full_apply_rerun_and_rollback(self):
        self.run_ps(r'''
$ErrorActionPreference='Stop'
$global:policy=$null; $global:patchCount=0; $global:postCount=0; $global:deleteCount=0
function global:az {
    $global:LASTEXITCODE=0
    $request=$args -join ' '
    if ($request -match '^account show') { return '{"tenantId":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"}' }
    if ($request -match '--method GET' -and $request -match 'authorizationPolicy') {
        return '{"id":"authorizationPolicy","defaultUserRolePermissions":{"permissionGrantPoliciesAssigned":[]}}'
    }
    if ($request -match '--method GET' -and $request -match 'policies/cccccccc') { return ($global:policy | ConvertTo-Json -Depth 30) }
    if ($request -match '--method GET') { return (@{value=@(if($global:policy){$global:policy})} | ConvertTo-Json -Depth 30) }
    if ($request -match '--method POST') {
        $global:postCount++
        $path=$args[([array]::IndexOf($args,'--body')+1)].Substring(1)
        $global:policy=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
        $global:policy | Add-Member id 'cccccccc-cccc-cccc-cccc-cccccccccccc'
        return ($global:policy | ConvertTo-Json -Depth 30)
    }
    if ($request -match '--method DELETE') { $global:deleteCount++; $global:policy=$null; return }
    if ($request -match '--method PATCH') { $global:patchCount++; throw 'Disabled consent was changed' }
    throw 'Unexpected fixture call'
}
$script=Join-Path $env:LAB_ROOT 'hardening/Set-OAuthHardening.ps1'
$path=Join-Path $env:REVIEW_TEMP 'manifest.json'
1..2 | ForEach-Object { & $script -Confirm:$false -ManifestPath $path -ConfirmTenantId 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' -ExcludedUserIds @('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb') }
$manifest=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
if ($manifest.authorizationPolicy.intendedPermissionGrantPoliciesAssigned.Count -ne 0 -or $global:postCount -ne 1 -or $global:patchCount -ne 0) { throw 'Disabled consent or idempotent apply failed' }
$validManifest=[IO.File]::ReadAllText($path)
foreach ($case in @('malformed','interrupted','unknown')) {
    $record=$validManifest | ConvertFrom-Json
    if ($case -eq 'malformed') { $record.authorizationPolicy.originalPermissionGrantPoliciesAssigned=$null }
    elseif ($case -eq 'interrupted') { $record.state='ca-created' }
    else { $record.state='unexpected' }
    [IO.File]::WriteAllText($path,($record | ConvertTo-Json -Depth 20))
    $failed=$false
    try { & $script -Confirm:$false -ManifestPath $path -ConfirmTenantId 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' -Rollback } catch { $failed=$true }
    if (-not $failed -or $global:deleteCount -or $global:patchCount) { throw 'Unsafe rollback' }
}
[IO.File]::WriteAllText($path,$validManifest)
& $script -Confirm:$false -ManifestPath $path -ConfirmTenantId 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' -Rollback
if ($global:deleteCount -ne 1 -or $global:patchCount -ne 0) { throw 'Disabled consent rollback changed state' }
''')

    def test_definitive_native_rejection_leaves_prepared_manifest(self):
        self.run_ps(r'''
$ErrorActionPreference='Stop'
function global:az {
    $global:LASTEXITCODE=0
    $request=$args -join ' '
    if ($request -match '^account show') { return '{"tenantId":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"}' }
    if ($request -match '--method GET' -and $request -match 'authorizationPolicy') { return '{"id":"authorizationPolicy","defaultUserRolePermissions":{"permissionGrantPoliciesAssigned":[]}}' }
    if ($request -match '--method GET') { return '{"value":[]}' }
    if ($request -match '--method POST') {
        & $env:NATIVE_PYTHON -c 'import sys; print("Forbidden({\"error\":{\"code\":\"Authorization_RequestDenied\"}})",file=sys.stderr); sys.exit(1)'
        return
    }
    throw 'Unexpected mutation'
}
$script=Join-Path $env:LAB_ROOT 'hardening/Set-OAuthHardening.ps1'
$path=Join-Path $env:REVIEW_TEMP 'manifest.json'
$failed=$false
try { & $script -Confirm:$false -ManifestPath $path -ConfirmTenantId 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' -ExcludedUserIds @('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb') } catch { $failed=$true }
$manifest=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
if (-not $failed -or $manifest.state -ne 'prepared' -or $manifest.conditionalAccess.id) { throw 'Explicit rejected POST was treated as uncertain' }
& $script -Confirm:$false -ManifestPath $path -ConfirmTenantId 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' -Rollback
''')


class QueryReviewTests(unittest.TestCase):
    def test_correlation_keeps_old_counterpart_but_only_new_matches_emit(self):
        # Timestamp fixture: old sign-in + newly ingested consent and the inverse.
        def emits(signin_ingested, consent_ingested, now=240):
            return max(signin_ingested, consent_ingested) > now-120
        self.assertTrue(emits(10, 121))
        self.assertTrue(emits(121, 10))
        self.assertFalse(emits(120, 10))
        self.assertFalse(emits(10, 20))
        source=(ROOT/'detection/analytics-rules.kql').read_text()
        rule1=source.split('// RULE 2:')[0]
        self.assertIn('on $left.ConsentUserId == $right.SignInUserId', rule1)
        self.assertIn('max_of(ConsentIngested, SignInIngested) > ago(2h)', rule1)
        self.assertNotIn('| where ingestion_time() > ago(2h)', rule1)
        self.assertEqual(source.count('> ago(2h)'), 4)
        self.assertEqual(source.count('EvidenceKey = hash_sha256(tostring(pack_array('), 4)
        self.assertIn('pack_array(DirectoryId, TargetType, TargetObjectId, TimeGenerated)', source)
        self.assertIn('pack_array(AADTenantId, AppIdUsed, AppName, TimeGenerated)', source)

    def test_high_privilege_hunt_matches_the_audit_as_whole_permission_names(self):
        audit = (ROOT/'hardening/Audit-OAuthApps.ps1').read_text()
        hunt = (ROOT/'detection/hunting-queries.kql').read_text()
        scopes = re.findall(r"'([^']+)'", audit.split('$HighPrivilegeScopes = @(',1)[1].split(')',1)[0])
        selected = re.findall(r'"([^"]+)"', hunt.split('let HighPrivilegeScopes = dynamic([',1)[1].split(']);',1)[0])
        self.assertEqual(len(set(scopes)), 17)
        self.assertEqual(scopes, selected)
        self.assertIn('split(GrantValue, " ")', hunt)
        self.assertIn('Permission in~ (HighPrivilegeScopes)', hunt)
        self.assertIn('let CorporateNetworks = dynamic([]);', hunt)
        self.assertNotIn('Full inventory of redirect URIs', hunt)

    def test_host_family_refresh_and_exact_suffix_matching(self):
        source=(ROOT/'detection/analytics-rules.kql').read_text()
        pattern=re.search(r'SuspiciousHostRegex = @"(.*?)";', source).group(1)
        for host in ('a.ngrok-free.dev','a.ngrok.app','a.ngrok.dev','a.ngrok.pizza','a.loca.lt'):
            self.assertRegex(host, pattern)
        for host in ('ngrok.app.example.com','evilngrok.app','a.loca.lt.example.com'):
            self.assertIsNone(re.fullmatch(pattern, host))

    def test_unknown_keys_and_equal_times_never_pair(self):
        source=(ROOT/'detection/hunting-queries.kql').read_text()
        q=source.split('let OAuthErrors =', 1)[1]
        self.assertEqual(q.count("isnotempty(AppId) and isnotempty(IPAddress) and isnotempty(AADTenantId)"), 2)
        self.assertIn("SuccessTime > ErrorTime and SuccessTime <= ErrorTime + 30m",q)
        self.assertIn("on AADTenantId, CorrelationUserId, AppId",q)
        for app,ip,minutes,expected in (("","192.0.2.1",10,False),("id","",10,False),
                                        ("id","192.0.2.1",0,False),("id","192.0.2.1",30,True)):
            self.assertEqual(bool(app and ip and 0 < minutes <= 30),expected)

    def test_grants_use_explicit_client_id_and_never_display_name_join(self):
        source=(ROOT/'detection/hunting-queries.kql').read_text()
        self.assertIn('ServicePrincipal.ObjectID', source)
        self.assertIn('on ClientServicePrincipalId', source)
        self.assertNotIn('$left.AppName == $right.PermApp', source)
        self.assertIn('same-AppId hunt does not correlate a cross-application', source)

    def test_rules_do_not_group_empty_entity_sets_or_send_unsupported_subtechniques(self):
        source=(ROOT/'scripts/Deploy-Lab.ps1').read_text()
        self.assertIn('aggregationKind = "AlertPerResult"', source)
        self.assertRegex(source, r'groupingConfiguration\s*=\s*@\{\s*enabled\s*=\s*\$true')
        self.assertIn('groupByCustomDetails  = @("EvidenceKey")', source)
        self.assertNotIn('subTechniques         = $rule.subTechniques', source)
        self.assertNotIn('"fallbackResourceIds": ["placeholder"]', source)


if __name__ == '__main__':
    unittest.main()
