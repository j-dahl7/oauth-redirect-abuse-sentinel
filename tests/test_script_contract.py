import json
import os
import re
import shutil
import subprocess
import textwrap
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class OAuthScriptContractTests(unittest.TestCase):
    def test_hardening_has_manifest_ownership_and_no_update_by_name(self):
        script = (ROOT / "hardening" / "Set-OAuthHardening.ps1").read_text(
            encoding="utf-8"
        )

        self.assertIn("function Write-OwnerOnlyManifest", script)
        self.assertIn("function Assert-OwnedPolicyUnchanged", script)
        self.assertIn("Assert-NoForeignNameCollision", script)
        self.assertIn("function Get-AllConditionalAccessPolicies", script)
        self.assertIn("@odata.nextLink", script)
        self.assertIn("servicePrincipalFilterRule", script)
        self.assertIn("includeExternalTenantIds", script)
        self.assertIn("-ConfirmTenantId", script)
        self.assertIn("Apply requires at least one reviewed emergency-access", script)
        self.assertIn("neither apply nor rollback can continue", script)
        self.assertIn("CA-policy creation was declined", script)
        self.assertIn("Consent-policy update was declined", script)
        self.assertIn("CA-policy deletion was declined", script)
        self.assertIn("$verifiedAuthorizationPolicy = Get-AuthorizationPolicy", script)
        self.assertIn("$preRestoreAuthorizationPolicy = Get-AuthorizationPolicy", script)
        self.assertIn("Write-OwnerOnlyManifest -Manifest $manifest", script)
        self.assertIn("function Invoke-GraphJsonRequest", script)
        self.assertIn("finally {", script)
        self.assertNotIn("New-TemporaryFile", script)
        self.assertEqual(script.count("New-OwnerOnlyFileStream -Path"), 2)
        permission_lock = script.index("New-OwnerOnlyFileStream -Path $temporaryPath")
        manifest_write = script.index("$manifestWriter.Write($json)")
        self.assertLess(permission_lock, manifest_write)
        body_permission_lock = script.index(
            "New-OwnerOnlyFileStream -Path $bodyFile.FullName"
        )
        body_write = script.index(
            "[System.IO.File]::WriteAllText(\n            $bodyFile.FullName"
        )
        self.assertLess(body_permission_lock, body_write)
        self.assertNotIn("Update policy:", script)
        self.assertNotIn("-Method PATCH `\n                -Url \"$ConditionalAccessPoliciesUrl/", script)

    def test_deploy_forwards_emergency_access_exclusions(self):
        script = (ROOT / "scripts" / "Deploy-Lab.ps1").read_text(encoding="utf-8")

        self.assertIn("[string[]]$ExcludedUserIds = @()", script)
        self.assertIn("-ExcludedUserIds $ExcludedUserIds", script)
        self.assertIn("[string]$ConfirmTenantId", script)
        self.assertIn("-ConfirmTenantId $ConfirmTenantId", script)
        self.assertIn("-ManifestPath $HardeningManifestPath", script)

    def test_deploy_uses_deterministic_ids_and_explicit_ownership(self):
        script = (ROOT / "scripts" / "Deploy-Lab.ps1").read_text(encoding="utf-8")

        self.assertIn("function Get-LabResourceGuid", script)
        self.assertIn(
            "$LabOwnerMarker = 'nine-lives-zero-trust:oauth-redirect-abuse-sentinel'",
            script,
        )
        self.assertIn("'nlzt-owner'   = $LabOwnerMarker", script)
        self.assertIn("[switch]$Destroy", script)
        self.assertIn("Refusing to adopt, overwrite, or delete it.", script)
        self.assertIn("ownership marker does not match this lab", script)
        self.assertNotIn("$existingRuleIdsByName", script)
        self.assertNotIn("[guid]::NewGuid()", script)

    def test_deployed_oauth_rule_and_workbook_use_immutable_app_ids(self):
        script = (ROOT / "scripts" / "Deploy-Lab.ps1").read_text(encoding="utf-8")

        self.assertIn("let ApprovedAppIds = dynamic([", script)
        self.assertIn('"query": "let ApprovedAppIds = dynamic([]);', script)
        self.assertGreaterEqual(
            script.count("AppIdUsed !in~ (ApprovedAppIds)"),
            2,
        )
        self.assertNotIn("AppDisplayName !in (", script)
        self.assertIn('displayName        = "LAB - OAuth Error Cluster by Application"', script)
        self.assertIn('resourceKey        = "rule:LAB - OAuth Error-Based Redirect Pattern"', script)
        self.assertIn('legacyDisplayNames = @("LAB - OAuth Error-Based Redirect Pattern")', script)
        self.assertIn('severity    = "Medium"', script)
        self.assertIn('tactics        = @()', script)
        self.assertIn('techniques     = @()', script)
        self.assertIn('subTechniques  = @()', script)
        self.assertIn('$allowedDisplayNames -cnotcontains $existingDisplayName', script)

    def test_hunts_never_trust_application_display_names(self):
        hunts = (ROOT / "detection" / "hunting-queries.kql").read_text(
            encoding="utf-8"
        )

        self.assertIn("let ApprovedAppIds = dynamic([]);", hunts)
        self.assertIn("AppIdUsed !in~ (ApprovedAppIds)", hunts)
        self.assertNotIn("AppDisplayName !in (", hunts)

    def test_redirect_rule_parses_uri_hosts_and_schemes(self):
        standalone = (ROOT / "detection" / "analytics-rules.kql").read_text(
            encoding="utf-8"
        )
        deployed = (ROOT / "scripts" / "Deploy-Lab.ps1").read_text(
            encoding="utf-8"
        )

        for source in (standalone, deployed):
            self.assertIn("tostring(NewAddressItem.Address)", source)
            self.assertIn('gettype(NewAddressItem) == "string"', source)
            self.assertIn("set_difference(NewRedirectUris, OldRedirectUris)", source)
            self.assertIn("mv-expand RedirectUri = AddedRedirectUris", source)
            self.assertIn("parse_url(RedirectUri)", source)
            self.assertIn("RedirectHost matches regex SuspiciousHostRegex", source)
            self.assertIn(
                'let ApprovedHttpLoopbackHosts = dynamic(["localhost", "127.0.0.1"]);',
                source,
            )
            self.assertIn(
                'RedirectScheme == "http" and RedirectHost !in~ (ApprovedHttpLoopbackHosts)',
                source,
            )
            self.assertNotIn("NewRedirectUris has_any", source)
            self.assertNotIn('NewRedirectUris has "http://"', source)

    def test_redirect_normalization_fixtures_cover_object_and_legacy_shapes(self):
        cases = json.loads(
            (ROOT / "tests" / "fixtures" / "appaddress-modifications.json").read_text(
                encoding="utf-8"
            )
        )

        def normalize(items):
            values = set()
            for item in items or []:
                if isinstance(item, dict):
                    value = item.get("Address", "")
                elif isinstance(item, str):
                    value = item
                else:
                    value = ""
                if value:
                    values.add(value)
            return values

        for case in cases:
            with self.subTest(case=case["name"]):
                added = normalize(case["newValue"]) - normalize(case["oldValue"])
                self.assertEqual(sorted(added), sorted(case["expectedAdded"]))

    def test_bulk_consent_uses_distinct_nonempty_immutable_users(self):
        standalone = (ROOT / "detection" / "analytics-rules.kql").read_text(
            encoding="utf-8"
        )
        deployed = (ROOT / "scripts" / "Deploy-Lab.ps1").read_text(
            encoding="utf-8"
        )
        for source in (standalone, deployed):
            self.assertIn("tostring(InitiatedBy.user.id)", source)
            self.assertIn("where isnotempty(ConsentUserId)", source)
            self.assertIn("ConsentEventCount = count()", source)
            self.assertIn("where isnotempty(TargetObjectId) and isnotempty(DirectoryId)",source)
            self.assertIn("by DirectoryId, TargetType, TargetObjectId, bin(TimeGenerated, TimeWindow)",source)
            self.assertIn("AppDisplayNames = make_set(AppDisplayName, 10)",source)
            self.assertIn("DistinctConsentUsers = dcount(ConsentUserId)", source)
            self.assertIn(
                "where DistinctConsentUsers >= ConsentUserThreshold", source
            )
            self.assertNotIn("where ConsentCount >= ConsentThreshold", source)
            self.assertIn('GrantedUsers = dcountif(ConsentUserId, ConsentOutcome == "granted")', source)
            self.assertIn('BlockedUsers = dcountif(ConsentUserId, ConsentOutcome == "blocked")', source)
            self.assertIn(
                'ConsentOutcome = case(BlockedUsers == 0, "granted", GrantedUsers == 0, "blocked", "granted and blocked")',
                source,
            )

        markers = self.consent_markers(self.consent_rules()[1])
        cases = json.loads(
            (ROOT / "tests" / "fixtures" / "bulk-consent-events.json").read_text(
                encoding="utf-8"
            )
        )
        for case in cases:
            retained = [
                (event["userId"].lower(), outcome)
                for event in case["events"]
                for outcome in [self.consent_outcome(event, markers)]
                if event.get("userId") and event.get("targetId") and outcome
            ]
            granted = {user for user, outcome in retained if outcome == "granted"}
            blocked = {user for user, outcome in retained if outcome == "blocked"}
            distinct = granted | blocked
            summary = "granted and blocked"
            if not blocked:
                summary = "granted" if granted else ""
            elif not granted:
                summary = "blocked"
            with self.subTest(case=case["name"]):
                self.assertEqual(len(retained), case["expectedEventCount"])
                self.assertEqual(len(distinct), case["expectedDistinctUsers"])
                self.assertEqual(len(granted), case["expectedGrantedUsers"])
                self.assertEqual(len(blocked), case["expectedBlockedUsers"])
                self.assertEqual(summary, case["expectedOutcome"])
                self.assertEqual(len(distinct) >= 3, case["expectedAlert"])

    # Rules 1 and 4 keep a granted consent and a consent that Entra stopped as
    # risky, and say which. The workbook's consent panels use the same lines.
    CONSENT_OUTCOME = (
        '| extend ConsentReason = strcat(ResultReason, " ", tostring(TargetResources[0].modifiedProperties))\n'
        "| extend ConsentOutcome = case(\n"
        '    Result =~ "success", "granted",\n'
        '    Result =~ "failure" and (ConsentReason contains "UserConsentBlockedForRiskyApps"'
        ' or ConsentReason contains "Risky application detected"), "blocked",\n'
        '    "")\n'
        "| where isnotempty(ConsentOutcome)\n"
    )

    def consent_rules(self):
        """Rule 1 and Rule 4, first from the standalone file, then from the deployer."""
        standalone = (ROOT / "detection" / "analytics-rules.kql").read_text(encoding="utf-8")
        deployed = (ROOT / "scripts" / "Deploy-Lab.ps1").read_text(encoding="utf-8")
        standalone_rules = standalone.split("// RULE ")[1:]
        deployed_rules = re.findall(r'query\s+=\s+@"\n([\s\S]*?)\n"@', deployed)
        self.assertEqual((len(standalone_rules), len(deployed_rules)), (4, 4))
        return [standalone_rules[0], standalone_rules[3], deployed_rules[0], deployed_rules[3]]

    def consent_markers(self, rule):
        return re.findall(r'ConsentReason contains "([^"]+)"', rule)

    def consent_outcome(self, event, markers):
        """Python model of the ConsentOutcome lines; contains ignores case."""
        result = (event.get("result") or "").lower()
        reason = " ".join(
            [event.get("resultReason") or "", json.dumps(event.get("modifiedProperties") or [])]
        ).lower()
        if result == "success":
            return "granted"
        if result == "failure" and any(marker.lower() in reason for marker in markers):
            return "blocked"
        return ""

    def test_consent_rules_mark_blocked_attempts_and_leave_other_failures_out(self):
        rules = self.consent_rules()
        for rule in rules:
            self.assertIn(self.CONSENT_OUTCOME, rule)
            self.assertNotIn('| where Result =~ "success"', rule)
        for rule in rules[0::2]:
            self.assertIn("    SignInTime, ConsentTime,\n    ConsentOutcome,\n", rule)

        markers = self.consent_markers(rules[0])
        self.assertEqual(markers, ["UserConsentBlockedForRiskyApps", "Risky application detected"])
        stopped = "Microsoft.Online.Security.UserConsentBlockedForRiskyAppsException"
        samples = [
            ({"result": "success"}, "granted"),
            # The places and spellings in Microsoft's guides and Sentinel template.
            ({"result": "failure", "resultReason": stopped}, "blocked"),
            ({"result": "failure", "resultReason": "Microsoft.online.Security.userConsentBlockedForRiskyAppsExceptions"}, "blocked"),
            ({"result": "failure", "resultReason": "Risky application detected"}, "blocked"),
            ({"result": "failure", "modifiedProperties": [
                {"displayName": "MethodExecutionResult.", "newValue": f'"{stopped}"'}]}, "blocked"),
            ({"result": "failure", "modifiedProperties": [
                {"displayName": "ConsentAction.Reason", "newValue": '"Risky application detected"'}]}, "blocked"),
            # Synthetic unrelated failures, one of them for a permission whose name contains Risky.
            ({"result": "failure", "resultReason": "Example.Synthetic.UnrelatedFailure"}, ""),
            ({"result": "failure", "modifiedProperties": [
                {"displayName": "ConsentAction.Permissions", "newValue": '"Scope: IdentityRiskyUser.Read.All"'}]}, ""),
            ({"result": "timeout", "resultReason": stopped}, ""),
        ]
        for event, expected in samples:
            with self.subTest(event=event):
                self.assertEqual(self.consent_outcome(event, markers), expected)

    def test_rule_1_and_hunt_5_compare_event_times(self):
        rules = (ROOT / "detection" / "analytics-rules.kql").read_text(encoding="utf-8")
        hunts = (ROOT / "detection" / "hunting-queries.kql").read_text(encoding="utf-8")
        self.assertIn("SignInTime = coalesce(CreatedDateTime, TimeGenerated)", rules)
        self.assertIn("| where ConsentTime between (SignInTime .. (SignInTime + PhishingWindow))", rules)
        # Rule 2 only. Rules 1 and 4 carry the outcome instead.
        self.assertEqual(rules.count('| where Result =~ "success"'), 1)
        self.assertEqual(hunts.count("Time = coalesce(CreatedDateTime, TimeGenerated)"), 2)

    def test_rule_1_reads_three_days_of_sign_ins_and_audit_records(self):
        for rule in self.consent_rules()[0::2]:
            lookbacks = re.findall(
                r"(SigninLogs|AuditLogs)\n\s*\| where TimeGenerated > ago\((\d+)d\)", rule
            )
            self.assertEqual(lookbacks, [("SigninLogs", "3"), ("AuditLogs", "3")])
            self.assertIn("| where max_of(ConsentIngested, SignInIngested) > ago(2h)", rule)
        script = (ROOT / "scripts" / "Deploy-Lab.ps1").read_text(encoding="utf-8")
        self.assertEqual(script.count('queryPeriod = "P3D"'), 1)

        # Hours before a run, with the lookbacks read from the rule above. A row is
        # read while its TimeGenerated is inside the lookback. A pair alerts only
        # while one of its two rows is newly ingested.
        signin_days, audit_days = (int(days) for _, days in lookbacks)

        def alerts(signin_generated, signin_ingested, consent_generated, consent_ingested, signin_days=signin_days):
            read = signin_generated < signin_days * 24 and consent_generated < audit_days * 24
            return read and min(signin_ingested, consent_ingested) < 2

        # A risk found 30 hours later, on a sign-in record that keeps the sign-in time.
        self.assertTrue(alerts(30, 0.5, 30, 29.9))
        self.assertFalse(alerts(30, 0.5, 30, 29.9, signin_days=1))
        # A sign-in recorded on time and an audit record that arrives 30 hours late.
        self.assertTrue(alerts(30, 29.9, 30, 0.5))
        self.assertFalse(alerts(30, 29.9, 30, 0.5, signin_days=1))
        # Three hours later neither row is new, so the same pair does not alert again.
        self.assertFalse(alerts(33, 3.5, 33, 32.9))

    def test_standalone_queries_match_the_deployed_queries(self):
        standalone = (ROOT / "detection" / "analytics-rules.kql").read_text(
            encoding="utf-8"
        ).replace("\r\n", "\n")
        deployed = (ROOT / "scripts" / "Deploy-Lab.ps1").read_text(
            encoding="utf-8"
        ).replace("\r\n", "\n")

        standalone_queries = []
        for section in standalone.split("// RULE ")[1:]:
            query = section.split(
                "// -----------------------------------------------------------------------------\n",
                1,
            )[1]
            standalone_queries.append(query.rsplit("\n// -----------------------------------------------------------------------------", 1)[0].strip())

        deployed_queries = [
            match.replace("`$", "$").strip()
            for match in __import__("re").findall(
                r'query\s+=\s+@"\n([\s\S]*?)\n"@', deployed
            )
        ]
        self.assertEqual(len(standalone_queries), 4)
        self.assertEqual(deployed_queries, standalone_queries)

    def test_every_workbook_query_is_bound_to_the_time_range_parameter(self):
        script = (ROOT / "scripts" / "Deploy-Lab.ps1").read_text(encoding="utf-8")

        self.assertEqual(script.count('"version": "KqlItem/1.0"'), 4)
        self.assertEqual(
            script.count('"timeContextFromParameter": "TimeRange"'),
            4,
        )

    def test_workbook_marks_blocked_consent_and_counts_only_successful_changes(self):
        script = (ROOT / "scripts" / "Deploy-Lab.ps1").read_text(encoding="utf-8")
        workbook = json.loads(script.split("$workbookContent = @'\n", 1)[1].split("\n'@", 1)[0])
        panels = {item["name"]: item["content"] for item in workbook["items"] if item["type"] == 3}
        audit = {name: panel for name, panel in panels.items() if panel["query"].startswith("AuditLogs")}
        self.assertEqual(sorted(audit), ["consent-timeline", "redirect-changes", "top-consent-apps"])
        self.assertIn('\n| where Result =~ "success"\n', audit["redirect-changes"]["query"])

        def squeeze(text):
            return re.sub(r"\s+", "", text)

        for name in ("consent-timeline", "top-consent-apps"):
            query = audit[name]["query"]
            with self.subTest(panel=name):
                # The same outcome lines as Rules 1 and 4, written on fewer lines.
                self.assertIn(squeeze(self.CONSENT_OUTCOME), squeeze(query))
                self.assertNotIn('| where Result =~ "success"', query)
                self.assertIn(
                    '| extend App = strcat(tostring(TargetResources[0].displayName), " (", ConsentOutcome, ")")\n',
                    query,
                )
                self.assertIn("(granted and blocked)", audit[name]["title"])

    def test_documented_permissions_match_graph_endpoints(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")

        self.assertIn("Directory.Read.All", readme)
        self.assertIn("Policy.ReadWrite.Authorization", readme)
        self.assertIn("Policy.ReadWrite.ConditionalAccess", readme)
        self.assertNotIn("Application.Read.All", readme)

    def test_audit_pagination_never_forwards_credentials_off_graph(self):
        script = (ROOT / "hardening" / "Audit-OAuthApps.ps1").read_text(
            encoding="utf-8"
        )

        guard = script.index("$parsedNextLink.Host -ne 'graph.microsoft.com'")
        request = script.index("Invoke-AzChecked rest --method GET --url $nextLink")
        self.assertLess(guard, request)
        self.assertIn("$parsedNextLink.Scheme -ne 'https'", script)
        self.assertIn("$parsedNextLink.UserInfo", script)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell 7 is not available")
    def test_deploy_and_destroy_enforce_runtime_ownership_contract(self):
        harness = textwrap.dedent(
            r"""
            $ErrorActionPreference = 'Stop'
            $workspaceId = '/subscriptions/sub-1/resourceGroups/rg-lab/providers/Microsoft.OperationalInsights/workspaces/law-lab'
            $marker = 'nine-lives-zero-trust:oauth-redirect-abuse-sentinel'
            $ruleNames = @(
                'LAB - OAuth Consent After Risky Sign-in',
                'LAB - Suspicious OAuth Redirect URI Registered',
                'LAB - OAuth Error-Based Redirect Pattern',
                'LAB - Bulk OAuth Consent to Single App'
            )

            function Get-ExpectedGuid {
                param([string]$ResourceKey)
                $seed = "$workspaceId|$marker|$ResourceKey"
                $hash = [System.Security.Cryptography.SHA256]::HashData(
                    [System.Text.Encoding]::UTF8.GetBytes($seed)
                )
                [guid]::new([byte[]]$hash[0..15]).ToString()
            }

            function Get-OwnedRulesJson {
                param([int]$Count = 4)
                $items = for ($index = 0; $index -lt $Count; $index++) {
                    $name = $ruleNames[$index]
                    [pscustomobject]@{
                        name = Get-ExpectedGuid "rule:$name"
                        properties = [pscustomobject]@{
                            displayName = $name
                            description = "Owned [Owner: $marker]"
                        }
                    }
                }
                @{ value = @($items) } | ConvertTo-Json -Depth 8 -Compress
            }

            function Get-OwnedWorkbookJson {
                $item = [pscustomobject]@{
                    name = Get-ExpectedGuid 'workbook'
                    tags = [pscustomobject]@{
                        'hidden-title' = 'OAuth Security Dashboard'
                        'nlzt-owner' = $marker
                    }
                    properties = [pscustomobject]@{
                        displayName = 'OAuth Security Dashboard'
                    }
                }
                ConvertTo-Json -InputObject @($item) -Depth 8 -Compress
            }

            $global:rulesJson = '{"value":[]}'
            $global:workbooksJson = '[]'
            $global:mutations = @()
            function global:az {
                $request = $args -join ' '
                if ($request -match '--method (PUT|DELETE)') {
                    $global:mutations += $request
                    return
                }
                if ($request -match 'monitor log-analytics workspace show') {
                    [pscustomobject]@{
                        id = $workspaceId
                        customerId = 'customer-1'
                        location = 'eastus'
                    } | ConvertTo-Json -Compress
                    return
                }
                if ($request -match 'onboardingStates') {
                    '{"value":[{"name":"default"}]}'
                    return
                }
                if ($request -match '^cloud show') {
                    'https://management.azure.com/'
                    return
                }
                if ($request -match '--method GET' -and $request -match 'alertRules') {
                    $global:rulesJson
                    return
                }
                if ($request -match '^resource list') {
                    $global:workbooksJson
                    return
                }
                throw "Unexpected mocked az call: $request"
            }
            function global:New-TemporaryFile {
                throw 'Ownership preflight or WhatIf attempted to create a temporary file'
            }

            # Owned resources remain mutation-free in both deployment and cleanup previews.
            $global:rulesJson = Get-OwnedRulesJson
            $global:workbooksJson = Get-OwnedWorkbookJson
            $deployPreview = & $env:OAUTH_DEPLOY_SCRIPT -Confirm:$false `
                -ResourceGroup 'rg-lab' -WorkspaceName 'law-lab' -SkipAudit -WhatIf 6>&1 |
                Out-String
            $destroyPreview = & $env:OAUTH_DEPLOY_SCRIPT -Confirm:$false `
                -ResourceGroup 'rg-lab' -WorkspaceName 'law-lab' -Destroy -WhatIf 6>&1 |
                Out-String
            if ($deployPreview -notmatch 'Deployment preview complete; no changes applied') {
                throw "Deployment preview summary was missing: $deployPreview"
            }
            if ($destroyPreview -notmatch 'Cleanup preview complete; no resources were deleted') {
                throw "Cleanup preview summary was missing: $destroyPreview"
            }
            if ($global:mutations.Count -ne 0) {
                throw "Preview attempted Azure mutations: $($global:mutations -join '; ')"
            }

            # A foreign resource with the same display name must never be adopted.
            $global:rulesJson = @{
                value = @([pscustomobject]@{
                    name = '11111111-1111-1111-1111-111111111111'
                    properties = [pscustomobject]@{
                        displayName = $ruleNames[0]
                        description = 'Foreign rule'
                    }
                })
            } | ConvertTo-Json -Depth 8 -Compress
            $global:workbooksJson = '[]'
            $collisionMessage = ''
            try {
                $null = & $env:OAUTH_DEPLOY_SCRIPT -Confirm:$false `
                    -ResourceGroup 'rg-lab' -WorkspaceName 'law-lab' -SkipAudit 6>&1
            } catch {
                $collisionMessage = $_.Exception.Message
            }
            if ($collisionMessage -notmatch 'non-lab analytics rule already uses display name') {
                throw "Foreign rule collision was not rejected: $collisionMessage"
            }
            if ($global:mutations.Count -ne 0) {
                throw 'A foreign rule collision caused a mutation'
            }

            # A resource at the deterministic ID without the marker is still foreign.
            $global:rulesJson = @{
                value = @([pscustomobject]@{
                    name = Get-ExpectedGuid "rule:$($ruleNames[0])"
                    properties = [pscustomobject]@{
                        displayName = $ruleNames[0]
                        description = 'Marker deliberately absent'
                    }
                })
            } | ConvertTo-Json -Depth 8 -Compress
            $markerMessage = ''
            try {
                $null = & $env:OAUTH_DEPLOY_SCRIPT -Confirm:$false `
                    -ResourceGroup 'rg-lab' -WorkspaceName 'law-lab' -Destroy 6>&1
            } catch {
                $markerMessage = $_.Exception.Message
            }
            if ($markerMessage -notmatch 'ownership marker does not match this lab') {
                throw "Forged deterministic rule ID was not rejected: $markerMessage"
            }
            if ($global:mutations.Count -ne 0) {
                throw 'A forged deterministic rule ID caused a deletion'
            }

            # Workbook validation is completed before an otherwise-owned rule can be deleted.
            $global:rulesJson = Get-OwnedRulesJson -Count 1
            $foreignWorkbook = [pscustomobject]@{
                name = '22222222-2222-2222-2222-222222222222'
                tags = [pscustomobject]@{ 'hidden-title' = 'OAuth Security Dashboard' }
                properties = [pscustomobject]@{ displayName = 'OAuth Security Dashboard' }
            }
            $global:workbooksJson = ConvertTo-Json -InputObject @($foreignWorkbook) -Depth 8 -Compress
            $workbookMessage = ''
            try {
                $null = & $env:OAUTH_DEPLOY_SCRIPT -Confirm:$false `
                    -ResourceGroup 'rg-lab' -WorkspaceName 'law-lab' -Destroy 6>&1
            } catch {
                $workbookMessage = $_.Exception.Message
            }
            if ($workbookMessage -notmatch 'non-lab workbook already uses title') {
                throw "Foreign workbook collision was not rejected: $workbookMessage"
            }
            if ($global:mutations.Count -ne 0) {
                throw 'Workbook preflight did not prevent partial rule deletion'
            }

            # A real cleanup targets all and only the five deterministically owned resources.
            $global:rulesJson = Get-OwnedRulesJson
            $global:workbooksJson = Get-OwnedWorkbookJson
            $destroyOutput = & $env:OAUTH_DEPLOY_SCRIPT -Confirm:$false `
                -ResourceGroup 'rg-lab' -WorkspaceName 'law-lab' -Destroy 6>&1 |
                Out-String
            if ($destroyOutput -notmatch 'Owned Sentinel resources destroyed') {
                throw "Destroy summary was missing: $destroyOutput"
            }
            if ($global:mutations.Count -ne 5) {
                throw "Expected five owned deletes, got $($global:mutations.Count)"
            }
            if (@($global:mutations | Where-Object { $_ -notmatch '--method DELETE' }).Count -ne 0) {
                throw "Destroy issued a non-delete mutation: $($global:mutations -join '; ')"
            }
            $allDeletes = $global:mutations -join "`n"
            foreach ($name in $ruleNames) {
                $expectedId = Get-ExpectedGuid "rule:$name"
                if ($allDeletes -notmatch [regex]::Escape($expectedId)) {
                    throw "Destroy omitted owned rule ID $expectedId"
                }
            }
            $expectedWorkbookId = Get-ExpectedGuid 'workbook'
            if ($allDeletes -notmatch [regex]::Escape($expectedWorkbookId)) {
                throw "Destroy omitted owned workbook ID $expectedWorkbookId"
            }
            "OK"
            """
        )
        env = os.environ.copy()
        env["OAUTH_DEPLOY_SCRIPT"] = str(ROOT / "scripts" / "Deploy-Lab.ps1")
        result = subprocess.run(
            ["pwsh", "-NoLogo", "-NoProfile", "-Command", harness],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        self.assertIn("OK", result.stdout)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell 7 is not available")
    def test_whatif_performs_no_temp_or_graph_writes(self):
        harness = textwrap.dedent(
            r"""
            $ErrorActionPreference = 'Stop'
            $tenantId = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
            $manifestPath = Join-Path $env:OAUTH_TEST_DIR 'preview-manifest.json'
            function global:az {
                $request = $args -join ' '
                if ($request -match '^account show') {
                    return (@{ tenantId = $tenantId } | ConvertTo-Json -Compress)
                }
                if ($request -match 'policies/authorizationPolicy') {
                    return '{"id":"authorizationPolicy","defaultUserRolePermissions":{"permissionGrantPoliciesAssigned":[]}}'
                    return
                }
                if ($request -match 'identity/conditionalAccess/policies') {
                    '{"value":[]}'
                    return
                }
                throw "Unexpected mocked az call: $request"
            }
            function global:New-TemporaryFile {
                throw 'WhatIf attempted to create a temporary file'
            }

            $output = & $env:OAUTH_HARDENING_SCRIPT -Confirm:$false `
                -ManifestPath $manifestPath -WhatIf 6>&1 | Out-String
            if ($output -notmatch 'Would persist owner-only manifest') {
                throw "Preview manifest summary was missing: $output"
            }
            if ($output -notmatch 'Would create, never adopt, one report-only CA policy') {
                throw "Preview CA summary was missing: $output"
            }
            if (Test-Path -LiteralPath $manifestPath) {
                throw 'Preview wrote an ownership manifest'
            }
            "OK"
            """
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            env = os.environ.copy()
            env["OAUTH_TEST_DIR"] = temp_dir
            env["OAUTH_HARDENING_SCRIPT"] = str(
                ROOT / "hardening" / "Set-OAuthHardening.ps1"
            )
            result = subprocess.run(
                ["pwsh", "-NoLogo", "-NoProfile", "-Command", harness],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        self.assertIn("OK", result.stdout)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell 7 is not available")
    def test_hardening_rejects_foreign_policy_before_writes(self):
        harness = textwrap.dedent(
            r"""
            $ErrorActionPreference = 'Stop'
            $tenantId = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
            $excludedId = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
            $global:mutations = @()
            function global:az {
                $request = $args -join ' '
                if ($request -match '--method (POST|PATCH|DELETE)') {
                    $global:mutations += $request
                    throw 'A mutation should not occur'
                }
                if ($request -match '^account show') {
                    return (@{ tenantId = $tenantId } | ConvertTo-Json -Compress)
                }
                if ($request -match 'policies/authorizationPolicy') {
                    return '{"id":"authorizationPolicy","defaultUserRolePermissions":{"permissionGrantPoliciesAssigned":[]}}'
                }
                if ($request -match 'identity/conditionalAccess/policies') {
                    return '{"value":[{"id":"ffffffff-ffff-ffff-ffff-ffffffffffff","displayName":"LAB - Require MFA for Risky OAuth Sign-ins","state":"enabled"}]}'
                }
                throw "Unexpected mocked az call: $request"
            }

            $message = ''
            try {
                & $env:OAUTH_HARDENING_SCRIPT -Confirm:$false `
                    -ConfirmTenantId $tenantId `
                    -ExcludedUserIds @($excludedId) `
                    -ManifestPath (Join-Path $env:OAUTH_TEST_DIR 'manifest.json') 6>&1
            } catch {
                $message = $_.Exception.Message
            }
            if ($message -notmatch 'Refusing to adopt or overwrite') {
                throw "Foreign policy was not rejected: $message"
            }
            if ($global:mutations.Count -ne 0) {
                throw "Foreign collision caused mutations: $($global:mutations -join '; ')"
            }
            "OK"
            """
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            env = os.environ.copy()
            env["OAUTH_TEST_DIR"] = temp_dir
            env["OAUTH_HARDENING_SCRIPT"] = str(
                ROOT / "hardening" / "Set-OAuthHardening.ps1"
            )
            result = subprocess.run(
                ["pwsh", "-NoLogo", "-NoProfile", "-Command", harness],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        self.assertIn("OK", result.stdout)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell 7 is not available")
    def test_hardening_fails_closed_on_confirmation_and_exclusions(self):
        harness = textwrap.dedent(
            r"""
            $ErrorActionPreference = 'Stop'
            $tenantId = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
            $global:mutations = @()
            function global:az {
                $request = $args -join ' '
                if ($request -match '--method (POST|PATCH|DELETE)') {
                    $global:mutations += $request
                    throw 'A mutation should not occur'
                }
                if ($request -match '^account show') {
                    return (@{ tenantId = $tenantId } | ConvertTo-Json -Compress)
                }
                if ($request -match 'policies/authorizationPolicy') {
                    return '{"id":"authorizationPolicy","defaultUserRolePermissions":{"permissionGrantPoliciesAssigned":[]}}'
                }
                if ($request -match 'identity/conditionalAccess/policies') {
                    return '{"value":[]}'
                }
                throw "Unexpected mocked az call: $request"
            }

            $wrongTenantMessage = ''
            try {
                & $env:OAUTH_HARDENING_SCRIPT -Confirm:$false `
                    -ConfirmTenantId 'dddddddd-dddd-dddd-dddd-dddddddddddd' `
                    -ExcludedUserIds @('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb') `
                    -ManifestPath (Join-Path $env:OAUTH_TEST_DIR 'wrong-tenant.json') 6>&1
            } catch {
                $wrongTenantMessage = $_.Exception.Message
            }
            if ($wrongTenantMessage -notmatch 'Tenant confirmation failed') {
                throw "Wrong tenant confirmation was not rejected: $wrongTenantMessage"
            }

            $exclusionMessage = ''
            try {
                & $env:OAUTH_HARDENING_SCRIPT -Confirm:$false `
                    -ConfirmTenantId $tenantId `
                    -ExcludedUserIds @() `
                    -ManifestPath (Join-Path $env:OAUTH_TEST_DIR 'empty-exclusions.json') 6>&1
            } catch {
                $exclusionMessage = $_.Exception.Message
            }
            if ($exclusionMessage -notmatch 'requires at least one reviewed emergency-access') {
                throw "Empty exclusions were not rejected: $exclusionMessage"
            }
            if ($global:mutations.Count -ne 0) {
                throw "Failed confirmation/exclusions caused mutations: $($global:mutations -join '; ')"
            }
            "OK"
            """
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            env = os.environ.copy()
            env["OAUTH_TEST_DIR"] = temp_dir
            env["OAUTH_HARDENING_SCRIPT"] = str(
                ROOT / "hardening" / "Set-OAuthHardening.ps1"
            )
            result = subprocess.run(
                ["pwsh", "-NoLogo", "-NoProfile", "-Command", harness],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        self.assertIn("OK", result.stdout)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell 7 is not available")
    def test_hardening_apply_partial_failure_compensates_and_records_state(self):
        harness = textwrap.dedent(
            r"""
            $ErrorActionPreference = 'Stop'
            $tenantId = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
            $excludedId = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
            $createdId = 'cccccccc-cccc-cccc-cccc-cccccccccccc'
            $manifestPath = Join-Path $env:OAUTH_TEST_DIR 'manifest.json'
            $global:mutations = @()
            $global:createdBody = $null
            function global:az {
                $request = $args -join ' '
                if ($request -match '^account show') {
                    return (@{ tenantId = $tenantId } | ConvertTo-Json -Compress)
                }
                if ($request -match '--method GET' -and $request -match 'policies/authorizationPolicy') {
                    return '{"id":"authorizationPolicy","defaultUserRolePermissions":{"permissionGrantPoliciesAssigned":["managePermissionGrantsForSelf.microsoft-user-default-legacy"]}}'
                }
                if ($request -match '--method POST') {
                    $global:mutations += 'POST'
                    $bodyArg = @($args | Where-Object { $_ -like '@*' })[0]
                    $global:createdBody = Get-Content -LiteralPath $bodyArg.Substring(1) -Raw | ConvertFrom-Json
                    return (@{ id = $createdId; displayName = 'LAB - Require MFA for Risky OAuth Sign-ins' } | ConvertTo-Json -Compress)
                }
                if ($request -match '--method PATCH') {
                    $global:mutations += 'PATCH'
                    throw 'simulated consent update failure'
                }
                if ($request -match '--method GET' -and $request -match [regex]::Escape($createdId)) {
                    $policy = $global:createdBody
                    $policy | Add-Member -NotePropertyName id -NotePropertyValue $createdId -Force
                    return ($policy | ConvertTo-Json -Depth 20 -Compress)
                }
                if ($request -match '--method GET' -and $request -match 'identity/conditionalAccess/policies') {
                    return '{"value":[]}'
                }
                if ($request -match '--method DELETE' -and $request -match [regex]::Escape($createdId)) {
                    $global:mutations += 'DELETE'
                    return ''
                }
                throw "Unexpected mocked az call: $request"
            }

            $message = ''
            try {
                & $env:OAUTH_HARDENING_SCRIPT -Confirm:$false `
                    -ConfirmTenantId $tenantId `
                    -ExcludedUserIds @($excludedId) `
                    -ManifestPath $manifestPath 6>&1
            } catch {
                $message = $_.Exception.Message
            }
            if ($message -notmatch 'simulated consent update failure') {
                throw "Expected partial failure was not surfaced: $message"
            }
            if (($global:mutations -join ',') -ne 'POST,PATCH,DELETE') {
                throw "Expected compensating mutation order, got: $($global:mutations -join ',')"
            }
            $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
            if ($manifest.state -ne 'prepared' -or $manifest.conditionalAccess.id) {
                throw "Compensated state was not durable: $($manifest | ConvertTo-Json -Depth 10 -Compress)"
            }
            if ($manifest.removedPolicyIds -notcontains $createdId) {
                throw 'Manifest did not retain the compensated CA policy ID'
            }
            "OK"
            """
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            env = os.environ.copy()
            env["OAUTH_TEST_DIR"] = temp_dir
            env["OAUTH_HARDENING_SCRIPT"] = str(
                ROOT / "hardening" / "Set-OAuthHardening.ps1"
            )
            result = subprocess.run(
                ["pwsh", "-NoLogo", "-NoProfile", "-Command", harness],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        self.assertIn("OK", result.stdout)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell 7 is not available")
    def test_existing_intended_consent_is_case_insensitive_and_not_rewritten(self):
        harness = textwrap.dedent(
            r"""
            $ErrorActionPreference = 'Stop'
            $tenantId = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
            $excludedId = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
            $createdId = 'cccccccc-cccc-cccc-cccc-cccccccccccc'
            $manifestPath = Join-Path $env:OAUTH_TEST_DIR 'manifest.json'
            $global:policy = $null
            $global:mutations = @()
            function global:az {
                $request = $args -join ' '
                if ($request -match '^account show') {
                    return (@{ tenantId = $tenantId } | ConvertTo-Json -Compress)
                }
                if ($request -match '--method GET' -and $request -match 'policies/authorizationPolicy') {
                    return '{"id":"authorizationPolicy","defaultUserRolePermissions":{"permissionGrantPoliciesAssigned":["ManagePermissionGrantsForSelf.microsoft-user-default-low"]}}'
                }
                if ($request -match '--method GET' -and $request -match [regex]::Escape($createdId)) {
                    return ($global:policy | ConvertTo-Json -Depth 20 -Compress)
                }
                if ($request -match '--method GET' -and $request -match 'identity/conditionalAccess/policies') {
                    $values = if ($global:policy) { @($global:policy) } else { @() }
                    return (@{ value = @($values) } | ConvertTo-Json -Depth 20 -Compress)
                }
                if ($request -match '--method POST') {
                    $global:mutations += 'POST'
                    $bodyArg = @($args | Where-Object { $_ -like '@*' })[0]
                    $global:policy = Get-Content -LiteralPath $bodyArg.Substring(1) -Raw | ConvertFrom-Json
                    $global:policy | Add-Member -NotePropertyName id -NotePropertyValue $createdId
                    return (@{ id = $createdId; displayName = $global:policy.displayName } | ConvertTo-Json -Compress)
                }
                if ($request -match '--method (PATCH|DELETE)') {
                    $global:mutations += $request
                    throw 'Existing intended consent must not be rewritten'
                }
                throw "Unexpected mocked az call: $request"
            }

            & $env:OAUTH_HARDENING_SCRIPT -Confirm:$false `
                -ConfirmTenantId $tenantId `
                -ExcludedUserIds @($excludedId) `
                -ManifestPath $manifestPath 6>&1 | Out-Null
            if (($global:mutations -join ',') -ne 'POST') {
                throw "Existing intended consent caused an extra mutation: $($global:mutations -join ',')"
            }
            $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
            if ($manifest.state -ne 'applied' -or $manifest.conditionalAccess.id -ne $createdId) {
                throw 'Apply did not record the exact created policy with the preexisting consent setting'
            }
            "OK"
            """
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            env = os.environ.copy()
            env["OAUTH_TEST_DIR"] = temp_dir
            env["OAUTH_HARDENING_SCRIPT"] = str(
                ROOT / "hardening" / "Set-OAuthHardening.ps1"
            )
            result = subprocess.run(
                ["pwsh", "-NoLogo", "-NoProfile", "-Command", harness],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        self.assertIn("OK", result.stdout)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell 7 is not available")
    def test_uncertain_ca_create_blocks_apply_and_rollback_reruns(self):
        harness = textwrap.dedent(
            r"""
            $ErrorActionPreference = 'Stop'
            $tenantId = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
            $excludedId = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
            $manifestPath = Join-Path $env:OAUTH_TEST_DIR 'manifest.json'
            $global:postAttempts = 0
            $global:otherMutations = @()
            function global:az {
                $request = $args -join ' '
                if ($request -match '^account show') {
                    return (@{ tenantId = $tenantId } | ConvertTo-Json -Compress)
                }
                if ($request -match '--method GET' -and $request -match 'policies/authorizationPolicy') {
                    return '{"id":"authorizationPolicy","defaultUserRolePermissions":{"permissionGrantPoliciesAssigned":[]}}'
                }
                if ($request -match '--method GET' -and $request -match 'identity/conditionalAccess/policies') {
                    return '{"value":[]}'
                }
                if ($request -match '--method POST') {
                    $global:postAttempts += 1
                    throw 'simulated ambiguous CA create response'
                }
                if ($request -match '--method (PATCH|DELETE)') {
                    $global:otherMutations += $request
                    throw 'Unexpected mutation'
                }
                throw "Unexpected mocked az call: $request"
            }

            $initialMessage = ''
            try {
                & $env:OAUTH_HARDENING_SCRIPT -Confirm:$false `
                    -ConfirmTenantId $tenantId `
                    -ExcludedUserIds @($excludedId) `
                    -ManifestPath $manifestPath 6>&1 | Out-Null
            } catch {
                $initialMessage = $_.Exception.Message
            }
            if ($initialMessage -notmatch 'simulated ambiguous CA create response') {
                throw "Ambiguous create failure was not surfaced: $initialMessage"
            }
            $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
            if ($manifest.state -ne 'ca-create-uncertain') {
                throw "Ambiguous create state was not persisted: $($manifest.state)"
            }

            foreach ($mode in @('apply', 'rollback')) {
                $message = ''
                try {
                    if ($mode -eq 'rollback') {
                        & $env:OAUTH_HARDENING_SCRIPT -Confirm:$false `
                            -ConfirmTenantId $tenantId `
                            -ManifestPath $manifestPath -Rollback 6>&1 | Out-Null
                    } else {
                        & $env:OAUTH_HARDENING_SCRIPT -Confirm:$false `
                            -ConfirmTenantId $tenantId `
                            -ExcludedUserIds @($excludedId) `
                            -ManifestPath $manifestPath 6>&1 | Out-Null
                    }
                } catch {
                    $message = $_.Exception.Message
                }
                if ($message -notmatch 'neither apply nor rollback can continue') {
                    throw "$mode rerun did not fail closed: $message"
                }
            }
            if ($global:postAttempts -ne 1 -or $global:otherMutations.Count -ne 0) {
                throw 'An uncertain manifest allowed another cloud mutation'
            }
            "OK"
            """
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            env = os.environ.copy()
            env["OAUTH_TEST_DIR"] = temp_dir
            env["OAUTH_HARDENING_SCRIPT"] = str(
                ROOT / "hardening" / "Set-OAuthHardening.ps1"
            )
            result = subprocess.run(
                ["pwsh", "-NoLogo", "-NoProfile", "-Command", harness],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        self.assertIn("OK", result.stdout)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell 7 is not available")
    def test_hardening_rerun_and_rollback_require_exact_undrifted_id(self):
        harness = textwrap.dedent(
            r"""
            $ErrorActionPreference = 'Stop'
            $tenantId = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
            $excludedId = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
            $createdId = 'cccccccc-cccc-cccc-cccc-cccccccccccc'
            $manifestPath = Join-Path $env:OAUTH_TEST_DIR 'manifest.json'
            $global:originalConsent = @('managePermissionGrantsForSelf.microsoft-user-default-legacy')
            $global:currentConsent = @($global:originalConsent)
            $global:policy = $null
            $global:mutations = @()
            $global:authorizationReads = 0
            $global:injectConsentDriftAtRead = 0

            function global:az {
                $request = $args -join ' '
                if ($request -match '^account show') {
                    return (@{ tenantId = $tenantId } | ConvertTo-Json -Compress)
                }
                if ($request -match '--method GET' -and $request -match 'policies/authorizationPolicy') {
                    $global:authorizationReads += 1
                    if (
                        $global:injectConsentDriftAtRead -gt 0 -and
                        $global:authorizationReads -eq $global:injectConsentDriftAtRead
                    ) {
                        $global:currentConsent = @('foreign-drift-policy')
                    }
                    return (@{
                        id = 'authorizationPolicy'
                        defaultUserRolePermissions = @{
                            permissionGrantPoliciesAssigned = @($global:currentConsent)
                        }
                    } | ConvertTo-Json -Depth 8 -Compress)
                }
                if ($request -match '--method GET' -and $request -match [regex]::Escape($createdId)) {
                    return ($global:policy | ConvertTo-Json -Depth 20 -Compress)
                }
                if ($request -match '--method GET' -and $request -match 'identity/conditionalAccess/policies') {
                    $values = if ($global:policy) { @($global:policy) } else { @() }
                    return (@{ value = @($values) } | ConvertTo-Json -Depth 20 -Compress)
                }
                if ($request -match '--method POST') {
                    $global:mutations += 'POST'
                    $bodyArg = @($args | Where-Object { $_ -like '@*' })[0]
                    $global:policy = Get-Content -LiteralPath $bodyArg.Substring(1) -Raw | ConvertFrom-Json
                    $global:policy | Add-Member -NotePropertyName id -NotePropertyValue $createdId
                    return (@{ id = $createdId; displayName = $global:policy.displayName } | ConvertTo-Json -Compress)
                }
                if ($request -match '--method PATCH' -and $request -match 'authorizationPolicy') {
                    $global:mutations += 'PATCH-CONSENT'
                    $bodyArg = @($args | Where-Object { $_ -like '@*' })[0]
                    $body = Get-Content -LiteralPath $bodyArg.Substring(1) -Raw | ConvertFrom-Json
                    $global:currentConsent = @($body.defaultUserRolePermissions.permissionGrantPoliciesAssigned)
                    return '{}'
                }
                if ($request -match '--method DELETE' -and $request -match [regex]::Escape($createdId)) {
                    $global:mutations += 'DELETE-CA'
                    $global:policy = $null
                    return ''
                }
                throw "Unexpected mocked az call: $request"
            }

            & $env:OAUTH_HARDENING_SCRIPT -Confirm:$false `
                -ConfirmTenantId $tenantId `
                -ExcludedUserIds @($excludedId) `
                -ManifestPath $manifestPath 6>&1 | Out-Null
            if (($global:mutations -join ',') -ne 'POST,PATCH-CONSENT') {
                throw "Initial apply mutations were wrong: $($global:mutations -join ',')"
            }

            $global:mutations = @()
            & $env:OAUTH_HARDENING_SCRIPT -Confirm:$false `
                -ConfirmTenantId $tenantId `
                -ExcludedUserIds @($excludedId) `
                -ManifestPath $manifestPath 6>&1 | Out-Null
            if ($global:mutations.Count -ne 0) {
                throw "Idempotent rerun mutated cloud state: $($global:mutations -join ',')"
            }

            $global:policy.state = 'enabled'
            $driftMessage = ''
            try {
                & $env:OAUTH_HARDENING_SCRIPT -Confirm:$false `
                    -ConfirmTenantId $tenantId `
                    -ManifestPath $manifestPath `
                    -Rollback 6>&1 | Out-Null
            } catch {
                $driftMessage = $_.Exception.Message
            }
            if ($driftMessage -notmatch 'drifted from the manifest-intended content') {
                throw "Rollback did not reject CA drift: $driftMessage"
            }
            if ($global:mutations.Count -ne 0) {
                throw 'Drifted rollback caused a mutation'
            }

            $global:policy.state = 'enabledForReportingButNotEnforced'
            $global:authorizationReads = 0
            $global:injectConsentDriftAtRead = 2
            $consentRaceMessage = ''
            try {
                & $env:OAUTH_HARDENING_SCRIPT -Confirm:$false `
                    -ConfirmTenantId $tenantId `
                    -ManifestPath $manifestPath `
                    -Rollback 6>&1 | Out-Null
            } catch {
                $consentRaceMessage = $_.Exception.Message
            }
            if ($consentRaceMessage -notmatch 'drifted from both') {
                throw "Rollback did not reject a consent change immediately before PATCH: $consentRaceMessage"
            }
            if ($global:mutations.Count -ne 0) {
                throw 'A consent race during rollback caused a mutation'
            }

            $global:currentConsent = @('managepermissiongrantsforself.microsoft-user-default-low')
            $global:authorizationReads = 0
            $global:injectConsentDriftAtRead = 0
            & $env:OAUTH_HARDENING_SCRIPT -Confirm:$false `
                -ConfirmTenantId $tenantId `
                -ManifestPath $manifestPath `
                -Rollback 6>&1 | Out-Null
            if (($global:mutations -join ',') -ne 'PATCH-CONSENT,DELETE-CA') {
                throw "Exact rollback mutations were wrong: $($global:mutations -join ',')"
            }
            if (($global:currentConsent -join ',') -ne ($global:originalConsent -join ',')) {
                throw 'Rollback did not restore the exact captured consent collection'
            }
            $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
            if ($manifest.state -ne 'rolled-back') {
                throw "Rollback state was not durable: $($manifest.state)"
            }

            & $env:OAUTH_HARDENING_SCRIPT -Confirm:$false `
                -ConfirmTenantId $tenantId `
                -ManifestPath $manifestPath `
                -Rollback 6>&1 | Out-Null
            if (($global:mutations -join ',') -ne 'PATCH-CONSENT,DELETE-CA') {
                throw 'A completed rollback rerun attempted another mutation'
            }
            "OK"
            """
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            env = os.environ.copy()
            env["OAUTH_TEST_DIR"] = temp_dir
            env["OAUTH_HARDENING_SCRIPT"] = str(
                ROOT / "hardening" / "Set-OAuthHardening.ps1"
            )
            result = subprocess.run(
                ["pwsh", "-NoLogo", "-NoProfile", "-Command", harness],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        self.assertIn("OK", result.stdout)


if __name__ == "__main__":
    unittest.main()
