"""Run the real read-only audit against inert, paged Graph responses; no login/network."""
import csv
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
GRAPH = "https://graph.microsoft.com/v1.0/"


def guid(number):
    return f"00000000-0000-0000-0000-{number:012d}"


def principal(number, **extra):
    return {"id": guid(number), "appId": guid(number + 100),
            "displayName": f"Fixture principal {number}", "servicePrincipalType": "Application",
            "replyUrls": [], "appRoles": [], **extra}


def app(number, **extra):
    return {"id": guid(number + 200), "appId": guid(number + 100),
            "displayName": f"Fixture app {number}", "signInAudience": "AzureADMyOrg",
            "web": {"redirectUris": []}, "spa": {"redirectUris": []},
            "publicClient": {"redirectUris": []}, **extra}


def collection(items, next_link=None):
    result = {"value": items}
    if next_link:
        result["@odata.nextLink"] = GRAPH + next_link
    return result


def fixture():
    """Local+external delegated clients and a managed identity with app-only grants."""
    role = {"id": guid(500), "value": "Mail.Read", "allowedMemberTypes": ["Application"]}
    resource = principal(9, appRoles=[role])
    routes = {
        "applications": collection([app(1)], "applications?page=2"),
        "applications?page=2": collection([app(4, web={"redirectUris": ["http://remote.example/"]})]),
        "oauth2PermissionGrants": collection([], "oauth2PermissionGrants?page=2"),
        "oauth2PermissionGrants?page=2": collection([
            {"clientId": guid(1), "resourceId": guid(9), "scope": "Mail.Read", "consentType": "AllPrincipals"},
            {"clientId": guid(2), "resourceId": guid(9), "scope": "Mail.ReadWrite", "consentType": "Principal"}]),
        "servicePrincipals": collection([principal(1), principal(2)], "servicePrincipals?page=2"),
        "servicePrincipals?page=2": collection([principal(3, servicePrincipalType="ManagedIdentity"), resource]),
    }
    for number in (1, 2, 3, 9):
        routes[f"servicePrincipals/{guid(number)}/appRoleAssignments"] = collection([])
    roles_path = f"servicePrincipals/{guid(3)}/appRoleAssignments"
    routes[roles_path] = collection([], roles_path + "?page=2")
    routes[roles_path + "?page=2"] = collection([
        {"principalId": guid(3), "resourceId": guid(9), "appRoleId": guid(500)}])
    return {"routes": routes}


HARNESS = r'''
$ErrorActionPreference='Stop'
$global:fixture=Get-Content -LiteralPath $env:AUDIT_FIXTURE -Raw | ConvertFrom-Json -AsHashtable
$global:requests=[Collections.Generic.List[string]]::new()
function global:Start-Sleep {
    param([int]$Seconds)
    $global:requests.Add("wait:$Seconds")
}
function global:az {
    $global:LASTEXITCODE=0
    if ($args[0] -eq 'account' -and $args[1] -eq 'show') {
        if ($global:fixture['accountFailure']) {
            & $env:NATIVE_PYTHON -c 'import sys; sys.exit(7)'
            return
        }
        return (@{tenantId='11111111-1111-1111-1111-111111111111'} | ConvertTo-Json -Compress)
    }
    if ($args[0] -eq 'rest' -and $args[([array]::IndexOf($args,'--method')+1)] -eq 'POST') {
        $url=$args[([array]::IndexOf($args,'--url')+1)]
        if ($url -cne 'https://graph.microsoft.com/v1.0/$batch') { throw 'Unexpected write endpoint' }
        $bodyPath=$args[([array]::IndexOf($args,'--body')+1)].Substring(1)
        $body=Get-Content -LiteralPath $bodyPath -Raw | ConvertFrom-Json
        if ($body.requests.Count -gt 20) { throw 'Batch exceeds Graph limit' }
        $global:requests.Add($url)
        if ($global:fixture['envelopeThrottle']) {
            $global:fixture['envelopeThrottle']=$false
            $global:LASTEXITCODE=1
            return 'ERROR: Too Many Requests({"error":{"code":"429","message":"private-fixture"}})'
        }
        $responses=@(foreach ($request in $body.requests) {
            if ($request.method -cne 'GET') { throw 'Batch attempted a cloud mutation' }
            $global:requests.Add('https://graph.microsoft.com/v1.0'+$request.url)
            $key=$request.url.TrimStart('/')
            if (-not $global:fixture.routes.ContainsKey($key)) { throw "Unexpected batch route: $key" }
            $route=$global:fixture.routes[$key]
            if ($route.ContainsKey('nativeFailure')) {
                & $env:NATIVE_PYTHON -c 'import sys; sys.exit(int(sys.argv[1]))' $route.nativeFailure
                return
            }
            if ($route['itemThrottle']) {
                $after=$route['itemThrottle']
                $route['itemThrottle']=$null
                @{id=$request.id; status=429; headers=@{'retry-after'=$after}}
            } else {
                @{id=$request.id; status=200; body=$route}
            }
        })
        if ($global:fixture['batchFault'] -eq 'missing') { $responses=@() }
        if ($global:fixture['batchFault'] -eq 'failed') { $responses[0].status=403 }
        if ($global:fixture['batchFault'] -eq 'throttled') { $responses[0].status=429 }
        if ($global:fixture['batchFault'] -eq 'duplicate') { $responses[1].id=$responses[0].id }
        [array]::Reverse($responses)
        return (@{responses=$responses} | ConvertTo-Json -Depth 20 -Compress)
    }
    if ($args[0] -ne 'rest' -or $args[([array]::IndexOf($args,'--method')+1)] -ne 'GET') {
        throw 'Unexpected non-read command in fixture'
    }
    $url=$args[([array]::IndexOf($args,'--url')+1)]
    $global:requests.Add($url)
    $uri=[Uri]$url
    if ($uri.Scheme -ne 'https' -or $uri.Host -ne 'graph.microsoft.com' -or $uri.UserInfo) { throw 'Unsafe request reached fixture transport' }
    $key=$uri.AbsolutePath -replace '^/v1.0/',''
    if ($uri.Query -match 'page=') { $key += $uri.Query }
    if (-not $global:fixture.routes.ContainsKey($key)) { throw "Unexpected fixture URL: $key" }
    $response=$global:fixture.routes[$key]
    if ($response['throttle']) {
        $response['throttle']=$false
        $global:LASTEXITCODE=1
        return 'ERROR: Too Many Requests({"headers":{"Retry-After":"5"},"error":{"code":"TooManyRequests","message":"private-fixture"}})'
    }
    if ($response.ContainsKey('nativeFailure')) {
        & $env:NATIVE_PYTHON -c 'import sys; print("denied-fixture-output"); sys.exit(int(sys.argv[1]))' $response.nativeFailure
        return
    }
    return ($response | ConvertTo-Json -Depth 20 -Compress)
}
if (Test-Path -LiteralPath ($env:AUDIT_OUTPUT + '.prior')) {
    . (Join-Path (Split-Path $env:AUDIT_SCRIPT) '../scripts/Private-Report.ps1')
    Write-OwnerOnlyReport -Content ([IO.File]::ReadAllText($env:AUDIT_OUTPUT + '.prior')) -Path $env:AUDIT_OUTPUT
}
try {
    & $env:AUDIT_SCRIPT -TenantId $env:AUDIT_TENANT -OutputPath $env:AUDIT_OUTPUT
} finally {
    ConvertTo-Json -InputObject @($global:requests) | Set-Content -LiteralPath $env:AUDIT_REQUESTS
}
'''


@unittest.skipUnless(shutil.which("pwsh"), "PowerShell 7.4+ is required")
class OAuthAuditTests(unittest.TestCase):
    def run_audit(self, scenario, tenant="11111111-1111-1111-1111-111111111111", previous=None):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder / "fixture.json").write_text(json.dumps(scenario), encoding="utf-8")
            (folder / "harness.ps1").write_text(HARNESS, encoding="utf-8")
            output = folder / "report.csv"
            if previous:
                (folder / "report.csv.prior").write_bytes(previous.encode("utf-8"))
            env = {**os.environ, "AUDIT_FIXTURE": str(folder / "fixture.json"),
                   "AUDIT_SCRIPT": os.environ.get("OAUTH_AUDIT_SOURCE", str(ROOT / "hardening/Audit-OAuthApps.ps1")),
                   "AUDIT_OUTPUT": str(output), "AUDIT_REQUESTS": str(folder / "requests.json"),
                   "AUDIT_TENANT": tenant, "NATIVE_PYTHON": sys.executable}
            result = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-File", str(folder / "harness.ps1")],
                                    env=env, capture_output=True, text=True, timeout=30, check=False)
            raw = output.read_bytes().decode("utf-8-sig") if output.exists() else None
            rows = list(csv.DictReader(raw.splitlines())) if raw and raw != previous else []
            requests = json.loads((folder / "requests.json").read_text(encoding="utf-8-sig"))
            return result, rows, requests, raw

    def test_successful_empty_audit_replaces_stale_rows(self):
        first, findings, _, previous = self.run_audit(fixture())
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertTrue(findings)
        empty = {"routes": {key: collection([]) for key in ("applications", "servicePrincipals", "oauth2PermissionGrants")}}
        result, rows, _, raw = self.run_audit(empty, previous=previous)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(rows, [])
        self.assertEqual(raw.splitlines(), [previous.splitlines()[0]])

    def test_paged_external_delegated_and_managed_identity_app_roles_are_reported(self):
        result, rows, requests, _ = self.run_audit(fixture())
        self.assertEqual(result.returncode, 0, result.stderr)
        by_id = {row["AppId"]: row for row in rows}
        self.assertEqual(set(by_id), {guid(101), guid(102), guid(103), guid(104)})
        self.assertEqual(len(rows), 4, "Local application and SP must not produce duplicate findings")
        self.assertEqual(by_id[guid(101)]["ObjectType"], "ApplicationRegistration")
        self.assertIn("ADMIN_CONSENTED_HIGH_PRIV:Mail.Read", by_id[guid(101)]["RiskFlags"])
        self.assertEqual(by_id[guid(102)]["ObjectType"], "ServicePrincipal")
        self.assertIn("USER_CONSENTED_HIGH_PRIV:Mail.ReadWrite", by_id[guid(102)]["RiskFlags"])
        self.assertIn(guid(9), by_id[guid(102)]["DelegatedPermissions"])
        managed = by_id[guid(103)]
        self.assertEqual(managed["ServicePrincipalType"], "ManagedIdentity")
        self.assertIn(f"{guid(9)}/{guid(500)}:Mail.Read", managed["ApplicationPermissions"])
        self.assertIn("HIGH_PRIV_APPLICATION_PERMISSION:Mail.Read", managed["RiskFlags"])
        self.assertEqual(sum("appRoleAssignments" in url for url in requests), 5)
        self.assertEqual(sum(url.endswith('/$batch') for url in requests), 2)
        self.assertTrue(any("servicePrincipals?$top=100&" in url for url in requests))

    def test_custom_default_and_unresolved_roles_remain_visible(self):
        scenario = fixture()
        scenario["routes"]["servicePrincipals?page=2"]["value"][1]["appRoles"].append({"id": guid(501), "value": "Custom.Reader"})
        path = f"servicePrincipals/{guid(3)}/appRoleAssignments?page=2"
        scenario["routes"][path]["value"] = [
            {"principalId": guid(3), "resourceId": guid(9), "appRoleId": guid(501)},
            {"principalId": guid(3), "resourceId": guid(9), "appRoleId": guid(0)},
            {"principalId": guid(3), "resourceId": guid(9), "appRoleId": guid(502)},
            {"principalId": guid(3), "resourceId": guid(88), "appRoleId": guid(500)}]
        result, rows, _, _ = self.run_audit(scenario)
        self.assertEqual(result.returncode, 0, result.stderr)
        managed = next(row for row in rows if row["AppId"] == guid(103))
        self.assertIn("Custom.Reader", managed["ApplicationPermissions"])
        self.assertIn("DEFAULT_ACCESS", managed["ApplicationPermissions"])
        self.assertEqual(managed["ApplicationPermissions"].count("UNRESOLVED"), 2)
        self.assertIn("UNRESOLVED_APPLICATION_PERMISSION", managed["RiskFlags"])
        self.assertNotIn("HIGH_PRIV_APPLICATION_PERMISSION", managed["RiskFlags"])

    def test_read_and_envelope_429_respect_delay_and_retry_only_failed_items(self):
        scenario = fixture()
        scenario["envelopeThrottle"] = True
        scenario["routes"]["applications?page=2"]["throttle"] = True
        for n, seconds in [(1, "3"), (3, "7")]:
            scenario["routes"][f"servicePrincipals/{guid(n)}/appRoleAssignments"]["itemThrottle"] = seconds
        result, rows, requests, _ = self.run_audit(scenario)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("private-fixture", result.stderr + result.stdout)
        self.assertEqual([r for r in requests if r.startswith("wait:")], ["wait:5", "wait:2", "wait:7"])
        self.assertEqual(len(rows), 4)
        for n in (1, 2, 3, 9):
            page = GRAPH + f"servicePrincipals/{guid(n)}/appRoleAssignments"
            self.assertEqual(requests.count(page), 2 if n in (1, 3) else 1)
        self.assertEqual(requests.count(GRAPH + f"servicePrincipals/{guid(3)}/appRoleAssignments?page=2"), 1)

    def test_delay_limit_and_retry_budget_preserve_prior_report(self):
        for seconds in ("31", "invalid", "-1"):
            scenario = fixture()
            scenario["routes"][f"servicePrincipals/{guid(3)}/appRoleAssignments"]["itemThrottle"] = seconds
            result, _, requests, raw = self.run_audit(scenario, previous="prior")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Retry-After", result.stderr)
            self.assertEqual(raw, "prior")
            self.assertFalse(any(r.startswith("wait:") for r in requests))
        scenario = fixture()
        scenario["batchFault"] = "throttled"
        result, _, requests, raw = self.run_audit(scenario, previous="prior")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(raw, "prior")
        self.assertEqual([r for r in requests if r.startswith("wait:")], ["wait:2", "wait:4", "wait:8"])

    def test_total_wait_budget_spans_distinct_pages(self):
        scenario = fixture()
        name = f"servicePrincipals/{guid(2)}/appRoleAssignments"
        for n in range(5):
            key = name if not n else f"{name}?page={n}"
            scenario["routes"][key] = {**collection([], f"{name}?page={n+1}"), "itemThrottle": "30"}
        result, _, requests, raw = self.run_audit(scenario, previous="prior")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("retry budget exhausted", result.stderr)
        self.assertEqual(raw, "prior")
        self.assertEqual(requests.count("wait:30"), 4)

    def test_repeated_grants_have_one_score_per_distinct_flag(self):
        scenario = fixture()
        grants = scenario["routes"]["oauth2PermissionGrants?page=2"]["value"]
        grants.extend([grants[0], {**grants[0], "scope": "mail.read"}])
        result, rows, _, _ = self.run_audit(scenario)
        self.assertEqual(result.returncode, 0, result.stderr)
        local = next(row for row in rows if row["AppId"] == guid(101))
        self.assertEqual(local["RiskScore"], "1")
        self.assertEqual(local["RiskHitCount"], "3")
        self.assertEqual(len(local["RiskFlags"].split("; ")), 1)

    def test_incomplete_failed_and_duplicate_batch_items_never_export(self):
        for fault in ('missing', 'failed', 'throttled', 'duplicate'):
            with self.subTest(fault=fault):
                scenario = fixture()
                scenario['batchFault'] = fault
                result, _, _, raw = self.run_audit(scenario, previous='prior report\n')
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(raw, 'prior report\n')

    def test_assignment_nextlink_stays_on_exact_client_collection(self):
        for link in ('https://graph.microsoft.com:444/v1.0/servicePrincipals/x/appRoleAssignments',
                     GRAPH + 'users', 'https://other.example/v1.0/users',
                     GRAPH + f'servicePrincipals/{guid(3)}/appRoleAssignments'):
            with self.subTest(link=link):
                scenario = fixture()
                scenario['routes'][f'servicePrincipals/{guid(3)}/appRoleAssignments']['@odata.nextLink'] = link
                result, _, _, raw = self.run_audit(scenario)
                self.assertNotEqual(result.returncode, 0)
                self.assertIsNone(raw)

    def test_two_thousand_principals_use_bounded_batches_and_indexed_grants(self):
        principals = [principal(number) for number in range(1, 2001)]
        grants = [{"clientId": guid(number % 2000 + 1), "resourceId": guid(2001),
                   "scope": "Mail.Read", "consentType": "Principal"} for number in range(5000)]
        routes = {"applications": collection([]), "servicePrincipals": collection(principals),
                  "oauth2PermissionGrants": collection(grants)}
        for sp in principals:
            routes[f"servicePrincipals/{sp['id']}/appRoleAssignments"] = collection([])
        result, rows, requests, _ = self.run_audit({"routes": routes})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(rows), 2000)
        self.assertEqual(sum(url.endswith('/$batch') for url in requests), 100)
        self.assertTrue(all('USER_CONSENTED_HIGH_PRIV:Mail.Read' in row['RiskFlags'] for row in rows))

    def test_http_exemption_uses_exact_loopback_host_and_checks_enterprise_reply_urls(self):
        uris = ["http://localhost/cb", "http://127.0.0.1:9000/cb", "http://[::1]/cb",
                "http://localhost.evil.example/cb", "http://127.0.0.1.evil.example/cb",
                "http://remote.example/localhost", "http://remote.example/?host=127.0.0.1",
                "http://localhost@remote.example/cb", "https://remote.example/cb"]
        scenario = {"routes": {"applications": collection([]), "oauth2PermissionGrants": collection([]),
                               "servicePrincipals": collection([principal(i + 20, replyUrls=[uri]) for i, uri in enumerate(uris)])}}
        for i in range(len(uris)):
            scenario["routes"][f"servicePrincipals/{guid(i + 20)}/appRoleAssignments"] = collection([])
        result, rows, _, _ = self.run_audit(scenario)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual({row["AppId"] for row in rows}, {guid(i + 120) for i in range(3, 8)})
        self.assertTrue(all("NON_HTTPS_REDIRECT" in row["RiskFlags"] for row in rows))

    def test_formula_like_names_are_neutralized_only_in_csv(self):
        names = ["=fixture", "+fixture", "-fixture", "@fixture", "  =fixture", "\tfixture", "\rfixture", "\nfixture", "Normal fixture"]
        scenario = {"routes": {"applications": collection([
            app(i + 20, displayName=name, signInAudience="AzureADMultipleOrgs") for i, name in enumerate(names)]),
            "oauth2PermissionGrants": collection([]), "servicePrincipals": collection([])}}
        result, _, _, raw = self.run_audit(scenario)
        self.assertEqual(result.returncode, 0, result.stderr)
        import io
        rows = list(csv.DictReader(io.StringIO(raw)))
        self.assertEqual([row["AppName"] for row in rows], ["'" + name for name in names[:-1]] + [names[-1]])
        self.assertTrue(all(row["RiskScore"] == "1" for row in rows))
        self.assertIn("=fixture", result.stdout)

    def test_registration_http_uri_cannot_hide_loopback_text_in_remote_host_path_or_query(self):
        uris = ["http://localhost.evil.example/cb", "http://remote.example/localhost",
                "http://remote.example/?host=127.0.0.1"]
        scenario = {"routes": {"applications": collection([
            app(i + 20, web={"redirectUris": [uri]}) for i, uri in enumerate(uris)]),
            "oauth2PermissionGrants": collection([]), "servicePrincipals": collection([])}}
        result, rows, _, _ = self.run_audit(scenario)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual({row["AppId"] for row in rows}, {guid(i + 120) for i in range(3)})
        self.assertTrue(all("NON_HTTPS_REDIRECT" in row["RiskFlags"] for row in rows))

    def test_later_page_native_failures_never_export_partial_or_clean_results(self):
        for code in (1, 7, 29):
            with self.subTest(code=code):
                scenario = fixture()
                path = f"servicePrincipals/{guid(3)}/appRoleAssignments?page=2"
                scenario["routes"][path] = {"nativeFailure": code}
                result, rows, _, raw = self.run_audit(scenario, previous="prior report\n")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(raw, "prior report\n")
                self.assertFalse(rows)
                self.assertNotIn("Audit complete", result.stdout)
                self.assertNotIn("denied-fixture-output", result.stdout + result.stderr)

    def test_invalid_cyclic_and_off_host_pages_abort_before_export(self):
        variants = [{"value": {}}, {"value": None}, {"value": [], "@odata.nextLink": {"url": "bad"}},
                    {"value": [], "@odata.nextLink": GRAPH + "applications"},
                    {"value": [], "@odata.nextLink": "https://graph.microsoft.com.evil.example/page"},
                    {"value": [], "@odata.nextLink": "https://user@graph.microsoft.com/page"},
                    {"value": [], "@odata.nextLink": "http://graph.microsoft.com/page"}]
        for response in variants:
            with self.subTest(response=response):
                scenario = fixture()
                scenario["routes"]["applications"] = response
                result, _, requests, raw = self.run_audit(scenario)
                self.assertNotEqual(result.returncode, 0)
                self.assertIsNone(raw)
                self.assertLessEqual(len(requests), 2)
                self.assertTrue(all("evil.example" not in uri and "user@" not in uri for uri in requests))

    def test_unmatched_grant_and_wrong_assignment_client_cannot_silently_disappear(self):
        for kind in ("grant", "assignment"):
            scenario = fixture()
            if kind == "grant":
                scenario["routes"]["oauth2PermissionGrants?page=2"]["value"][0]["clientId"] = guid(88)
            else:
                path = f"servicePrincipals/{guid(3)}/appRoleAssignments?page=2"
                scenario["routes"][path]["value"][0]["principalId"] = guid(88)
            result, _, _, raw = self.run_audit(scenario)
            self.assertNotEqual(result.returncode, 0)
            self.assertIsNone(raw)

    def test_account_failure_or_tenant_mismatch_stops_before_graph_reads(self):
        for failure in (True, False):
            scenario = fixture()
            scenario["accountFailure"] = failure
            result, _, requests, raw = self.run_audit(scenario, tenant=guid(77))
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(requests, [])
            self.assertIsNone(raw)


if __name__ == "__main__":
    unittest.main()
