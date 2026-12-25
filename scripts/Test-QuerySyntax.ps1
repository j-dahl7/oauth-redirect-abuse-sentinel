[CmdletBinding()]
param([Parameter(Mandatory)][string]$KustoAssembly)
$ErrorActionPreference = 'Stop'
Add-Type -Path $KustoAssembly
# These are documented column types, not a tenant data fixture. Dynamic payload
# property presence and production matching still require a workspace check.
# https://learn.microsoft.com/azure/azure-monitor/reference/tables/signinlogs
$signins = '(TimeGenerated:datetime,CreatedDateTime:datetime,AADTenantId:string,UserId:string,UserPrincipalName:string,IPAddress:string,AppDisplayName:string,AppId:string,ResourceDisplayName:string,ResultType:string,RiskLevelDuringSignIn:string,RiskEventTypes_V2:string,CorrelationId:string,Location:string,LocationDetails:dynamic,TokenIssuerType:string)'
# https://learn.microsoft.com/azure/azure-monitor/reference/tables/auditlogs
$audits = '(TimeGenerated:datetime,ActivityDateTime:datetime,AADTenantId:string,OperationName:string,Result:string,ResultReason:string,InitiatedBy:dynamic,TargetResources:dynamic,Id:string,CorrelationId:string)'
$tables = @(
    [Kusto.Language.Symbols.TableSymbol]::new('SigninLogs', $signins, 'Documented sign-in column types'),
    [Kusto.Language.Symbols.TableSymbol]::new('AuditLogs', $audits, 'Documented audit column types')
)
$database = [Kusto.Language.Symbols.DatabaseSymbol]::new('OfflineValidation', [Kusto.Language.Symbols.Symbol[]]$tables)
$kustoState = [Kusto.Language.GlobalState]::Default.WithDatabase($database)
function Assert-Query {
    param([string]$Query, [string]$Name, [string[]]$RequiredStringColumns = @())
    $code = [Kusto.Language.KustoCode]::ParseAndAnalyze($Query, $kustoState, [Kusto.Language.Utils.CancellationToken]::new())
    $diagnostics = @($code.GetDiagnostics())
    if ($diagnostics.Count) {
        $diagnostics | Select-Object Code, Severity, Message | Format-Table
        throw "$Name failed offline KQL semantic analysis."
    }
    foreach ($column in $RequiredStringColumns) {
        $result = @($code.ResultType.Columns | Where-Object Name -eq $column)
        if ($result.Count -ne 1 -or $result[0].Type.Name -ne 'string') {
            throw "$Name is missing the mapped/correlation string column $column."
        }
    }
}
$source = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Deploy-Lab.ps1') -Raw
$queries = [regex]::Matches($source, '(?s)query\s+= @"\r?\n(.*?)\r?\n"@')
if ($queries.Count -ne 4) { throw 'Expected all four deployed queries.' }
# The consent target is a directory object, which need not be an application client ID.
$consentTarget = @('DirectoryId','TargetType','TargetObjectId')
# Rules 1 and 4 also attach ConsentOutcome to the alert as a custom detail.
$required = @{
    0 = @('ConsentUserId','SourceIP','ConsentOutcome') + $consentTarget
    1 = @('InitiatedByUserId','RedirectUri')
    2 = @('AppIdUsed')
    3 = @('ConsentOutcome') + $consentTarget
}
for ($index=0; $index -lt $queries.Count; $index++) {
    Assert-Query -Query $queries[$index].Groups[1].Value.Replace('`$', '$') -Name "Rule $($index+1)" -RequiredStringColumns ($required[$index] + @('EvidenceKey'))
}
$hunts = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../detection/hunting-queries.kql') -Raw
# The trailing consent review is a standalone query, separate from Hunt 5.
$sections = [regex]::Split($hunts, '(?m)^// Separate data-quality review .+$')
if ($sections.Count -ne 2) { throw 'Expected a separate consent data-quality review.' }
Assert-Query -Query $sections[1] -Name 'Consent data-quality review' -RequiredStringColumns @('AADTenantId','Id','TargetType','TargetObjectId')
$parts = [regex]::Split($sections[0], '// HUNT [1-5]:')
if ($parts.Count -ne 6) { throw 'Expected all five hunting queries.' }
for ($index=1; $index -lt $parts.Count; $index++) {
    # Strip each section's title/purpose comments before its closing separator.
    $query = [regex]::Split($parts[$index], '// -+\r?\n', 2)[1]
    $columns = @()
    if ($index -eq 5) { $columns = @('AADTenantId','CorrelationUserId','AppId','ErrorIP','SuccessIP') }
    Assert-Query -Query $query -Name "Hunt $index" -RequiredStringColumns $columns
}
$workbookQueries = [regex]::Matches($source, '"version": "KqlItem/1.0",\s*"query": ("(?:\\.|[^"\\])*")')
if ($workbookQueries.Count -ne 4) { throw 'Expected all four workbook queries.' }
foreach ($query in $workbookQueries) {
    Assert-Query -Query ($query.Groups[1].Value | ConvertFrom-Json) -Name 'Workbook query'
}
Write-Host 'PASS: four deployed rules, five hunts, a consent data-quality review, and four workbook queries parse and bind; mapped string columns exist. No tenant query was run.'
