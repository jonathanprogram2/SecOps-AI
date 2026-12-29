$ErrorActionPreference = 'Stop'

$dc = @(
    '-p', 'secops-ai',
    '--env-file', 'infrastructure/.env',
    '-f', 'infrastructure/compose.yaml'
)

$api = 'http://localhost:8001'

$caseId = 'e2f50349-c463-4252-a437-f0ea9b3fee4c'
$revision = 2

$keyLine = Get-Content infrastructure/.env |
    Where-Object {
        $_ -match '^SECOPS_INVESTIGATION_API_KEY='
    } |
    Select-Object -First 1

if (-not $keyLine) {
    throw 'Investigation credential missing'
}

$key = ($keyLine -split '=', 2)[1].Trim().Trim('"').Trim("'")

$headers = @{
    'X-SecOps-Investigation-Key' = $key
}

$countsSql = @"
SELECT json_build_object(
    'cases', (SELECT COUNT(*) FROM secops.cases),
    'evidence', (SELECT COUNT(*) FROM secops.evidence),
    'analyses', (SELECT COUNT(*) FROM secops.analyses),
    'proposals', (SELECT COUNT(*) FROM secops.proposals),
    'approvals', (SELECT COUNT(*) FROM secops.approvals),
    'simulations', (SELECT COUNT(*) FROM secops.simulated_actions),
    'audit_events', (SELECT COUNT(*) FROM secops.audit_events),
    'knowledge', (SELECT COUNT(*) FROM secops.knowledge_passages)
)::text;
"@

function Get-DatabaseCounts {
    $result = docker compose @dc exec -T app-db psql `
        -U postgres -d secops -At -v ON_ERROR_STOP=1 `
        -c $countsSql

    if ($LASTEXITCODE -ne 0) {
        throw 'Unable to inspect database counts'
    }

    return ($result -join '').Trim()
}

$before = Get-DatabaseCounts

$body = @{
    case_revision = $revision
} | ConvertTo-Json

$uri = "$api/v1/agentic/cases/$caseId/investigate"

Write-Host 'Running live agentic RAG investigation...'

$result = Invoke-RestMethod `
    -Method Post `
    -Uri $uri `
    -Headers $headers `
    -ContentType 'application/json' `
    -Body $body `
    -TimeoutSec 540

$invalid = Invoke-WebRequest `
    -Method Post `
    -Uri $uri `
    -Headers @{
        'X-SecOps-Investigation-Key' = 'invalid'
    } `
    -ContentType 'application/json' `
    -Body $body `
    -SkipHttpErrorCheck

$staleBody = @{
    case_revision = 999999
} | ConvertTo-Json

$stale = Invoke-WebRequest `
    -Method Post `
    -Uri $uri `
    -Headers $headers `
    -ContentType 'application/json' `
    -Body $staleBody `
    -SkipHttpErrorCheck

$after = Get-DatabaseCounts

$checks = [ordered]@{
    'Current graph version' = (
        $result.graph_version -eq '1.2'
    )

    'MCP evidence retrieved' = (
        $result.mcp_tools -contains 'get_evidence_bundle'
    )

    'RAG context retrieved' = (
        $result.knowledge_status -eq 'retrieved'
    )

    'Single retrieval attempt' = (
        $result.retrieval_attempts -eq 1
    )

    'Bounded knowledge passages' = (
        $result.knowledge_context.passages.Count -ge 1 -and
        $result.knowledge_context.passages.Count -le 3
    )

    'Knowledge snapshot hash present' = (
        $result.knowledge_context.knowledge_context_hash `
            -match '^[a-f0-9]{64}$'
    )

    'RAG graph node executed' = (
        $result.trace -contains 'retrieve_rag_context'
    )

    'Structured analysis returned' = (
        $null -ne $result.analysis
    )

    'Bounded reasoning calls' = (
        $result.model_calls -ge 1 -and
        $result.model_calls -le 2
    )

    'Read-only advisory' = (
        $result.read_only -eq $true -and
        $result.persisted -eq $false
    )

    'Human approval still required' = (
        $result.requires_review -eq $true -and
        $result.action_authorized -eq $false
    )

    'Invalid credentials rejected' = (
        $invalid.StatusCode -eq 401
    )

    'Stale revision rejected' = (
        $stale.StatusCode -eq 409
    )

    'Database record counts unchanged' = (
        $before -ceq $after
    )
}

$checks.GetEnumerator() | ForEach-Object {
    [PSCustomObject]@{
        Scenario = $_.Key
        Passed = $_.Value
    }
} | Format-Table -AutoSize

$passed = @(
    $checks.Values | Where-Object {
        $_ -eq $true
    }
).Count

$report = @{
    phase = '6A'
    graph_version = $result.graph_version
    status = $result.status
    reason = $result.reason
    model_calls = $result.model_calls
    knowledge_status = $result.knowledge_status
    trace = $result.trace
    checks = $checks
    passed = $passed
    total = $checks.Count
    generated_at = (Get-Date).ToString('o')
}

New-Item -ItemType Directory `
    -Force evaluation/reports | Out-Null

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'

$reportPath = "evaluation/reports/phase6a-$stamp.json"

$report |
    ConvertTo-Json -Depth 10 |
    Set-Content $reportPath

Write-Host "$passed / $($checks.Count) scenarios passed."
Write-Host "Report saved: $reportPath"

if ($passed -ne $checks.Count) {
    exit 1
}