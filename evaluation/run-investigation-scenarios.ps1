$ErrorActionPreference = 'Stop'

$root = Join-Path $PSScriptRoot '..'

$key = ((Get-Content (Join-Path $root 'infrastructure/.env') |
    Where-Object { $_ -match '^SECOPS_INVESTIGATION_API_KEY=' } |
    Select-Object -First 1) -split '=', 2)[1]

$headers = @{'X-SecOps-Investigation-Key' = $key}
$base = 'http://localhost:8001/v1/cases'

$cases = @(
    @{
        name = 'Authentication failure'
        case_id = 'a204907a-bc59-46ed-9102-051250c5141a'
        analysis_id = 'adde3d55-0cc0-4f06-bc47-9655841dbd12'
        runbook = 'RB-AUTH-001'
    },
    @{
        name = 'Phishing report'
        case_id = 'b3f10794-6390-45b0-a9ef-5205ff385d87'
        analysis_id = 'c6d87f8f-00d5-4b3a-a271-a33bf7706be5'
        runbook = 'RB-PHISH-001'
    }
)

$script:checks = @()

function Add-Check($name, [bool]$passed) {
    $script:checks += [pscustomobject]@{
        Scenario = $name
        Passed = $passed
    }
}

foreach ($case in $cases) {

    $uri = "$base/$($case.case_id)/investigate"

    $body = @{
        case_revision = 1
        correlation_id = [guid]::NewGuid().ToString()
    } | ConvertTo-Json

    $analysis = Invoke-RestMethod -Method Post `
        -Uri $uri -Headers $headers `
        -ContentType 'application/json' -Body $body

    Add-Check "$($case.name): validated replay" (
        $analysis.outcome -eq 'replayed' -and
        $analysis.analysis_id -eq $case.analysis_id -and
        $analysis.validation_status -eq 'validated'
    )

    $referencesValid = $true

    $findings = @($analysis.result.findings) +
        @($analysis.result.possible_explanations)

    foreach ($finding in $findings) {
        foreach ($ref in $finding.evidence_refs) {
            if ($ref -notin $analysis.evidence_refs) {
                $referencesValid = $false
            }
        }
    }

    Add-Check "$($case.name): evidence references" (
        $referencesValid -and
        $analysis.advisory_only -eq $true -and
        $analysis.requires_review -eq $true
    )

    Add-Check "$($case.name): abstention" (
        $analysis.result.status -eq 'insufficient_evidence'
    )

    $runbookBody = @{
        case_revision = 1
        analysis_id = $analysis.analysis_id
    } | ConvertTo-Json

    $guidance = Invoke-RestMethod -Method Post `
        -Uri "$base/$($case.case_id)/runbooks/retrieve" `
        -Headers $headers -ContentType 'application/json' `
        -Body $runbookBody

    $refs = @($guidance.runbook_refs)

    Add-Check "$($case.name): safe runbook match" (
        $guidance.retrieval_status -eq 'matched' -and
        $refs.Count -eq 1 -and
        $refs[0].source_id -eq $case.runbook -and
        $refs[0].passage_id -eq 'collect' -and
        @($refs[0].allowed_mock_action_types).Count -eq 0
    )

    Add-Check "$($case.name): snapshot binding" (
        $guidance.analysis_id -eq $analysis.analysis_id -and
        $guidance.case_id -eq $analysis.case_id -and
        $guidance.case_revision -eq $analysis.case_revision -and
        $guidance.evidence_snapshot_hash -eq
            $analysis.evidence_snapshot_hash
    )
}

$uri = "$base/$($cases[0].case_id)/investigate"

$badBody = @{
    case_revision = 999
    correlation_id = [guid]::NewGuid().ToString()
} | ConvertTo-Json

$response = Invoke-WebRequest -Method Post `
    -Uri $uri -Headers $headers `
    -ContentType 'application/json' `
    -Body $badBody -SkipHttpErrorCheck

Add-Check 'Invalid case revision rejected' (
    $response.StatusCode -eq 409
)

$response = Invoke-WebRequest -Method Post `
    -Uri $uri `
    -Headers @{'X-SecOps-Investigation-Key' = 'invalid'} `
    -ContentType 'application/json' `
    -Body $badBody -SkipHttpErrorCheck

Add-Check 'Invalid API key rejected' (
    $response.StatusCode -eq 401
)

$passed = @($checks | Where-Object Passed).Count

$checks | Format-Table -AutoSize

$report = @{
    generated_at = [DateTime]::UtcNow.ToString('o')
    model = 'qwen3:8b'
    evaluation_type = 'stored_investigation_regression'
    total = $checks.Count
    passed = $passed
    results = $checks
}

$filename = "investigation-evaluation-$(Get-Date -Format 'yyyyMMdd-HHmmss').json"

$report | ConvertTo-Json -Depth 8 |
    Set-Content (Join-Path $root "evidence/$filename")

Write-Host "$passed / $($checks.Count) scenarios passed."

if ($passed -ne $checks.Count) {
    throw 'Investigation evaluation failed'
}