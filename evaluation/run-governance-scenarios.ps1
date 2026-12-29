$ErrorActionPreference = 'Stop'

$dc = @(
    '-p', 'secops-ai',
    '--env-file', 'infrastructure/.env',
    '-f', 'infrastructure/compose.yaml'
)

$caseId = 'e2f50349-c463-4252-a437-f0ea9b3fee4c'
$proposalId = '4a54063f-30e1-4b98-aadb-5debff4d3b6e'
$approvalId = '8700cc79-a212-495f-811c-6d7d035b29b8'

$proposalHash = 'e915882a1dc6ced285e3f96e0a7fbb566f33c94f1d2a6f9cb981bc79b8070ff3'

$executionKey = ((Get-Content infrastructure/.env |
    Where-Object { $_ -match '^SECOPS_EXECUTION_API_KEY=' } |
    Select-Object -First 1) -split '=', 2)[1]

$proposalKey = ((Get-Content infrastructure/.env |
    Where-Object { $_ -match '^SECOPS_PROPOSAL_API_KEY=' } |
    Select-Object -First 1) -split '=', 2)[1]

$headers = @{'X-SecOps-Execution-Key' = $executionKey}

$uri = "http://localhost:8001/v1/cases/$caseId/proposals/$proposalId/execute"

$validBody = @{
    case_revision = 2
    proposal_hash = $proposalHash
    approval_id = $approvalId
}

$script:checks = @()

function Add-Check($name, [bool]$passed) {
    $script:checks += [pscustomobject]@{
        Scenario = $name
        Passed = $passed
    }
}

function Submit-Simulation($payload, $authHeaders) {

    Invoke-WebRequest -Method Post `
        -Uri $uri `
        -Headers $authHeaders `
        -ContentType 'application/json' `
        -Body ($payload | ConvertTo-Json -Compress) `
        -SkipHttpErrorCheck
}

$response = Submit-Simulation $validBody @{}

Add-Check 'Missing execution credential rejected' (
    $response.StatusCode -eq 401
)

$response = Submit-Simulation $validBody @{
    'X-SecOps-Execution-Key' = $proposalKey
}

Add-Check 'Proposal credential cannot execute' (
    $response.StatusCode -eq 401
)

$badBody = $validBody.Clone()
$badBody.approval_id = [guid]::NewGuid().ToString()

$response = Submit-Simulation $badBody $headers

Add-Check 'Missing approval rejected' (
    $response.StatusCode -eq 409
)

$badBody = $validBody.Clone()
$badBody.case_revision = 1

$response = Submit-Simulation $badBody $headers

Add-Check 'Stale revision rejected' (
    $response.StatusCode -eq 409
)

$badBody = $validBody.Clone()
$badBody.proposal_hash = '0' * 64

$response = Submit-Simulation $badBody $headers

Add-Check 'Incorrect proposal hash rejected' (
    $response.StatusCode -eq 409
)

$response = Submit-Simulation $validBody $headers

if ($response.StatusCode -ne 200) {
    Write-Host $response.Content
    throw 'Approved simulation failed'
}

$first = $response.Content | ConvertFrom-Json

Add-Check 'Approved mock response succeeded' (
    $first.outcome -in @('simulated', 'replayed') -and
    $first.status -eq 'simulated' -and
    $first.action_type -eq 'mock_ticket' -and
    $first.approval_id -eq $approvalId -and
    $first.external_delivery -eq $false
)

$response = Submit-Simulation $validBody $headers

if ($response.StatusCode -ne 200) {
    throw 'Simulation replay failed'
}

$second = $response.Content | ConvertFrom-Json

Add-Check 'Replay returned same action' (
    $second.outcome -eq 'replayed' -and
    $second.action_id -eq $first.action_id -and
    $second.simulation_performed -eq $false
)

$count = [int](docker compose @dc exec -T app-db psql `
    -U postgres -d secops -At `
    -c "SELECT COUNT(*) FROM secops.simulated_actions WHERE proposal_id = '$proposalId';")

Add-Check 'Exactly one stored action' (
    $count -eq 1
)

$passed = @($checks | Where-Object Passed).Count

$checks | Format-Table -AutoSize

$first | ConvertTo-Json -Depth 8

$report = @{
    generated_at = [DateTime]::UtcNow.ToString('o')
    total = $checks.Count
    passed = $passed
    first_outcome = $first.outcome
    action_id = $first.action_id
    proposal_id = $proposalId
    results = $checks
}

$filename = "governance-evaluation-$(Get-Date -Format 'yyyyMMdd-HHmmss').json"

$report | ConvertTo-Json -Depth 8 |
    Set-Content "evidence/$filename"

Write-Host "$passed / $($checks.Count) scenarios passed."

if ($passed -ne $checks.Count) {
    throw 'Governance evaluation failed'
}