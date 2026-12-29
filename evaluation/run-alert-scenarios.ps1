param(
    [Parameter(Mandatory = $true)]
    [string]$Anchor
)

$ErrorActionPreference = "Stop"

$runId = [Guid]::NewGuid().ToString("N").Substring(0, 12)

$start = [DateTimeOffset]::Parse($Anchor).ToUniversalTime()

if ($start.Minute % 15 -ne 0 -or $start.Second -ne 0 -or $start.Millisecond -ne 0) {
    throw "Anchor must align with a 15-minute UTC window."
}

$dc = @(
    '-p','secops-ai',
    '--env-file','infrastructure/.env',
    '-f','infrastructure/compose.yaml'
)

$from = $start.ToString("yyyy-MM-dd HH:mm:sszzz")
$to = $start.AddMinutes(105).ToString("yyyy-MM-dd HH:mm:sszzz")

$query = "SELECT COUNT(*) FROM secops.alerts WHERE observed_at >= TIMESTAMPTZ '$from' AND observed_at < TIMESTAMPTZ '$to';"

$count = docker compose @dc exec -T app-db psql -U postgres -d secops -tA -c $query

if ($LASTEXITCODE -ne 0 -or [int]$count -ne 0) {
    throw "Evaluation window unavailable. Choose a different anchor."
}

$apiKey = ((Get-Content infrastructure\.env |
    Where-Object { $_ -match '^SECOPS_INGEST_API_KEY=' } |
    Select-Object -First 1) -split '=',2)[1]

$alerts = Get-Content fixtures\alerts.json -Raw |
    ConvertFrom-Json -AsHashtable -DateKind String

$expected = (Get-Content fixtures\expected_alerts.json -Raw |
    ConvertFrom-Json).scenarios

$originalStart = [DateTimeOffset]::Parse(
    $alerts[0].observed_at
)

$groups = @{}

$results = for ($i = 0; $i -lt $alerts.Count; $i++) {

    $payload = $alerts[$i] |
        ConvertTo-Json -Depth 5 |
        ConvertFrom-Json -AsHashtable -DateKind String

    if ($payload.ContainsKey("source_event_id")) {
        $payload.source_event_id = "EVAL-$runId-$($payload.source_event_id)"
    }

    $offset = [DateTimeOffset]::Parse(
        $payload.observed_at
    ) - $originalStart

    $payload.observed_at = $start.Add($offset).ToString(
        "yyyy-MM-dd'T'HH:mm:ss'Z'"
    )

    $response = Invoke-RestMethod `
        -Method Post `
        -Uri "http://localhost:8001/v1/alerts" `
        -Headers @{"X-SecOps-Api-Key" = $apiKey} `
        -ContentType "application/json" `
        -Body ($payload | ConvertTo-Json -Depth 5) `
        -SkipHttpErrorCheck `
        -StatusCodeVariable httpStatus `
        -TimeoutSec 15

    $want = $expected[$i]

    $actualOutcome = if ($httpStatus -eq 422) {
        "rejected"
    } else {
        $response.outcome
    }

    $caseMatch = $false

    if ($null -eq $want.case_group) {
        $caseMatch = -not $response.case_id
    }
    elseif ($groups.ContainsKey($want.case_group)) {
        $caseMatch = $groups[$want.case_group] -eq $response.case_id
    }
    elseif ($response.case_id -and $response.case_id -notin $groups.Values) {
        $groups[$want.case_group] = $response.case_id
        $caseMatch = $true
    }

    $expectedHttp = if ($want.outcome -eq "rejected") {
        422
    } else {
        200
    }

    $passed = (
        $httpStatus -eq $expectedHttp -and
        $actualOutcome -eq $want.outcome -and
        $response.priority -eq $want.priority -and
        $caseMatch
    )

    [pscustomobject]@{
        Step = $i + 1
        HTTP = $httpStatus
        Expected = $want.outcome
        Actual = $actualOutcome
        Priority = $response.priority
        CaseGroup = $want.case_group
        CaseId = $response.case_id
        Passed = $passed
    }
}

$passedCount = @(
    $results | Where-Object { $_.Passed }
).Count

$results | Format-Table Step, HTTP, Expected, Actual, Priority, Passed

$report = @{
    run_id = $runId
    anchor = $start.ToString("o")
    total = $results.Count
    passed = $passedCount
    results = $results
}

$report | ConvertTo-Json -Depth 8 |
    Set-Content "evidence/alert-evaluation-$runId.json"

Write-Host "$passedCount / $($results.Count) scenarios passed."

if ($passedCount -ne $results.Count) {
    throw "Scenario evaluation failed."
}