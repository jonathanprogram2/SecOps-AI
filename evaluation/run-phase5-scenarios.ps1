param(
    [string]$SimulatedCaseId = 'e2f50349-c463-4252-a437-f0ea9b3fee4c',
    [string]$RecoveredCaseId = 'acec30c0-5759-4b2b-87b6-276bf2e0068e'
)

$ErrorActionPreference = 'Stop'
$base = 'http://localhost:8001'

function Get-LocalKey($name) {
    $line = Get-Content infrastructure/.env |
        Where-Object { $_ -match "^$name=" } |
        Select-Object -First 1

    if (-not $line) {
        throw "Missing required credential: $name"
    }

    return ($line -split '=', 2)[1]
}

$read = @{
    'X-SecOps-Read-Key' = (Get-LocalKey 'SECOPS_READ_API_KEY')
}

$recovery = @{
    'X-SecOps-Recovery-Key' = (Get-LocalKey 'SECOPS_RECOVERY_API_KEY')
}

$results = [System.Collections.Generic.List[object]]::new()

function Check($name, [scriptblock]$test) {
    try {
        $passed = [bool](& $test)
    }
    catch {
        $passed = $false
    }

    $results.Add([pscustomobject]@{
        Scenario = $name
        Passed = $passed
    })
}

$detail = Invoke-RestMethod `
    "$base/v1/ops/cases/$SimulatedCaseId" -Headers $read

$audit = Invoke-RestMethod `
    "$base/v1/ops/cases/$SimulatedCaseId/audit" -Headers $read

$recovered = Invoke-RestMethod `
    "$base/v1/ops/cases/$RecoveredCaseId/audit" -Headers $read

$request = @($recovered.audit_events |
    Where-Object { $_.event_type -eq 'RECOVERY_REQUESTED' }) |
    Select-Object -First 1

if (-not $request) {
    throw 'No recovery request found for the recovered case.'
}

$recoveryId = $request.correlation_id

$recoveredRevision = $recovered.case_revision
$simulatedRevision = $detail.case.revision

Check 'Missing audit credentials rejected' {
    $r = Invoke-WebRequest `
        "$base/v1/ops/cases/$SimulatedCaseId/audit" `
        -SkipHttpErrorCheck

    $r.StatusCode -eq 401
}

Check 'All evidence integrity checks passed' {
    $audit.integrity_passed -eq $true -and
    @($audit.checks).Count -eq 5
}

Check 'Audit remains read only' {
    $audit.read_only -eq $true -and
    $audit.action_authorized -eq $false
}

Check 'Exactly one recorded simulation' {
    @($detail.simulated_actions.items).Count -eq 1
}

Check 'Unknown audit case rejected' {
    $unknown = [guid]::NewGuid().ToString()

    $r = Invoke-WebRequest `
        "$base/v1/ops/cases/$unknown/audit" `
        -Headers $read -SkipHttpErrorCheck

    $r.StatusCode -eq 404
}

Check 'Recovery request replay blocked' {
    $body = @{
        case_revision = $recoveredRevision
        request_id = $recoveryId
    } | ConvertTo-Json

    $r = Invoke-RestMethod -Method Post `
        "$base/v1/recovery/cases/$RecoveredCaseId/requests" `
        -Headers $recovery -ContentType 'application/json' `
        -Body $body

    $r.dispatch -eq $false -and
    $r.outcome -eq 'replayed'
}

Check 'Existing analysis prevents recovery' {
    $body = @{
        case_revision = $simulatedRevision
        request_id = [guid]::NewGuid().ToString()
    } | ConvertTo-Json

    $r = Invoke-RestMethod -Method Post `
        "$base/v1/recovery/cases/$SimulatedCaseId/requests" `
        -Headers $recovery -ContentType 'application/json' `
        -Body $body

    $r.dispatch -eq $false -and
    $r.outcome -eq 'analysis_already_recorded'
}

Check 'Stale recovery revision rejected' {
    $body = @{
        case_revision = $simulatedRevision + 1
        request_id = [guid]::NewGuid().ToString()
    } | ConvertTo-Json

    $r = Invoke-WebRequest -Method Post `
        "$base/v1/recovery/cases/$SimulatedCaseId/requests" `
        -Headers $recovery -ContentType 'application/json' `
        -Body $body -SkipHttpErrorCheck

    $r.StatusCode -eq 409
}

Check 'Reconciliation replay does not authorize action' {
    $body = @{ transport = 'returned' } | ConvertTo-Json

    $r = Invoke-RestMethod -Method Post `
        "$base/v1/recovery/cases/$RecoveredCaseId/requests/$recoveryId/finish" `
        -Headers $recovery -ContentType 'application/json' `
        -Body $body

    $r.replayed -eq $true -and
    $r.action_authorized -eq $false
}

Check 'Recovery audit record exists' {
    @($recovered.audit_events |
        Where-Object {
            $_.event_type -eq 'RECOVERY_RECONCILED' -and
            $_.correlation_id -eq $recoveryId
        }).Count -eq 1
}

Check 'Operations summary remains read only' {
    $r = Invoke-RestMethod `
        "$base/v1/ops/summary" -Headers $read

    $r.read_only -eq $true
}

Check 'No duplicate simulation after evaluation' {
    $r = Invoke-RestMethod `
        "$base/v1/ops/cases/$SimulatedCaseId" -Headers $read

    @($r.simulated_actions.items).Count -eq 1
}

$results | Format-Table -AutoSize

$passed = @($results | Where-Object Passed).Count
$total = $results.Count

New-Item -ItemType Directory `
    -Path evaluation/reports -Force | Out-Null

$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'

$report = @{
    project = 'SecOps AI'
    phase = '5'
    timestamp = (Get-Date).ToUniversalTime().ToString('o')
    passed = $passed
    total = $total
    scenarios = @($results)
}

$path = "evaluation/reports/phase5-$timestamp.json"

$report | ConvertTo-Json -Depth 10 |
    Set-Content $path -Encoding utf8

Write-Host "$passed / $total scenarios passed."
Write-Host "Report saved: $path"

if ($passed -ne $total) {
    throw 'Phase 5 acceptance verification failed.'
}