param(
    [string]$Anchor = '2026-12-21T13:30:00Z'
)

$ErrorActionPreference = 'Stop'

$dc = @(
    '-p', 'secops-ai',
    '--env-file', 'infrastructure/.env',
    '-f', 'infrastructure/compose.yaml'
)

$ingestKey = ((Get-Content infrastructure/.env |
    Where-Object { $_ -match '^SECOPS_INGEST_API_KEY=' } |
    Select-Object -First 1) -split '=', 2)[1]

$investigationKey = ((Get-Content infrastructure/.env |
    Where-Object { $_ -match '^SECOPS_INVESTIGATION_API_KEY=' } |
    Select-Object -First 1) -split '=', 2)[1]

$eventId = 'LAB-RICH-' + [guid]::NewGuid().ToString('N').Substring(0, 12)

$alert = @{
    schema_version = '1.0'
    source_system = 'synthetic-siem'
    source_event_id = $eventId
    observed_at = $Anchor
    event_type = 'phishing_report'
    asset_id = 'ASSET-001'
    severity_hint = 'medium'
    summary = 'Synthetic phishing report for a controlled lab scenario.'
} | ConvertTo-Json

$created = Invoke-RestMethod -Method Post `
    -Uri 'http://localhost:8001/v1/alerts' `
    -Headers @{'X-SecOps-Api-Key' = $ingestKey} `
    -ContentType 'application/json' `
    -Body $alert

if ($created.outcome -ne 'new_case') {
    throw 'Expected a new isolated case. Use a different unused anchor.'
}

$sql = @'
WITH locked AS (
    SELECT c.case_id, ca.alert_id
    FROM secops.cases c
    JOIN secops.case_alerts ca ON ca.case_id = c.case_id
    WHERE c.case_id = :'case_id'::uuid
      AND ca.alert_id = :'alert_id'::uuid
      AND c.revision = :'case_revision'::integer
      AND c.status = 'TRIAGED'
    FOR UPDATE OF c
),
inserted AS (
    INSERT INTO secops.evidence (
        case_id,
        alert_id,
        source_type,
        source_id,
        source_version,
        observed_at,
        sanitized_payload,
        freshness_status,
        provider_status
    )
    SELECT
        case_id,
        alert_id,
        'synthetic_lab_observation',
        'LAB-PHISH-CORROBORATED-001',
        '1.0',
        now(),
        jsonb_build_object(
            'scenario_id', 'LAB-PHISH-CORROBORATED-001',
            'observation',
            'Independent synthetic message metadata corroborates the phishing report. The lab record is labeled suspicious by the fixture author.',
            'provenance',
            'Original synthetic lab fixture; no real email or account accessed.'
        ),
        'fresh',
        'available'
    FROM locked
    RETURNING case_id
)
UPDATE secops.cases c
SET revision = c.revision + 1,
    updated_at = now()
FROM inserted i
WHERE c.case_id = i.case_id
RETURNING c.revision;
'@

$newRevision = [int]($sql |
    docker compose @dc exec -T app-db psql -U postgres -d secops `
        -qAt -v ON_ERROR_STOP=1 `
        -v "case_id=$($created.case_id)" `
        -v "alert_id=$($created.alert_id)" `
        -v "case_revision=$($created.revision)" `
        -f -)

if ($LASTEXITCODE -ne 0 -or $newRevision -ne ($created.revision + 1)) {
    throw 'Synthetic evidence insertion failed'
}

$body = @{
    case_revision = $newRevision
    correlation_id = [guid]::NewGuid().ToString()
} | ConvertTo-Json

$analysis = Invoke-RestMethod -Method Post `
    -Uri "http://localhost:8001/v1/cases/$($created.case_id)/investigate" `
    -Headers @{'X-SecOps-Investigation-Key' = $investigationKey} `
    -ContentType 'application/json' `
    -Body $body

$analysis | ConvertTo-Json -Depth 10

$report = @{
    case_id = $created.case_id
    case_revision = $newRevision
    analysis_id = $analysis.analysis_id
    analysis_status = $analysis.result.status
}

$report | ConvertTo-Json |
    Set-Content "evidence/rich-lab-case-$($created.case_id).json"