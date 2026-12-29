# SecOps AI — Data Contracts v1.0

## Incoming Alert

- schema_version: string
- source_system: string
- source_event_id: string
- observed_at: UTC timestamp
- event_type: string
- asset_id: string
- severity_hint: string
- summary: string

## Canonical Alert

- alert_id: UUID
- schema_version: string
- source_system: string
- source_event_id: string
- observed_at: UTC timestamp
- received_at: UTC timestamp
- event_type: string
- asset_id: string
- severity_hint: string
- sanitized_summary: string
- evidence_refs: UUID array
- correlation_id: UUID

## Incident Case

- case_id: UUID
- status: string
- priority: string
- priority_rule_version: string
- revision: integer
- correlation_key: string
- created_at: UTC timestamp
- updated_at: UTC timestamp

## Evidence

- evidence_id: UUID
- case_id: UUID
- source_type: string
- source_id: string
- source_version: string
- observed_at: UTC timestamp
- sanitized_payload: object
- freshness_status: string
- provider_status: string

## Response Proposal

- proposal_id: UUID
- case_id: UUID
- case_revision: integer
- action_type: string
- mock_target_id: string
- parameters: object
- evidence_snapshot_hash: string
- runbook_refs: array
- rationale: string
- proposal_hash: string
- created_at: UTC timestamp

## Human Approval

- approval_id: UUID
- proposal_id: UUID
- proposal_hash: string
- case_revision: integer
- decision: string
- authenticated_reviewer_id: string
- reason: string
- decided_at: UTC timestamp
- expires_at: UTC timestamp

## Severity Levels

- low
- medium
- high
- critical

An incoming severity hint may also be unknown.
Priority is calculated by deterministic policy.

## Security Requirements

- Authenticate incoming alerts.
- Validate and sanitize all incoming data.
- Deduplicate using source_system and source_event_id.
- Treat model output as advisory.
- Require human approval for simulated actions.
- Prevent duplicate response execution.
- Record significant state transitions.
- Never execute instructions embedded in security logs.
