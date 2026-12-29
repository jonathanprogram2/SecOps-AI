# SecOps AI — Triage Policy v1.0

## Baseline Priority

| Event Type                | Priority |
| ------------------------- | -------- |
| auth_success              | low      |
| auth_failure_burst        | medium   |
| phishing_report           | medium   |
| endpoint_anomaly          | high     |
| outbound_transfer_anomaly | high     |

## Asset Criticality

For non-benign events, increase the priority by one level
when the affected asset has critical criticality.

Priority order: low, medium, high, critical.

Unknown assets require additional evidence and manual review.

## Deduplication

Use source_system and source_event_id as the unique event identity.
Identical replayed alerts must not create duplicate incidents.
Conflicting payloads with the same identity require manual review.

## Correlation

Group related alerts by asset_id, event_type and a fixed
15-minute UTC time window using observed_at.

## Authorization

Severity hints and alert summaries must not authorize actions.
Incoming severity hints are advisory, not final priority.
All simulated responses require valid human approval.

This policy is intended for synthetic laboratory scenarios,
not production cybersecurity detection.
