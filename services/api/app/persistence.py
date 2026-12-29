import hmac

from datetime import datetime
from uuid import UUID

from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from app.db import connect_db
from app.normalization import normalize_alert
from app.policy import (
    PRIORITIES,
    evaluate_alert,
    load_assets,
)
from app.schemas import AlertInput


class CaseStateConflict(Exception):
    pass


def record_audit(
    cur,
    correlation_id,
    case,
    outcome,
    before_state,
    details,
):
    cur.execute(
        """
        INSERT INTO secops.audit_events (
            correlation_id,
            case_id,
            component,
            event_type,
            actor_id_or_service,
            before_state,
            after_state,
            details
        )
        VALUES (
            %s, %s, %s, %s,
            %s, %s, %s, %s
        )
        """,
        (
            correlation_id,
            case["case_id"],
            "alert_intake",
            outcome,
            "synthetic-intake",
            before_state,
            case["status"],
            Jsonb(details),
        ),
    )


def build_result(
    outcome,
    alert_id,
    correlation_id,
    case,
    new_alert,
):
    return {
        "outcome": outcome,
        "alert_id": str(alert_id),
        "correlation_id": str(correlation_id),
        "case_id": str(case["case_id"]),
        "case_status": case["status"],
        "priority": case["priority"],
        "revision": case["revision"],
        "new_alert": new_alert,
        "requires_review": (
            outcome == "conflict"
            or case["status"] == "NEEDS_EVIDENCE"
        ),
    }


def bind_telemetry_fingerprint(input_fingerprint, preview_hash, fingerprint_key):
    """Bind the server-generated preview to the original alert identity."""
    return hmac.new(
        fingerprint_key.encode("utf-8"),
        (input_fingerprint + ":" + preview_hash).encode("utf-8"),
        "sha256",
    ).hexdigest()


def ingest_alert(
    alert: AlertInput,
    fingerprint_key: str,
    *,
    telemetry_preview: dict | None = None,
):
    normalized = normalize_alert(
        alert,
        fingerprint_key,
    )
    # Only the trusted telemetry ingress route supplies this argument.
    if telemetry_preview is not None:
        normalized["input_fingerprint"] = bind_telemetry_fingerprint(
            normalized["input_fingerprint"],
            telemetry_preview["preview_hash"],
            fingerprint_key,
        )

    alert_id = UUID(normalized["alert_id"])
    correlation_id = UUID(normalized["correlation_id"])

    assets = load_assets()
    asset = assets.get(alert.asset_id)

    policy = evaluate_alert(alert, asset)

    with connect_db() as conn:
        with conn.cursor(row_factory=dict_row) as cur:

            inserted = cur.execute(
                """
                INSERT INTO secops.alerts (
                    alert_id,
                    schema_version,
                    source_system,
                    source_event_id,
                    observed_at,
                    received_at,
                    event_type,
                    asset_id,
                    severity_hint,
                    sanitized_summary,
                    correlation_id,
                    input_fingerprint
                )
                VALUES (
                    %s, %s, %s, %s,
                    %s, %s, %s, %s,
                    %s, %s, %s, %s
                )
                ON CONFLICT (
                    source_system,
                    source_event_id
                )
                DO NOTHING
                RETURNING alert_id
                """,
                (
                    alert_id,
                    alert.schema_version,
                    alert.source_system,
                    alert.source_event_id,
                    alert.observed_at,
                    datetime.fromisoformat(
                        normalized["received_at"]
                    ),
                    alert.event_type,
                    alert.asset_id,
                    alert.severity_hint,
                    normalized["sanitized_summary"],
                    correlation_id,
                    normalized["input_fingerprint"],
                ),
            ).fetchone()

            # Handle duplicate or conflicting events.
            if inserted is None:
                existing = cur.execute(
                    """
                    SELECT
                        a.alert_id,
                        a.input_fingerprint,
                        c.case_id,
                        c.status,
                        c.priority,
                        c.revision
                    FROM secops.alerts a
                    JOIN secops.case_alerts ca
                        ON ca.alert_id = a.alert_id
                    JOIN secops.cases c
                        ON c.case_id = ca.case_id
                    WHERE a.source_system = %s
                      AND a.source_event_id = %s
                    """,
                    (
                        alert.source_system,
                        alert.source_event_id,
                    ),
                ).fetchone()

                if existing is None:
                    raise CaseStateConflict(
                        "Existing alert has no linked case"
                    )

                identical = hmac.compare_digest(
                    existing["input_fingerprint"],
                    normalized["input_fingerprint"],
                )

                outcome = (
                    "duplicate" if identical
                    else "conflict"
                )

                record_audit(
                    cur,
                    correlation_id,
                    existing,
                    outcome,
                    existing["status"],
                    {
                        "source_event_id":
                            alert.source_event_id
                    },
                )

                return build_result(
                    outcome,
                    existing["alert_id"],
                    correlation_id,
                    existing,
                    False,
                )

            # Create a case when no matching case exists.
            case = cur.execute(
                """
                INSERT INTO secops.cases (
                    status,
                    priority,
                    priority_rule_version,
                    correlation_key
                )
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (correlation_key)
                DO NOTHING
                RETURNING
                    case_id,
                    status,
                    priority,
                    revision
                """,
                (
                    policy["status"],
                    policy["priority"],
                    policy["policy_version"],
                    policy["correlation_key"],
                ),
            ).fetchone()

            before_state = None

            if case is not None:
                outcome = (
                    "needs_evidence"
                    if asset is None
                    else "new_case"
                )

            else:
                # Lock the matching case before updating.
                previous = cur.execute(
                    """
                    SELECT
                        case_id,
                        status,
                        priority,
                        revision
                    FROM secops.cases
                    WHERE correlation_key = %s
                    FOR UPDATE
                    """,
                    (policy["correlation_key"],),
                ).fetchone()

                if previous is None or previous["status"] not in (
                    "TRIAGED",
                    "NEEDS_EVIDENCE",
                ):
                    raise CaseStateConflict(
                        "Case requires manual review"
                    )

                before_state = previous["status"]

                priority = max(
                    previous["priority"],
                    policy["priority"],
                    key=PRIORITIES.index,
                )

                status = (
                    "NEEDS_EVIDENCE"
                    if "NEEDS_EVIDENCE" in (
                        previous["status"],
                        policy["status"],
                    )
                    else "TRIAGED"
                )

                case = cur.execute(
                    """
                    UPDATE secops.cases
                    SET
                        priority = %s,
                        status = %s,
                        revision = revision + 1,
                        updated_at = NOW()
                    WHERE case_id = %s
                    RETURNING
                        case_id,
                        status,
                        priority,
                        revision
                    """,
                    (
                        priority,
                        status,
                        previous["case_id"],
                    ),
                ).fetchone()

                outcome = "correlated"

            # Link the alert to its incident case.
            cur.execute(
                """
                INSERT INTO secops.case_alerts (
                    case_id,
                    alert_id
                )
                VALUES (%s, %s)
                """,
                (case["case_id"], alert_id),
            )

            # Attach sanitized alert evidence and server-derived lab context
            # in the same transaction as the case/alert linkage.
            alert_payload = {
                "event_type": alert.event_type,
                "summary": normalized["sanitized_summary"],
            }
            if telemetry_preview is not None:
                alert_payload["telemetry_preview"] = telemetry_preview

            cur.execute(
                """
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
                VALUES (
                    %s, %s, %s, %s, %s,
                    %s, %s, %s, %s
                )
                """,
                (
                    case["case_id"],
                    alert_id,
                    "synthetic_alert",
                    alert.source_event_id,
                    alert.schema_version,
                    alert.observed_at,
                    Jsonb(alert_payload),
                    "unknown",
                    "available",
                ),
            )

            # Attach asset inventory evidence.
            asset_payload = (
                asset.model_dump(mode="json")
                if asset is not None
                else {"asset_id": alert.asset_id}
            )

            cur.execute(
                """
                INSERT INTO secops.evidence (
                    case_id,
                    alert_id,
                    source_type,
                    source_id,
                    source_version,
                    sanitized_payload,
                    freshness_status,
                    provider_status
                )
                VALUES (
                    %s, %s, %s, %s,
                    %s, %s, %s, %s
                )
                """,
                (
                    case["case_id"],
                    alert_id,
                    "asset_inventory",
                    alert.asset_id,
                    "1.0",
                    Jsonb(asset_payload),
                    "unknown",
                    "available"
                    if asset is not None
                    else "not_found",
                ),
            )

            record_audit(
                cur,
                correlation_id,
                case,
                outcome,
                before_state,
                {
                    "alert_id": str(alert_id),
                    "rule_hits": policy["rule_hits"],
                    "policy_version":
                        policy["policy_version"],
                    "priority": case["priority"],
                    "revision": case["revision"],
                    **(
                        {"telemetry_preview_hash": telemetry_preview["preview_hash"]}
                        if telemetry_preview is not None
                        else {}
                    ),
                },
            )

            return build_result(
                outcome,
                alert_id,
                correlation_id,
                case,
                True,
            )