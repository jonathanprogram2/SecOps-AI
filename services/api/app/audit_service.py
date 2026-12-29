from psycopg.rows import dict_row

from .db import connect_db
from .ops_service import CaseNotFound, start_read


CHECKS = {
    "invalid_analysis_evidence": """
        SELECT COUNT(*) AS violations
        FROM secops.analyses a
        WHERE a.case_id = %s
          AND a.validation_status = 'validated'
          AND (
            jsonb_typeof(a.evidence_refs)
                IS DISTINCT FROM 'array'
            OR a.evidence_refs = '[]'::jsonb
            OR EXISTS (
                SELECT 1
                FROM jsonb_array_elements_text(
                    CASE
                        WHEN jsonb_typeof(a.evidence_refs) = 'array'
                        THEN a.evidence_refs
                        ELSE '[]'::jsonb
                    END
                ) AS ref(value)
                WHERE NOT EXISTS (
                    SELECT 1 FROM secops.evidence e
                    WHERE e.case_id = a.case_id
                      AND e.evidence_id::text = ref.value
                )
            )
          )
    """,

    "invalid_proposal_binding": """
        SELECT COUNT(*) AS violations
        FROM secops.proposals p
        LEFT JOIN secops.analyses a
          ON a.analysis_id = p.analysis_id
        WHERE p.case_id = %s
          AND (
            a.analysis_id IS NULL
            OR p.case_id IS DISTINCT FROM a.case_id
            OR p.case_revision IS DISTINCT FROM a.case_revision
            OR p.evidence_snapshot_hash
                IS DISTINCT FROM a.evidence_snapshot_hash
            OR a.validation_status IS DISTINCT FROM 'validated'
            OR a.result->>'status' IS DISTINCT FROM 'advisory'
            OR p.created_at < a.created_at
          )
    """,

    "invalid_approval_binding": """
        SELECT COUNT(*) AS violations
        FROM secops.approvals r
        LEFT JOIN secops.proposals p
          ON p.proposal_id = r.proposal_id
        WHERE r.case_id = %s
          AND (
            p.proposal_id IS NULL
            OR r.case_id IS DISTINCT FROM p.case_id
            OR r.case_revision IS DISTINCT FROM p.case_revision
            OR r.proposal_hash IS DISTINCT FROM p.proposal_hash
            OR r.decided_at < p.created_at
          )
    """,

    "invalid_simulation_binding": """
        SELECT COUNT(*) AS violations
        FROM secops.simulated_actions s
        LEFT JOIN secops.proposals p
          ON p.proposal_id = s.proposal_id
        LEFT JOIN secops.approvals r
          ON r.approval_id = s.approval_id
        WHERE s.case_id = %s
          AND s.status = 'simulated'
          AND (
            p.proposal_id IS NULL
            OR r.approval_id IS NULL
            OR r.proposal_id IS DISTINCT FROM s.proposal_id
            OR s.case_id IS DISTINCT FROM p.case_id
            OR s.case_id IS DISTINCT FROM r.case_id
            OR s.case_revision IS DISTINCT FROM p.case_revision
            OR s.case_revision IS DISTINCT FROM r.case_revision
            OR s.proposal_hash IS DISTINCT FROM p.proposal_hash
            OR s.proposal_hash IS DISTINCT FROM r.proposal_hash
            OR s.parameters IS DISTINCT FROM p.parameters
            OR s.action_type IS DISTINCT FROM p.action_type
            OR s.mock_target_id IS DISTINCT FROM p.mock_target_id
            OR r.decision IS DISTINCT FROM 'approve'
            OR s.approval_decision IS DISTINCT FROM 'approve'
            OR r.expires_at IS NULL
            OR s.created_at < r.decided_at
            OR s.created_at >= r.expires_at
            OR s.completed_at IS NULL
            OR s.completed_at < s.created_at
          )
    """,

    "duplicate_simulations": """
        SELECT COUNT(*) AS violations
        FROM (
            SELECT proposal_id
            FROM secops.simulated_actions
            WHERE case_id = %s
              AND status = 'simulated'
            GROUP BY proposal_id
            HAVING COUNT(*) > 1
        ) duplicates
    """,
}


def audit_case(case_id):
    with connect_db() as conn:
        with conn.cursor(row_factory=dict_row) as cur:
            start_read(cur)

            cur.execute(
                """
                SELECT *
                FROM secops.case_overview
                WHERE case_id = %s
                """,
                (case_id,),
            )

            case = cur.fetchone()

            if case is None:
                raise CaseNotFound()

            checks = []

            for name, query in CHECKS.items():
                cur.execute(query, (case_id,))
                count = cur.fetchone()["violations"]

                checks.append({
                    "check": name,
                    "violations": count,
                    "passed": count == 0,
                })

            cur.execute(
                """
                SELECT event_type, COUNT(*) AS count
                FROM secops.audit_events
                WHERE case_id = %s
                GROUP BY event_type
                ORDER BY event_type
                """,
                (case_id,),
            )

            event_counts = cur.fetchall()

            cur.execute(
                """
                SELECT
                    audit_id,
                    correlation_id,
                    component,
                    event_type,
                    actor_id_or_service,
                    before_state,
                    after_state,
                    occurred_at
                FROM secops.audit_events
                WHERE case_id = %s
                ORDER BY occurred_at DESC, audit_id
                LIMIT 101
                """,
                (case_id,),
            )

            events = cur.fetchall()

            return {
                "case_id": case_id,
                "case_revision": case["revision"],
                "lifecycle_state": case["lifecycle_state"],
                "integrity_passed": all(
                    check["passed"] for check in checks
                ),
                "checks": checks,
                "audit_event_counts": event_counts,
                "audit_events": events[:100],
                "audit_events_truncated": len(events) > 100,
                "read_only": True,
                "action_authorized": False,
            }