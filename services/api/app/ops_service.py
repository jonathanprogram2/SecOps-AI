from psycopg.rows import dict_row

from .db import connect_db


class CaseNotFound(Exception):
    pass


def start_read(cur):
    cur.execute(
        "SET TRANSACTION ISOLATION LEVEL "
        "REPEATABLE READ, READ ONLY"
    )


def list_cases(limit=20, offset=0):
    with connect_db() as conn:
        with conn.cursor(row_factory=dict_row) as cur:
            start_read(cur)

            cur.execute(
                """
                SELECT *
                FROM secops.case_overview
                ORDER BY updated_at DESC, case_id
                LIMIT %s OFFSET %s
                """,
                (limit, offset),
            )

            rows = cur.fetchall()

            return {
                "items": rows,
                "count": len(rows),
                "limit": limit,
                "offset": offset,
                "read_only": True,
            }


HISTORY_QUERIES = {
    "alert_links": """
        SELECT alert_id, linked_at
        FROM secops.case_alerts
        WHERE case_id = %s
        ORDER BY linked_at, alert_id
        LIMIT 101
    """,
    "evidence": """
        SELECT *
        FROM secops.evidence
        WHERE case_id = %s
        ORDER BY created_at, evidence_id
        LIMIT 101
    """,
    "analyses": """
        SELECT *
        FROM secops.analyses
        WHERE case_id = %s
        ORDER BY created_at, analysis_id
        LIMIT 101
    """,
    "proposals": """
        SELECT *
        FROM secops.proposals
        WHERE case_id = %s
        ORDER BY created_at, proposal_id
        LIMIT 101
    """,
    "approvals": """
        SELECT *
        FROM secops.approvals
        WHERE case_id = %s
        ORDER BY decided_at, approval_id
        LIMIT 101
    """,
    "simulated_actions": """
        SELECT *
        FROM secops.simulated_actions
        WHERE case_id = %s
        ORDER BY created_at, action_id
        LIMIT 101
    """,
}


def build_timeline(case, sections):
    timeline = [
        {
            "stage": "CASE_CREATED",
            "record_id": case["case_id"],
            "occurred_at": case["created_at"],
        }
    ]

    mappings = [
        ("alert_links", "ALERT_LINKED", "alert_id", "linked_at"),
        ("evidence", "EVIDENCE_RECORDED", "evidence_id", "created_at"),
        ("analyses", "ANALYSIS_RECORDED", "analysis_id", "created_at"),
        ("proposals", "RESPONSE_PROPOSED", "proposal_id", "created_at"),
        ("approvals", "REVIEW_RECORDED", "approval_id", "decided_at"),
        ("simulated_actions", "SIMULATION_RECORDED", "action_id", "created_at"),
    ]

    for section, stage, id_key, time_key in mappings:
        for item in sections[section]["items"]:
            timeline.append(
                {
                    "stage": stage,
                    "record_id": item[id_key],
                    "occurred_at": item[time_key],
                    "case_revision": item.get("case_revision"),
                }
            )

    return sorted(
        timeline,
        key=lambda event: event["occurred_at"],
    )


def inspect_case(case_id):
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

            sections = {}

            for name, query in HISTORY_QUERIES.items():
                cur.execute(query, (case_id,))
                rows = cur.fetchall()

                sections[name] = {
                    "items": rows[:100],
                    "truncated": len(rows) > 100,
                }

            return {
                "case": case,
                **sections,
                "timeline": build_timeline(case, sections),
                "timeline_complete": not any(
                    section["truncated"]
                    for section in sections.values()
                ),
                "read_only": True,
                "policy_revalidated": False,
            }


def operations_summary():
    with connect_db() as conn:
        with conn.cursor(row_factory=dict_row) as cur:
            start_read(cur)

            cur.execute(
                """
                SELECT
                    (SELECT COUNT(*) FROM secops.cases) AS cases,
                    (SELECT COUNT(*) FROM secops.alerts) AS alerts,
                    (SELECT COUNT(*) FROM secops.evidence) AS evidence,
                    (SELECT COUNT(*) FROM secops.analyses) AS analyses,
                    (SELECT COUNT(*) FROM secops.proposals) AS proposals,
                    (SELECT COUNT(*) FROM secops.approvals) AS approvals,
                    (SELECT COUNT(*) FROM secops.simulated_actions)
                        AS simulations
                """
            )

            totals = cur.fetchone()

            cur.execute(
                """
                SELECT priority, COUNT(*) AS count
                FROM secops.case_overview
                GROUP BY priority
                ORDER BY priority
                """
            )

            priorities = cur.fetchall()

            cur.execute(
                """
                SELECT lifecycle_state, COUNT(*) AS count
                FROM secops.case_overview
                GROUP BY lifecycle_state
                ORDER BY lifecycle_state
                """
            )

            lifecycle = cur.fetchall()

            return {
                "totals": totals,
                "priority_distribution": priorities,
                "lifecycle_distribution": lifecycle,
                "read_only": True,
            }