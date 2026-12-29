import hashlib

from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .db import connect_db
from .case_investigation import CaseConflict, load_context
from .human_review import get_proposal, validate_binding
from .response_planning import build_proposal, proposal_digest
from .runbook_retrieval import load_catalog, retrieve_guidance


def get_approval(cur, approval_id):

    cur.execute(
        """
        SELECT *,
               expires_at > clock_timestamp() AS is_current
        FROM secops.approvals
        WHERE approval_id = %s
        """,
        (approval_id,),
    )

    return cur.fetchone()


def validate_approval(proposal, approval):

    if approval is None:
        raise CaseConflict("Approval not found")

    for field in (
        "proposal_id",
        "case_id",
        "case_revision",
        "proposal_hash",
    ):
        if approval[field] != proposal[field]:
            raise CaseConflict("Approval binding mismatch")

    if approval["decision"] != "approve":
        raise CaseConflict("Proposal was not approved")

    if approval["is_current"] is not True:
        raise CaseConflict("Approval expired")


def execution_key(proposal, approval):

    value = (
        f"mock_ticket:v1:"
        f"{proposal['proposal_hash']}:"
        f"{approval['approval_id']}"
    )

    return hashlib.sha256(value.encode()).hexdigest()


def execution_response(row, outcome):

    return {
        **dict(row),
        "outcome": outcome,
        "simulation_performed": outcome == "simulated",
        "external_delivery": False,
    }


def execute_simulation(
    case_id,
    proposal_id,
    approval_id,
    revision,
    requested_hash,
):

    with connect_db() as conn, conn.cursor(
        row_factory=dict_row
    ) as cur:

        proposal = get_proposal(cur, case_id, proposal_id)

        validate_binding(
            proposal, revision, requested_hash
        )

        approval = get_approval(cur, approval_id)

        validate_approval(proposal, approval)

    guidance = retrieve_guidance(
        case_id,
        revision,
        proposal["analysis_id"],
    )

    with connect_db() as conn, conn.cursor(
        row_factory=dict_row
    ) as cur:

        case, _, snapshot_hash = load_context(
            cur, case_id, revision
        )

        proposal = get_proposal(cur, case_id, proposal_id)

        validate_binding(
            proposal, revision, requested_hash
        )

        if snapshot_hash != proposal["evidence_snapshot_hash"]:
            raise CaseConflict("Evidence snapshot has changed")

        _, catalog_hash = load_catalog()

        if catalog_hash != proposal["catalog_hash"]:
            raise CaseConflict("Runbook catalog has changed")

        expected = build_proposal(
            guidance,
            case["priority"],
        )

        if proposal_digest(expected) != requested_hash:
            raise CaseConflict("Proposal no longer satisfies policy")

        if (
            proposal["action_type"] != "mock_ticket"
            or proposal["mock_target_id"] != f"lab-case:{case_id}"
        ):
            raise CaseConflict("Action is outside synthetic lab scope")

        approval = get_approval(cur, approval_id)

        validate_approval(proposal, approval)

        key = execution_key(proposal, approval)

        cur.execute(
            """
            SELECT *
            FROM secops.simulated_actions
            WHERE proposal_id = %s
            """,
            (proposal_id,),
        )

        existing = cur.fetchone()

        if existing:

            if existing["idempotency_key"] != key:
                raise CaseConflict("Existing action binding mismatch")

            return execution_response(existing, "replayed")

        ticket_reference = f"MOCK-TICKET-{proposal_id}"

        cur.execute(
            """
            INSERT INTO secops.simulated_actions (
                proposal_id,
                approval_id,
                case_id,
                case_revision,
                proposal_hash,
                approval_decision,
                idempotency_key,
                action_type,
                mock_target_id,
                parameters,
                result_reference,
                status
            )
            SELECT
                a.proposal_id,
                a.approval_id,
                a.case_id,
                a.case_revision,
                a.proposal_hash,
                a.decision,
                %s, %s, %s, %s, %s, 'simulated'
            FROM secops.approvals a
            WHERE a.approval_id = %s
              AND a.proposal_id = %s
              AND a.decision = 'approve'
              AND a.expires_at > clock_timestamp()
            RETURNING *
            """,
            (
                key,
                "mock_ticket",
                proposal["mock_target_id"],
                Jsonb(proposal["parameters"]),
                ticket_reference,
                approval_id,
                proposal_id,
            ),
        )

        row = cur.fetchone()

        if row is None:
            raise CaseConflict("Approval expired before simulation")

        return execution_response(row, "simulated")