from psycopg.rows import dict_row

from .db import connect_db
from .case_investigation import (
    CaseConflict,
    CaseNotFound,
    load_context,
)
from .response_planning import build_proposal, proposal_digest
from .runbook_retrieval import load_catalog, retrieve_guidance


def get_proposal(cur, case_id, proposal_id):

    cur.execute(
        """
        SELECT *
        FROM secops.proposals
        WHERE proposal_id = %s AND case_id = %s
        """,
        (proposal_id, case_id),
    )

    proposal = cur.fetchone()

    if proposal is None:
        raise CaseNotFound("Proposal not found")

    return proposal


def validate_binding(proposal, revision, requested_hash):

    if proposal["case_revision"] != revision:
        raise CaseConflict("Proposal revision mismatch")

    if proposal["proposal_hash"] != requested_hash:
        raise CaseConflict("Proposal hash mismatch")

    if proposal_digest(proposal) != requested_hash:
        raise CaseConflict("Proposal integrity validation failed")


def check_same_review(existing, reviewer_id, decision, reason):

    if (
        existing["reviewer_id"] != reviewer_id
        or existing["decision"] != decision
        or existing["reason"] != reason
    ):
        raise CaseConflict("Proposal already has a final review decision")


def review_response(row, outcome):

    return {
        **dict(row),
        "outcome": outcome,
        "execution_performed": False,
        "requires_execution_gate": True,
    }


def record_review(
    case_id,
    proposal_id,
    revision,
    requested_hash,
    reviewer_id,
    decision,
    reason,
):

    with connect_db() as conn, conn.cursor(
        row_factory=dict_row
    ) as cur:

        proposal = get_proposal(cur, case_id, proposal_id)

        validate_binding(
            proposal,
            revision,
            requested_hash,
        )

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
            proposal,
            revision,
            requested_hash,
        )

        if snapshot_hash != proposal["evidence_snapshot_hash"]:
            raise CaseConflict("Proposal evidence is outdated")

        _, catalog_hash = load_catalog()

        if catalog_hash != proposal["catalog_hash"]:
            raise CaseConflict("Proposal runbook is outdated")

        expected = build_proposal(guidance, case["priority"])

        if proposal_digest(expected) != requested_hash:
            raise CaseConflict("Proposal no longer satisfies policy")

        cur.execute(
            """
            SELECT *
            FROM secops.approvals
            WHERE proposal_id = %s
            """,
            (proposal_id,),
        )

        existing = cur.fetchone()

        if existing:
            check_same_review(
                existing,
                reviewer_id,
                decision,
                reason,
            )

            return review_response(existing, "replayed")

        cur.execute(
            """
            INSERT INTO secops.approvals (
                proposal_id,
                case_id,
                case_revision,
                proposal_hash,
                reviewer_id,
                decision,
                reason,
                expires_at
            )
            VALUES (
                %s, %s, %s, %s, %s, %s, %s,
                CASE
                    WHEN %s = 'approve'
                    THEN now() + interval '24 hours'
                    ELSE NULL
                END
            )
            RETURNING *
            """,
            (
                proposal_id,
                case_id,
                revision,
                requested_hash,
                reviewer_id,
                decision,
                reason,
                decision,
            ),
        )

        return review_response(cur.fetchone(), "recorded")