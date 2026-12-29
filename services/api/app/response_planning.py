import hashlib
import json

from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .db import connect_db
from .case_investigation import CaseConflict, load_context
from .runbook_retrieval import load_catalog, retrieve_guidance


PROPOSAL_FIELDS = (
    "case_id",
    "case_revision",
    "analysis_id",
    "action_type",
    "mock_target_id",
    "parameters",
    "evidence_snapshot_hash",
    "catalog_version",
    "catalog_hash",
    "runbook_refs",
    "rationale",
)


def proposal_digest(values):

    payload = {
        field: values[field]
        for field in PROPOSAL_FIELDS
    }

    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )

    return hashlib.sha256(canonical.encode()).hexdigest()


def build_proposal(guidance, priority):

    if guidance["analysis_status"] != "advisory":
        raise CaseConflict("Insufficient evidence for response planning")

    if guidance["retrieval_status"] != "matched":
        raise CaseConflict("No approved runbook match")

    if (
        guidance["advisory_only"] is not True
        or guidance["requires_review"] is not True
    ):
        raise CaseConflict("Invalid guidance safety state")

    refs = guidance["runbook_refs"]

    if len(refs) != 1:
        raise CaseConflict("Invalid runbook reference collection")

    ref = refs[0]

    if (
        ref["scope"] != "synthetic_lab"
        or "mock_ticket" not in ref["allowed_mock_action_types"]
    ):
        raise CaseConflict("Mock ticket not permitted by runbook")

    case_id = guidance["case_id"]

    return {
        "case_id": case_id,
        "case_revision": guidance["case_revision"],
        "analysis_id": guidance["analysis_id"],
        "action_type": "mock_ticket",
        "mock_target_id": f"lab-case:{case_id}",
        "parameters": {
            "title": "Synthetic incident review",
            "event_type": guidance["event_type"],
            "priority": priority,
        },
        "evidence_snapshot_hash": guidance["evidence_snapshot_hash"],
        "catalog_version": guidance["catalog_version"],
        "catalog_hash": guidance["catalog_hash"],
        "runbook_refs": refs,
        "rationale": (
            "Validated advisory and matching runbook permit "
            "a human-reviewed mock ticket proposal."
        ),
    }


def create_proposal(case_id, revision, analysis_id):

    guidance = retrieve_guidance(
        case_id,
        revision,
        analysis_id,
    )

    with connect_db() as conn, conn.cursor(
        row_factory=dict_row
    ) as cur:

        case, _, snapshot_hash = load_context(
            cur, case_id, revision
        )

        if snapshot_hash != guidance["evidence_snapshot_hash"]:
            raise CaseConflict("Evidence changed during response planning")

        _, current_catalog_hash = load_catalog()

        if current_catalog_hash != guidance["catalog_hash"]:
            raise CaseConflict("Runbook catalog changed")

        proposal = build_proposal(
            guidance,
            case["priority"],
        )

        digest = proposal_digest(proposal)

        cur.execute(
            """
            SELECT *
            FROM secops.proposals
            WHERE proposal_hash = %s
            """,
            (digest,),
        )

        existing = cur.fetchone()

        if existing:
            return {
                **dict(existing),
                "outcome": "replayed",
                "requires_review": True,
                "action_authorized": False,
            }

        cur.execute(
            """
            INSERT INTO secops.proposals (
                case_id,
                case_revision,
                analysis_id,
                action_type,
                mock_target_id,
                parameters,
                evidence_snapshot_hash,
                catalog_version,
                catalog_hash,
                runbook_refs,
                rationale,
                proposal_hash
            )
            VALUES (
                %s, %s, %s, %s, %s, %s,
                %s, %s, %s, %s, %s, %s
            )
            RETURNING *
            """,
            (
                proposal["case_id"],
                proposal["case_revision"],
                proposal["analysis_id"],
                proposal["action_type"],
                proposal["mock_target_id"],
                Jsonb(proposal["parameters"]),
                proposal["evidence_snapshot_hash"],
                proposal["catalog_version"],
                proposal["catalog_hash"],
                Jsonb(proposal["runbook_refs"]),
                proposal["rationale"],
                digest,
            ),
        )

        return {
            **dict(cur.fetchone()),
            "outcome": "created",
            "requires_review": True,
            "action_authorized": False,
        }