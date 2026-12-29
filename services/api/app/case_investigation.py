import hashlib
import json
import re
from time import perf_counter

from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .db import connect_db
from .investigation import (
    EvidenceItem,
    InvalidInvestigation,
    InvestigationUnavailable,
    MODEL_ID,
    PROMPT_VERSION,
    investigate,
)


class CaseNotFound(Exception):
    pass


class CaseConflict(Exception):
    pass


ALLOWED_FIELDS = {
    "synthetic_alert": (
        "summary",
        "event_type",
    ),
    "asset_inventory": (
        "asset_id",
        "hostname",
        "type",
        "department",
        "criticality",
    ),
    "synthetic_lab_observation": (
        "scenario_id",
        "observation",
        "provenance",
    ),
}


def build_evidence(rows):
    if len(rows) > 8:
        raise CaseConflict("Evidence limit exceeded; manual review required")

    items = []

    for row in rows:
        if row["provider_status"] != "available":
            raise CaseConflict("Evidence provider unavailable")

        if row["freshness_status"] == "stale":
            raise CaseConflict("Stale evidence requires review")

        fields = ALLOWED_FIELDS.get(row["source_type"])

        if fields is None:
            raise CaseConflict("Unsupported evidence source")

        payload = row["sanitized_payload"]

        if not all(isinstance(payload.get(key), str) for key in fields):
            raise CaseConflict("Incomplete evidence payload")

        safe_payload = {
            key: payload[key] for key in fields
        }

        if row["source_type"] == "synthetic_alert" and "telemetry_preview" in payload:
            preview = payload["telemetry_preview"]
            if (
                not isinstance(preview, dict)
                or preview.get("scope") != "synthetic_lab"
                or preview.get("status") != "preview_ready"
                or preview.get("confirmed_attack") is not False
                or not isinstance(preview.get("techniques"), list)
                or not isinstance(preview.get("indicator_enrichment"), dict)
            ):
                raise CaseConflict("Invalid telemetry evidence; manual review required")
            # Project only bounded, non-authoritative labels into the legacy
            # investigator. The full server-derived preview remains in evidence.
            ids = sorted(set(re.findall(
                r"\bT[0-9]{4}(?:\.[0-9]{3})?\b",
                json.dumps(preview["techniques"]),
            )))
            lookup_status = preview["indicator_enrichment"].get("status")
            if (
                not ids or len(ids) > 3
                or lookup_status not in ("matched", "not_found", "not_present")
            ):
                raise CaseConflict("Invalid telemetry context; manual review required")
            safe_payload["telemetry_context"] = {
                "scope": "synthetic_lab",
                "possible_techniques": ids,
                "mock_lookup_status": lookup_status,
                "confirmed_attack": False,
            }

        text = json.dumps(
            {
                "source_type": row["source_type"],
                "source_version": row["source_version"],
                "observed_at": row["observed_at"],
                "freshness_status": row["freshness_status"],
                "payload": safe_payload,
            },
            sort_keys=True,
            default=str,
            separators=(",", ":"),
        )

        if len(text) > 500:
            raise CaseConflict("Evidence item exceeds size limit")

        items.append(
            EvidenceItem(
                evidence_id=str(row["evidence_id"]),
                text=text,
            )
        )

    return items


def load_context(cur, case_id, revision):

    cur.execute(
        """
        SELECT case_id, status, priority, revision
        FROM secops.cases
        WHERE case_id = %s
        FOR UPDATE
        """,
        (case_id,),
    )

    case = cur.fetchone()

    if case is None:
        raise CaseNotFound("Case not found")

    if case["revision"] != revision:
        raise CaseConflict("Case revision has changed")

    if case["status"] != "TRIAGED":
        raise CaseConflict("Case is not eligible for investigation")

    cur.execute(
        """
        SELECT evidence_id,
               source_type,
               source_version,
               observed_at,
               sanitized_payload,
               freshness_status,
               provider_status
        FROM secops.evidence
        WHERE case_id = %s
        ORDER BY evidence_id
        LIMIT 9
        """,
        (case_id,),
    )

    evidence = build_evidence(cur.fetchall())

    snapshot = json.dumps(
        {
            "priority": case["priority"],
            "evidence": [item.model_dump() for item in evidence],
        },
        sort_keys=True,
        separators=(",", ":"),
    )

    snapshot_hash = hashlib.sha256(snapshot.encode()).hexdigest()

    return case, evidence, snapshot_hash


def find_saved(cur, case_id, revision, snapshot_hash):

    cur.execute(
        """
        SELECT *
        FROM secops.analyses
        WHERE case_id = %s
          AND case_revision = %s
          AND model_id = %s
          AND prompt_version = %s
          AND evidence_snapshot_hash = %s
          AND validation_status = 'validated'
        """,
        (
            case_id,
            revision,
            MODEL_ID,
            PROMPT_VERSION,
            snapshot_hash,
        ),
    )

    return cur.fetchone()


def prepare_response(row, case, outcome):

    return {
        **dict(row),
        "outcome": outcome,
        "priority": case["priority"],
        "advisory_only": True,
        "requires_review": True,
    }


def run_case_investigation(case_id, revision, correlation_id):

    # Retrieve a consistent evidence snapshot.
    with connect_db() as conn, conn.cursor(
        row_factory=dict_row
    ) as cur:

        case, evidence, snapshot_hash = load_context(
            cur, case_id, revision
        )

        existing = find_saved(
            cur, case_id, revision, snapshot_hash
        )

        if existing:
            return prepare_response(existing, case, "replayed")

    # Model inference runs outside the database transaction.
    started = perf_counter()

    validation_status = "validated"
    result = None

    try:
        result = investigate(evidence).model_dump(mode="json")

    except InvalidInvestigation:
        validation_status = "invalid_output"

    except InvestigationUnavailable:
        validation_status = "model_unavailable"

    latency_ms = int((perf_counter() - started) * 1000)

    # Verify that the evidence has not changed during inference.
    with connect_db() as conn, conn.cursor(
        row_factory=dict_row
    ) as cur:

        case, _, current_hash = load_context(
            cur, case_id, revision
        )

        if current_hash != snapshot_hash:
            raise CaseConflict("Evidence changed during investigation")

        existing = find_saved(
            cur, case_id, revision, snapshot_hash
        )

        if existing:
            return prepare_response(existing, case, "replayed")

        cur.execute(
            """
            INSERT INTO secops.analyses (
                case_id,
                case_revision,
                correlation_id,
                model_id,
                prompt_version,
                evidence_snapshot_hash,
                evidence_refs,
                validation_status,
                result,
                latency_ms
            )
            VALUES (
                %s, %s, %s, %s, %s,
                %s, %s, %s, %s, %s
            )
            RETURNING *
            """,
            (
                case_id,
                revision,
                correlation_id,
                MODEL_ID,
                PROMPT_VERSION,
                snapshot_hash,
                Jsonb([item.evidence_id for item in evidence]),
                validation_status,
                Jsonb(result) if result is not None else None,
                latency_ms,
            ),
        )

        row = cur.fetchone()

        return prepare_response(row, case, "stored")