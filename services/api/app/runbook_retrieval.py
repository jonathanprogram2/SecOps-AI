import hashlib
import json
from pathlib import Path
from typing import Literal

from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .db import connect_db
from .case_investigation import CaseConflict, load_context
from .investigation import MODEL_ID, PROMPT_VERSION


CATALOG_PATH = Path("/app/runbooks/catalog.json")


class RunbookUnavailable(Exception):
    pass


class Runbook(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_id: str
    version: str
    event_type: str
    collect: str = Field(min_length=1, max_length=1000)
    review: str = Field(min_length=1, max_length=1000)
    review_action: Literal["mock_ticket"] | None


class RunbookCatalog(BaseModel):
    model_config = ConfigDict(extra="forbid")

    catalog_version: str
    runbooks: list[Runbook] = Field(min_length=1, max_length=20)


def load_catalog():

    try:
        with CATALOG_PATH.open("rb") as file:
            raw = file.read(65537)

        if len(raw) > 65536:
            raise RunbookUnavailable("Catalog exceeds size limit")

        catalog = RunbookCatalog.model_validate_json(raw)

    except (OSError, ValidationError):
        raise RunbookUnavailable("Invalid or unavailable catalog") from None

    event_types = [book.event_type for book in catalog.runbooks]
    source_ids = [book.source_id for book in catalog.runbooks]

    if len(set(event_types)) != len(event_types):
        raise RunbookUnavailable("Duplicate event mapping")

    if len(set(source_ids)) != len(source_ids):
        raise RunbookUnavailable("Duplicate runbook ID")

    catalog_hash = hashlib.sha256(raw).hexdigest()

    return catalog, catalog_hash


def select_guidance(catalog, event_type, analysis_status):

    if analysis_status not in ("advisory", "insufficient_evidence"):
        raise CaseConflict("Unsupported analysis status")

    for book in catalog.runbooks:

        if book.event_type != event_type:
            continue

        sufficient = analysis_status == "advisory"

        passage_id = "review" if sufficient else "collect"
        text = book.review if sufficient else book.collect

        allowed_actions = (
            [book.review_action]
            if sufficient and book.review_action
            else []
        )

        return {
            "retrieval_status": "matched",
            "runbook_refs": [
                {
                    "source_id": book.source_id,
                    "source_version": book.version,
                    "passage_id": passage_id,
                    "text": text,
                    "scope": "synthetic_lab",
                    "allowed_mock_action_types": allowed_actions,
                }
            ],
        }

    return {
        "retrieval_status": "no_match",
        "runbook_refs": [],
    }


def retrieve_guidance(case_id, revision, analysis_id):

    catalog, catalog_hash = load_catalog()

    with connect_db() as conn, conn.cursor(
        row_factory=dict_row
    ) as cur:

        _, evidence, snapshot_hash = load_context(
            cur, case_id, revision
        )

        cur.execute(
            """
            SELECT result
            FROM secops.analyses
            WHERE analysis_id = %s
              AND case_id = %s
              AND case_revision = %s
              AND evidence_snapshot_hash = %s
              AND model_id = %s
              AND prompt_version = %s
              AND validation_status = 'validated'
            """,
            (
                analysis_id,
                case_id,
                revision,
                snapshot_hash,
                MODEL_ID,
                PROMPT_VERSION,
            ),
        )

        analysis = cur.fetchone()

        if analysis is None:
            raise CaseConflict("Invalid or outdated analysis")

        analysis_status = analysis["result"]["status"]

        event_types = set()

        for item in evidence:
            parsed = json.loads(item.text)

            if parsed["source_type"] == "synthetic_alert":
                event_types.add(
                    parsed["payload"]["event_type"]
                )

        event_type = (
            next(iter(event_types))
            if len(event_types) == 1
            else None
        )

        guidance = select_guidance(
            catalog, event_type, analysis_status
        )

        return {
            "case_id": case_id,
            "case_revision": revision,
            "analysis_id": analysis_id,
            "analysis_status": analysis_status,
            "event_type": event_type,
            "evidence_snapshot_hash": snapshot_hash,
            "catalog_version": catalog.catalog_version,
            "catalog_hash": catalog_hash,
            "advisory_only": True,
            "requires_review": True,
            **guidance,
        }