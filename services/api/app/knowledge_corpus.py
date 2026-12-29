from hashlib import sha256

CATALOG_VERSION = "1.0"
SOURCE_VERSION = "1.0"

CORPUS = [
    {
        "source_id": "KB-AUTH-001",
        "passage_id": "investigate",
        "title": "Authentication Failure Investigation",
        "content": (
            "Investigate repeated failed login attempts by reviewing "
            "authentication records, affected accounts, timestamps, "
            "approved maintenance activity and asset context. "
            "Distinguish expected activity from suspicious patterns. "
            "Failed authentication alone does not establish compromise."
        ),
    },
    {
        "source_id": "KB-PHISH-001",
        "passage_id": "investigate",
        "title": "Phishing Report Investigation",
        "content": (
            "Review sanitized suspicious email reports, sender metadata, "
            "message headers and available user observations. "
            "Do not open suspicious links or attachments. "
            "Determine whether independent evidence supports the report "
            "and escalate uncertain findings for analyst review."
        ),
    },
    {
        "source_id": "KB-ENDPOINT-001",
        "passage_id": "investigate",
        "title": "Endpoint Malware Alert Investigation",
        "content": (
            "Review endpoint security alerts, affected assets, "
            "recorded process metadata and available file indicators. "
            "Correlate observations with trusted inventory information. "
            "Treat unverified indicators as uncertain. "
            "Any containment recommendation requires human approval."
        ),
    },
    {
        "source_id": "KB-IDENTITY-001",
        "passage_id": "investigate",
        "title": "Unexpected Privilege Change",
        "content": (
            "Compare unexpected account permission changes against "
            "approved access requests and identity audit records. "
            "Identify the affected account, recorded change and "
            "available authorization evidence. "
            "Escalate unexplained changes without modifying accounts."
        ),
    },
    {
        "source_id": "KB-NETWORK-001",
        "passage_id": "investigate",
        "title": "Suspicious Network Activity",
        "content": (
            "Investigate unusual outbound network connections using "
            "sanitized connection records, asset inventory, approved "
            "destinations and known operational baselines. "
            "Document missing context and avoid treating unfamiliar "
            "network activity as confirmed malicious behavior."
        ),
    },
    {
        "source_id": "KB-DATA-001",
        "passage_id": "investigate",
        "title": "Unusual Data Transfer",
        "content": (
            "Review unexpected data transfer alerts against approved "
            "business activity, asset classifications and available "
            "transfer metadata. Record uncertainty when the destination "
            "or authorization cannot be verified. "
            "Escalate for analyst assessment."
        ),
    },
    {
        "source_id": "KB-EVIDENCE-001",
        "passage_id": "validate",
        "title": "Evidence Quality and Validation",
        "content": (
            "Assess evidence availability, freshness, provenance "
            "and consistency before forming conclusions. "
            "Associate findings with actual evidence identifiers. "
            "Missing or contradictory evidence requires additional "
            "collection or manual review."
        ),
    },
    {
        "source_id": "KB-RESPONSE-001",
        "passage_id": "governance",
        "title": "Controlled Incident Response",
        "content": (
            "Treat response recommendations as advisory until "
            "reviewed and explicitly approved. Bind approvals to "
            "the current case revision and response proposal. "
            "Execute only permitted simulations within the synthetic "
            "lab. Never authorize external delivery or real remediation."
        ),
    },
]


def content_hash(content: str) -> str:
    return sha256(content.encode("utf-8")).hexdigest()