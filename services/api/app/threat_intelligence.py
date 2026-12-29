from ipaddress import IPv4Address, IPv4Network

from hashlib import sha256
import json


CATALOG_VERSION = "1.0"

TECHNIQUES = {
    "auth_failure_burst": {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "source_url": (
            "https://attack.mitre.org/techniques/T1110/"
        ),
    },
    "phishing_report": {
        "technique_id": "T1566",
        "name": "Phishing",
        "tactic": "Initial Access",
        "source_url": (
            "https://attack.mitre.org/techniques/T1566/"
        ),
    },
}

TEST_NETWORKS = [
    IPv4Network("192.0.2.0/24"),
    IPv4Network("198.51.100.0/24"),
    IPv4Network("203.0.113.0/24"),
]

INDICATOR_FIXTURES = {
    "198.51.100.24": {
        "classification": "mock_suspicious",
        "reference": "TI-LAB-001",
    },
    "203.0.113.7": {
        "classification": "mock_benign",
        "reference": "TI-LAB-002",
    },
}


def catalog_hash() -> str:
    catalog = {
        "version": CATALOG_VERSION,
        "techniques": TECHNIQUES,
        "indicators": INDICATOR_FIXTURES,
    }

    serialized = json.dumps(
        catalog,
        sort_keys=True,
        separators=(",", ":"),
    )

    return sha256(
        serialized.encode("utf-8")
    ).hexdigest()


def classify_technique(event_type: str) -> list[dict]:
    technique = TECHNIQUES.get(event_type)

    if technique is None:
        return []

    return [{
        **technique,
        "mapping_status": "possible",
        "catalog_version": CATALOG_VERSION,
        "confirmed_attack": False,
        "requires_review": True,
    }]


def lookup_indicator(value) -> dict:
    result = {
        "provider": "mock-threat-intelligence",
        "dataset_version": CATALOG_VERSION,
        "external_lookup_performed": False,
        "advisory_only": True,
        "action_authorized": False,
    }

    if value is None:
        return {
            **result,
            "status": "not_present",
        }

    if not isinstance(value, str) or len(value) > 45:
        return {
            **result,
            "status": "invalid_indicator",
        }

    try:
        address = IPv4Address(value)
    except ValueError:
        return {
            **result,
            "status": "invalid_indicator",
        }

    if not any(address in network for network in TEST_NETWORKS):
        return {
            **result,
            "status": "outside_fixture_scope",
        }

    indicator = str(address)
    match = INDICATOR_FIXTURES.get(indicator)

    if match is None:
        return {
            **result,
            "status": "not_found",
            "indicator": indicator,
        }

    return {
        **result,
        "status": "matched",
        "indicator": indicator,
        **match,
    }