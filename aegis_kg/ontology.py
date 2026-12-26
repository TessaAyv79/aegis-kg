"""Ontology: which entity types exist and which relationships are legal.

The ontology is the first quality gate. A triple whose subject or object type
does not fit the relationship is refused before it can reach the graph.
"""
from __future__ import annotations

import re

ENTITY_TYPES = {
    "threat-actor": "STIX threat-actor", "campaign": "STIX campaign", "malware": "STIX malware",
    "infrastructure": "STIX infrastructure", "ip": "STIX ipv4-addr", "domain": "STIX domain-name",
    "file-hash": "STIX file", "vulnerability": "STIX vulnerability (CVE)",
    "technique": "STIX attack-pattern (ATT&CK)", "attack-pattern-class": "STIX attack-pattern (CAPEC)",
    "weakness": "extension object (CWE)", "organization": "STIX identity", "asset": "extension object",
    "incident": "STIX incident", "risk": "extension object",
}
IOC_TYPES = {"ip", "domain", "file-hash"}
_ACT = {"threat-actor", "campaign"}

#: relation -> (allowed subject types, allowed object types, meaning)
RELATIONS = {
    "attributed-to": ({"campaign"}, {"threat-actor"}, "analytic judgement that an actor runs a campaign"),
    "uses": (_ACT | {"malware"}, {"malware", "technique", "domain", "ip", "infrastructure"}, "observed or reported use"),
    "exploits": (_ACT | {"malware"}, {"vulnerability"}, "exploitation of a CVE"),
    "targets": (_ACT, {"organization"}, "victimology"),
    "communicates-with": ({"malware"}, {"ip", "domain"}, "command and control"),
    "drops": ({"malware"}, {"malware"}, "loader delivers payload"),
    "resolves-to": ({"domain"}, {"ip"}, "passive DNS"),
    "indicates": ({"file-hash"}, {"malware"}, "file hash belongs to malware"),
    "affects": ({"vulnerability"}, {"asset"}, "asset runs vulnerable software"),
    "has-weakness": ({"vulnerability"}, {"weakness"}, "CVE -> CWE"),
    "abused-by": ({"weakness"}, {"attack-pattern-class"}, "CWE -> CAPEC"),
    "maps-to": ({"attack-pattern-class"}, {"technique"}, "CAPEC -> ATT&CK"),
    "owns": ({"organization"}, {"asset"}, "asset inventory"),
    "reaches": ({"asset"}, {"asset"}, "network path"),
    "involves": ({"incident"}, {"asset", "technique", "vulnerability"} | IOC_TYPES, "incident evidence"),
    "exposes-to": ({"asset"}, {"risk"}, "business impact if the asset is lost"),
}
#: Edges that only restate a taxonomy. Useful for navigation, NOT evidence that something happened.
TAXONOMY = {"has-weakness", "abused-by", "maps-to"}


def valid(subject_type: str, relation: str, object_type: str) -> bool:
    rule = RELATIONS.get(relation)
    return bool(rule) and subject_type in rule[0] and object_type in rule[1]


# ---------------------------------------------------------------- identifiers
_PATTERNS = [
    ("vulnerability", re.compile(r"^CVE-\d{4}-\d{4,7}$", re.I)),
    ("technique", re.compile(r"^T\d{4}(\.\d{3})?$")),
    ("weakness", re.compile(r"^CWE-\d+$", re.I)),
    ("attack-pattern-class", re.compile(r"^CAPEC-\d+$", re.I)),
    ("file-hash", re.compile(r"^[a-f0-9]{64}$", re.I)),
    ("ip", re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$")),
    ("domain", re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$", re.I)),
]


def refang(text: str) -> str:
    return (text.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
            .replace("hxxps", "https").replace("hxxp", "http"))


def type_of_identifier(value: str) -> str | None:
    return next((t for t, p in _PATTERNS if p.match(value)), None)


def canonical(value: str) -> str:
    """Normalise identifiers so that duplicates collapse into one node."""
    v = refang(value.strip())
    t = type_of_identifier(v)
    if t in ("domain", "file-hash"):
        return v.lower().rstrip(".")
    return v.upper() if t in ("vulnerability", "weakness", "attack-pattern-class") else v
