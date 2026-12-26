"""STIX 2.1 export/import with a sharing policy.

What leaves the bank: actors, campaigns, malware, techniques, CVEs, indicators.
What never leaves: assets, incidents, business risks, network paths, the bank's
own name. TLP is enforced per assertion, and belief is recomputed from the
shareable assertions only, so a TLP:AMBER source cannot leak through a score.
"""
from __future__ import annotations

import json
import uuid
from datetime import date, timedelta

from . import AS_OF
from .confidence import HALF_LIFE, belief

NS = uuid.UUID("6f0d7c5e-5d0b-4c58-9a59-2d3c9b1f7a10")             # this project
SCO_NS = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")          # fixed by the STIX 2.1 standard
TLP_ORDER = ["CLEAR", "GREEN", "AMBER", "RED"]
TLP_ID = {"CLEAR": ("white", "613f2e26-407d-48c7-9eca-b8e91df99dc9"), "GREEN": ("green", "34098fce-860f-48ae-8e50-ebd3cc5e41da"),
          "AMBER": ("amber", "f88d31f6-486f-44da-b317-01333bde0b82")}
INTERNAL = {"asset", "incident", "risk", "organization", "weakness", "attack-pattern-class"}
SDO = {"threat-actor": "threat-actor", "campaign": "campaign", "malware": "malware", "vulnerability": "vulnerability", "technique": "attack-pattern"}
REL_OUT = {"exploits": "targets"}                                    # STIX uses 'targets' for actor/campaign -> vulnerability


def _ts(d: str) -> str:
    return f"{d}T00:00:00.000Z"


def _sid(kind, value):
    if kind in ("ipv4-addr", "domain-name"):
        return f"{kind}--{uuid.uuid5(SCO_NS, json.dumps({'value': value}, separators=(',', ':')))}"
    return f"{kind}--{uuid.uuid5(NS, kind + '|' + value)}"


def export_bundle(kg, max_tlp="GREEN", min_belief=0.5) -> dict:
    ceiling, now = TLP_ORDER.index(max_tlp), _ts(AS_OF.isoformat())
    producer = _sid("identity", "AEGIS-KG producer")
    common = {"spec_version": "2.1", "created": now, "modified": now, "created_by_ref": producer}
    objs = {producer: {"type": "identity", "id": producer, **{k: v for k, v in common.items() if k != "created_by_ref"},
                       "name": "Canadian financial institution (anonymised)", "identity_class": "organization", "sectors": ["financial-services"]}}
    for lvl in TLP_ORDER[:ceiling + 1]:
        name, uid = TLP_ID[lvl]
        mid = "marking-definition--" + uid
        objs[mid] = {"type": "marking-definition", "spec_version": "2.1", "id": mid, "created": "2017-01-20T00:00:00.000Z",
                     "definition_type": "tlp", "name": f"TLP:{name.upper()}", "definition": {"tlp": name}}

    def mark(lvl):
        return {"object_marking_refs": ["marking-definition--" + TLP_ID[lvl][1]]}

    def node(nid, lvl):
        n = kg.nodes[nid]
        if n.type in ("ip", "domain"):
            kind = "ipv4-addr" if n.type == "ip" else "domain-name"
            o = {"type": kind, "spec_version": "2.1", "id": _sid(kind, nid), "value": nid}
        else:
            kind = SDO[n.type]
            o = {"type": kind, "id": _sid(kind, nid), **common, "name": n.name if n.type == "technique" else nid, **mark(lvl)}
            if n.aliases:
                o["aliases"] = sorted(n.aliases)
            if kind == "malware":
                o["is_family"] = True
            if n.type == "technique":
                o["external_references"] = [{"source_name": "mitre-attack", "external_id": nid, "url": "https://attack.mitre.org/techniques/" + nid.replace(".", "/")}]
            if n.type == "vulnerability":
                o["external_references"] = [{"source_name": "cve", "external_id": nid}] + [{"source_name": "cwe", "external_id": w} for w in kg.objects(nid, "has-weakness")]
        if o["id"] in objs and TLP_ORDER.index(lvl) < objs[o["id"]].get("_lvl", 9):
            objs[o["id"]].update(mark(lvl) if "object_marking_refs" in o else {}, _lvl=TLP_ORDER.index(lvl))
        objs.setdefault(o["id"], {**o, "_lvl": TLP_ORDER.index(lvl)})
        return o["id"]

    def rel(a, r, b, conf, lvl, refs):
        rid = _sid("relationship", f"{a}|{r}|{b}")
        objs[rid] = {"type": "relationship", "id": rid, **common, "relationship_type": r, "source_ref": a, "target_ref": b, "confidence": conf,
                     **mark(lvl), "external_references": [{"source_name": s, "description": f"report {x}"} for s, x in refs]}

    def indicator(pattern, name, seen, hl, conf, lvl):
        iid = _sid("indicator", pattern)
        objs.setdefault(iid, {"type": "indicator", "id": iid, **common, "name": name, "pattern": pattern, "pattern_type": "stix", "valid_from": _ts(seen),
                              "valid_until": _ts((date.fromisoformat(seen) + timedelta(days=hl)).isoformat()),
                              "indicator_types": ["malicious-activity"], "confidence": conf, **mark(lvl)})
        return iid

    for e in kg.edges.values():
        st, ot = kg.nodes[e.s].type, kg.nodes[e.o].type
        if st in INTERNAL or ot in INTERNAL:
            continue
        ok = [a for a in e.assertions if a.get("tlp", "GREEN") in TLP_ORDER[:ceiling + 1]]
        b = belief(ok, e.r, ot, kg.as_of)["belief"] if ok else 0
        if b < min_belief:
            continue
        pos = [a for a in ok if not a.get("negated")]
        lvl = min((a.get("tlp", "GREEN") for a in pos), key=TLP_ORDER.index)
        conf, refs, seen = round(b * 100), sorted({(a["source"], a["ref"]) for a in pos}), max(a["seen"] for a in pos)
        if st == "file-hash":
            i = indicator(f"[file:hashes.'SHA-256' = '{e.s}']", e.s, seen, HALF_LIFE["indicates"], conf, lvl)
            rel(i, "indicates", node(e.o, lvl), conf, lvl, refs)
            continue
        a = node(e.s, lvl)
        if e.r == "uses" and ot in ("ip", "domain"):                  # STIX idiom: campaign uses infrastructure that consists of the IoC
            inf = _sid("infrastructure", f"{e.s}|{e.o}")
            objs[inf] = {"type": "infrastructure", "id": inf, **common, "name": f"{e.s} infrastructure: {e.o}", **mark(lvl)}
            rel(a, "uses", inf, conf, lvl, refs)
            rel(inf, "consists-of", node(e.o, lvl), conf, lvl, refs)
        else:
            rel(a, REL_OUT.get(e.r, e.r) if st != "malware" else e.r, node(e.o, lvl), conf, lvl, refs)
        if ot in ("ip", "domain") and e.r in ("uses", "communicates-with"):
            path = "ipv4-addr" if ot == "ip" else "domain-name"
            rel(indicator(f"[{path}:value = '{e.o}']", e.o, seen, HALF_LIFE["uses-ioc"], conf, lvl), "indicates", a, conf, lvl, refs)
    for o in objs.values():
        o.pop("_lvl", None)
    return {"type": "bundle", "id": f"bundle--{uuid.uuid5(NS, max_tlp + now)}", "objects": list(objs.values())}


def import_triples(bundle: dict) -> set[tuple[str, str, str]]:
    """Read a bundle back into graph triples (used for the round-trip test and the TAXII client)."""
    by = {o["id"]: o for o in bundle["objects"]}

    def val(o):
        if o["type"] in ("ipv4-addr", "domain-name"):
            return o["value"]
        if o["type"] == "attack-pattern":
            return next(r["external_id"] for r in o["external_references"] if r["source_name"] == "mitre-attack")
        return o["name"]
    inside = {r["source_ref"]: r["target_ref"] for r in bundle["objects"] if r.get("relationship_type") == "consists-of"}
    out = set()
    for r in bundle["objects"]:
        if r["type"] != "relationship" or r["relationship_type"] == "consists-of":
            continue
        s, t, k = by[r["source_ref"]], by[inside.get(r["target_ref"], r["target_ref"])], r["relationship_type"]
        if s["type"] == "indicator" and not s["pattern"].startswith("[file:"):
            continue                                                   # restates a network IoC edge
        if k == "targets" and t["type"] == "vulnerability":
            k = "exploits"
        out.add((val(s), k, val(t)))
    return out


def leak_check(bundle: dict, kg) -> list[str]:
    text = json.dumps(bundle).lower()
    return sorted(n.id for n in kg.nodes.values() if n.type in ("asset", "incident", "risk", "organization") and n.id.lower() in text)
