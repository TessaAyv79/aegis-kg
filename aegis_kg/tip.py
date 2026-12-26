"""Baseline: a flat, IOC-centred TIP, and a like-for-like benchmark.

The baseline gets the SAME reports, the same source filter and IoC expiry. It
stores indicators with tags taken from the report that mentions them, which is
what an IOC table can do. It is NOT a model of a commercial product: platforms
such as OpenCTI already store a STIX graph, which matters for the conclusion.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import date

from . import AS_OF, load
from .analytics import best_path, blast_radius, correlate_incidents
from .attribution import sensitivity
from .extract import Extractor
from .ontology import IOC_TYPES, refang

EXPIRY_DAYS = 548


class FlatTIP:
    def __init__(self):
        ex, src = Extractor(), load("sources.json")["sources"]
        self.rec = defaultdict(lambda: {"tags": set(), "reports": set(), "seen": ""})
        self.by_tag = defaultdict(set)
        for r in load("reports.json")["reports"]:
            if src[r["source"]]["reliability"] in "EF":
                continue
            ents = {(v, t) for s in refang(r["text"]).split(". ") for _, _, v, t in ex.entities(s)}
            tags = {v for v, t in ents if t not in IOC_TYPES}
            for t in tags:
                self.by_tag[t] |= tags - {t}
            for v, t in ents:
                if t in IOC_TYPES:
                    e = self.rec[v]
                    e["tags"] |= tags
                    e["reports"].add(r["id"])
                    e["seen"] = max(e["seen"], r["date"])

    def active(self, ioc):
        return ioc in self.rec and (AS_OF - date.fromisoformat(self.rec[ioc]["seen"])).days <= EXPIRY_DAYS

    def tags(self, value, allowed):
        t = self.rec[value]["tags"] if value in self.rec else self.by_tag.get(value, set())
        return {x for x in t if x in allowed}


def _f1(got, want):
    tp = len(got & want)
    return round(2 * tp / (len(got) + len(want)), 2) if got or want else 1.0


def benchmark(kg) -> list[dict]:
    tip, env, gaz = FlatTIP(), load("environment.json"), load("gazetteer.json")
    mal, camp, act = set(gaz["malware"]), set(gaz["campaign"]), set(gaz["threat-actor"])
    tech = {n.id for n in kg.of_type("technique")}
    ip = "203.0.113.77"
    ioc_of = {i["id"]: set(i["iocs"]) | set(i["cves"]) for i in env["incidents"]}
    tip_pairs = {(a, b) for a in ioc_of for b in ioc_of if a < b and ioc_of[a] & ioc_of[b]}
    same = [i["id"] for i in env["incidents"] if i["id"] not in env["control_incidents"]]
    truth_pairs = {(a, b) for a in same for b in same if a < b}
    cor = correlate_incidents(kg)
    kg_pairs = {(a, b) for c in cor["clusters"] for a in c for b in c if a < b}
    past = {c for c in camp if c != "GLASS LEDGER" and (best_path(kg, ip, c) or {"score": 0})["score"] >= 0.3}
    p = best_path(kg, "secure-mailbox-verify.example", ip)
    middle = {k[i] for k, _, _ in p["steps"] for i in (0, 2)} - {"secure-mailbox-verify.example", ip}
    sens = sensitivity(kg)
    gl_tech = {"T1566.002", "T1621", "T1557", "T1567.002"}
    risks = {r["id"] for r in env["risks"]}
    Q = [
        ("IOC management", "Is 203.0.113.77 known and active?", {True}, {tip.active(ip)}, {kg.b("LedgerLock", "communicates-with", ip) >= .5}),
        ("IOC management", "Is the 2024 address 192.0.2.44 still actionable?", {False}, {tip.active("192.0.2.44")}, {kg.b("LedgerLock", "communicates-with", "192.0.2.44") >= .5}),
        ("Relationship analysis", "Which malware uses 203.0.113.77 directly?", {"LedgerLock"}, tip.tags(ip, mal), set(kg.subjects(ip, "communicates-with", .5))),
        ("Relationship analysis", "What connects the phishing domain to the core banking beacon?", {"GLASS LEDGER", "PaleLantern", "LedgerLock"}, set(), middle),
        ("Campaign correlation", "Which alerts belong together?", truth_pairs, tip_pairs, kg_pairs),
        ("ATT&CK mapping", "Which techniques are reported for GLASS LEDGER itself?", gl_tech, tip.tags("GLASS LEDGER", tech), {t for t in kg.objects("GLASS LEDGER", "uses", .5) if t in tech}),
        ("Historical intelligence", "Which earlier campaign is tied to 203.0.113.77?", {"PAPER VAULT"}, tip.tags(ip, camp) - {"GLASS LEDGER"}, past),
        ("Threat hunting", "Which business risks can be reached from the VPN gateway?", risks, set(), set(blast_radius(kg, "VPN-GW-01")["risks"])),
        ("Explainability", "Who runs GLASS LEDGER, and is it proven?", {"COPPER JACKAL", "not proven"}, tip.tags("GLASS LEDGER", act),
         {sens["full"]["leading"], "not proven" if not sens["supports_attribution"] else "proven"}),
    ]
    show = lambda s: sorted(map(str, s))
    return [{"capability": c, "question": q, "expected": len(w), "tip_answer": show(t), "kg_answer": show(k), "tip_f1": _f1(t, w), "kg_f1": _f1(k, w)} for c, q, w, t, k in Q]
