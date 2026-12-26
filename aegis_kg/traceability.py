"""`verify`: checks the prototype against every task of the Project B brief."""
from __future__ import annotations

from . import challenges, extract, linkpred, stix_io, taxii, tip
from .analytics import best_path, correlate_incidents
from .attribution import sensitivity
from .diagram import EDGES, POS, render_svg
from .ontology import ENTITY_TYPES, IOC_TYPES, RELATIONS
from .pipeline import build

LIMITS = [("Isolated indicators", "The flat table links none of the six alerts"), ("Poor context", "The flat table tags 203.0.113.77 with two malware names, one wrong"),
          ("Duplicate intelligence", "Copies merge into one edge and share one origin"), ("Rapidly changing IoCs", "Half-life decay per relation type"),
          ("Hard campaign correlation", "Path-based clustering"), ("Manual actor analysis", "Competing hypotheses with evidence table"),
          ("Disconnected TIP and SIEM data", "Alerts, assets and CTI live in one graph"), ("Unstructured reports", "Extraction with measured precision and recall")]


def collect(fast=False) -> dict:
    res = build()
    kg = res.kg
    d = {"kg": kg, "quarantine": res.quarantine, "stats": kg.stats(), "correlation": correlate_incidents(kg), "attribution": sensitivity(kg),
         "extraction": extract.evaluate(), "llm_gate": challenges.llm_gate_demo(), "benchmark": tip.benchmark(kg), "challenges": challenges.run(scale=not fast),
         "linkpred": None if fast else linkpred.evaluate()}
    obs = sorted({n for i in kg.of_type("incident") if i.id != "ALERT-2007" for n in kg.objects(i.id, "involves") if kg.nodes[n].type == "technique"} | {"T1567.002"})
    d["observed"], d["hunts"], d["similar"] = obs, linkpred.hunt_suggestions(obs), linkpred.behavioural_neighbours(obs)
    d["bundle"] = stix_io.export_bundle(kg, "GREEN")
    with taxii.Server(d["bundle"]) as s:
        d["taxii"] = taxii.pull(s.url, s.token)
    return d


def checks(d) -> list[tuple[str, str, bool, str]]:
    kg, out = d["kg"], []

    def ck(i, name, ok, note):
        out.append((i, name, bool(ok), note))
    by = {r["question"]: r for r in d["benchmark"]}
    ck("B1", "Task 1: limits of IOC-based CTI shown on data", by["Which alerts belong together?"]["tip_f1"] < by["Which alerts belong together?"]["kg_f1"] and kg.duplicates_merged > 0, f"{len(LIMITS)} limits, {kg.duplicates_merged} duplicate claims merged")
    need = {"threat-actor", "campaign", "malware", "infrastructure", "ip", "domain", "vulnerability", "technique", "organization", "asset", "incident"}
    ck("B2", "Task 2: entities, relations, ontology, traversal", need <= set(ENTITY_TYPES) and best_path(kg, "203.0.113.77", "PAPER VAULT"), f"{len(ENTITY_TYPES)} entity types, {len(RELATIONS)} relations")
    t = stix_io.import_triples(d["taxii"])
    ck("B3a", "Task 3: STIX 2.1 and TAXII 2.1 round trip", t and t <= set(kg.edges), f"{len(d['taxii']['objects'])} objects served, {len(t)} triples read back")
    tax = kg.objects("CVE-2020-1472", "has-weakness") == ["CWE-330"] and kg.objects("CAPEC-112", "maps-to") == ["T1110"]
    ck("B3b", "Task 3: ATT&CK, CVE, CWE, CAPEC linked", tax, "CVE-2020-1472 > CWE-330 > CAPEC-112 > T1110")
    e = d["extraction"]
    ck("B4a", "Task 4: NER and relation extraction scored", e["dev"]["f1"] > .9 and 0 < e["held_out"]["f1"], f"F1 {e['dev']['f1']:.2f} on development texts, {e['held_out']['f1']:.2f} on held-out texts")
    ck("B4b", "Task 4: LLM output passes a grounding gate", sum(x["verdict"] == "accepted" for x in d["llm_gate"]) == 3, "3 accepted, 3 refused (sample output, no model called)")
    if d["linkpred"]:
        m = d["linkpred"]["temporal_split"]["metrics"]
        ck("B4c", "Task 4: link prediction on real ATT&CK data", m["graph-conv"]["AUC"] > m["popularity"]["AUC"], f"temporal AUC {m['graph-conv']['AUC']:.2f} against {m['popularity']['AUC']:.2f} for popularity")
    ty = lambda k: {n for n in POS if n in kg.nodes and kg.nodes[n].type in k}
    tech = {x for o in ("GLASS LEDGER", "LedgerLock", "COPPER JACKAL", "PAPER VAULT", "VELVET HERON") for x in kg.objects(o, "uses", .5) if kg.nodes[x].type == "technique"}
    n = [len(ty({"threat-actor"})), len(ty({"malware"})), len(ty(IOC_TYPES)), len(tech), len(ty({"vulnerability"})), len(ty({"asset"})), len(ty({"risk"}))]
    ck("B5", "Task 5: ransomware graph and diagram", all(a >= b for a, b in zip(n, (2, 1, 5, 5, 1, 1, 1))) and all(x in kg.edges for x in EDGES) and "</svg>" in render_svg(kg),
       "{} hypotheses, {} malware, {} IoCs, {} techniques, {} CVEs, {} assets, {} risks".format(*n))
    ck("B6", "Task 6: TIP against graph, seven capabilities", len({r["capability"] for r in d["benchmark"]}) == 7, f"{len(d['benchmark'])} questions")
    ck("B7", "Task 7: ten challenges tested", len(d["challenges"]) == 10 and all(c["ok"] for c in d["challenges"]), f"{sum(c['ok'] for c in d['challenges'])}/10")
    ck("B8", "Control: the unrelated alert stays separate", ["ALERT-2007"] in d["correlation"]["clusters"], "ALERT-2007 not merged")
    ck("B9", "Control: attribution is withheld", not d["attribution"]["supports_attribution"], d["attribution"]["confidence"] + " confidence")
    return out
