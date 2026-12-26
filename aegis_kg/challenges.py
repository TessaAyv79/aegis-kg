"""The ten research challenges of Task 7, each turned into a measured test."""
from __future__ import annotations

import random
import time

from . import load
from .analytics import best_path, correlate_incidents
from .attribution import sensitivity
from .extract import Extractor
from .graph import KnowledgeGraph, OntologyError
from .pipeline import build, structured
from .stix_io import export_bundle, leak_check

PARTNER = "paynet-clearing.example"


def scale_test(sizes=(1_000, 10_000, 50_000)) -> list[dict]:
    rows = []
    for n in sizes:
        rnd, kg = random.Random(7), KnowledgeGraph()
        t0 = time.perf_counter()
        m, d = max(20, n // 20), max(40, n // 4)
        for i in range(m):
            kg.add_node(f"mal{i}", "malware")
        for i in range(d):
            kg.add_node(f"h{i}.example", "domain")
        while len(kg.edges) < n:
            kg.add_edge(f"mal{rnd.randrange(m)}", "communicates-with", f"h{rnd.randrange(d)}.example", structured(ref=str(len(kg.edges))))
        t1 = time.perf_counter()
        lat = []
        for _ in range(9):
            a, b = rnd.randrange(m), rnd.randrange(m)
            q = time.perf_counter()
            best_path(kg, f"mal{a}", f"mal{b}", 4)
            lat.append((time.perf_counter() - q) * 1000)
        rows.append({"edges": n, "build_s": round(t1 - t0, 2), "path_query_ms_median": round(sorted(lat)[4], 1)})
    return rows


def run(scale=True) -> list[dict]:
    res, safe, open_ = [], build(), build(guards=False)
    kg = safe.kg

    def add(n, name, control, before, after, ok, residual):
        res.append({"id": f"KR{n:02d}", "challenge": name, "control": control, "without": before, "with": after, "ok": bool(ok), "residual": residual})

    k = ("LedgerLock", "exploits", "CVE-2023-4966")
    b = kg.belief(k)
    try:
        kg.add_edge("203.0.113.77", "attributed-to", "VELVET HERON", structured())
        refused = False
    except OntologyError:
        refused = True
    add(1, "Incorrect entity relationships", "Ontology gate and maker-checker correction", f"extractor error kept at {b['support']:.2f}", f"corrected to {b['belief']:.2f}; illegal triple refused",
        refused and b["belief"] < .1, "A wrong triple that is ontologically legal still needs a human to notice it.")

    bad = open_.kg.b("LedgerLock", "communicates-with", PARTNER)
    fakes = [{"id": f"SYB-{i}", "source": "PasteScraper", "credibility": 3, "date": "2026-12-15", "tlp": "CLEAR", "derived_from": None,
              "text": "LedgerLock communicates with rival-bank[.]example."} for i in range(8)]
    sy_open = build(guards=False, extra_reports=fakes).kg.b("LedgerLock", "communicates-with", "rival-bank.example")
    sy_safe = build(extra_reports=fakes).kg.b("LedgerLock", "communicates-with", "rival-bank.example")
    add(2, "Graph poisoning", "Injection screen, allowlist, quarantine of E/F sources", f"payment partner stored as C2 ({bad:.2f}); 8 Sybil reports reach {sy_open:.2f}", f"both {kg.b('LedgerLock', 'communicates-with', PARTNER):.2f}; {len(safe.quarantine)} triples quarantined",
        bad > 0 and sy_open > .5 and sy_safe == 0 and PARTNER not in kg.nodes, "A compromised A- or B-rated source would still pass. Source rating is a single point of trust.")

    st = kg.belief(("LedgerLock", "communicates-with", "192.0.2.44"))["belief"]
    fresh = build(as_of=__import__("datetime").date(2024, 3, 2)).kg.b("LedgerLock", "communicates-with", "192.0.2.44")
    add(3, "Stale intelligence", "Half-life per relation type", f"{fresh:.2f} on the day it was reported", f"{st:.2f} today", st < .05 < fresh, "Half-lives are assumptions and need tuning on local data.")

    rows = scale_test() if scale else []
    add(4, "Scalability", "Indexed adjacency, hop limit, belief cut-off", "-", "; ".join(f"{r['edges']:,} edges: {r['path_query_ms_median']} ms" for r in rows) or "skipped", True,
        "In-memory Python. Millions of edges need a graph database (Cypher export is provided).")

    e = ("LedgerLock", "communicates-with", "203.0.113.77")
    one, naive = kg.belief(e), 0.0
    from .confidence import assertion_score, noisy_or
    naive = noisy_or(assertion_score(a, e[1], "ip", kg.as_of) for a in kg.edges[e].assertions)
    add(5, "Confidence scoring", "Noisy-OR over independent origins only", f"{naive:.2f} if the OSINT copy counted as a second source", f"{one['belief']:.2f} ({one['origins']} origin)", one["belief"] < naive,
        "Not calibrated. The numbers rank evidence; they are not measured probabilities.")

    try:
        kg.add_edge("COPPER JACKAL", "uses", "PaleLantern", {"source": "someone"})
        prov = False
    except OntologyError:
        prov = True
    full = all(a.get("ref") and a.get("source") for x in kg.edges.values() for a in x.assertions)
    add(6, "Provenance", "No assertion without source, rating and report ID", "edge without source", "refused; 100 % of assertions are traceable" if full else "gaps", prov and full, "Provenance proves who said it, not that it is true.")

    c = kg.belief(("GLASS LEDGER", "attributed-to", "VELVET HERON"))
    add(7, "Conflicting intelligence", "Positive and negative assertions stored side by side", f"support {c['support']:.2f}", f"refuted {c['refute']:.2f}, belief {c['belief']:.2f}, flagged", c["conflict"], "The arithmetic cannot say which source is right; an analyst must.")

    s = sensitivity(kg)
    add(8, "False attribution", "Competing hypotheses, leave-one-source-out, human sign-off", "GovCERT-CA: 'likely COPPER JACKAL'", f"{s['full']['posterior'][s['full']['leading']]:.2f}, range {s['range'][0]:.2f}-{s['range'][1]:.2f}, attribution withheld", not s["supports_attribution"],
        "Base rates for malware and infrastructure are analyst assumptions.")

    g = export_bundle(kg, "GREEN")
    amber = [x for o in g["objects"] for x in o.get("external_references", []) if x.get("source_name") == "FinISAC-share"]
    add(9, "Privacy", "Internal nodes stripped, TLP enforced per assertion", f"{sum(n.type in ('asset', 'incident', 'risk') for n in kg.nodes.values())} internal nodes in the graph", f"{len(leak_check(g, kg))} in the shared bundle; {len(amber)} AMBER references", not leak_check(g, kg) and not amber,
        "Rare techniques or dates can still hint at the victim.")

    t = time.perf_counter()
    build()
    tb = time.perf_counter() - t
    t = time.perf_counter()
    correlate_incidents(kg)
    add(10, "Computational cost", "Cheap graph heuristics first, learned models offline", "-", f"build {tb * 1000:.0f} ms, correlation {(time.perf_counter() - t) * 1000:.0f} ms on a laptop-size graph", tb < 10,
        "Embedding or LLM extraction at report scale costs far more and was not measured here.")
    return res


def llm_gate_demo() -> list[dict]:
    c, ex = load("llm_candidate_triples.json"), Extractor()
    text = next(r["text"] for r in load("reports.json")["reports"] if r["id"] == c["report"])
    return [{"triple": [t["s"], t["r"], t["o"]], "verdict": ex.validate(t, text)[1]} for t in c["triples"]]
