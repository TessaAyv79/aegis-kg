"""Command line: python -m aegis_kg <command>"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import challenges, extract, linkpred, stix_io, taxii, tip
from .analytics import best_path, blast_radius, correlate_incidents, explain, pagerank, patch_priority
from .attribution import sensitivity
from .diagram import render_svg
from .pipeline import build
from .report import render
from .traceability import checks, collect


def line(t):
    print(f"\n=== {t} " + "=" * max(3, 74 - len(t)))


def write_outputs(d, out: Path):
    out.mkdir(parents=True, exist_ok=True)
    kg = d["kg"]
    files = {"dashboard.html": render(d), "ransomware_graph.svg": render_svg(kg), "graph.json": json.dumps(kg.to_json(), indent=1, ensure_ascii=False),
             "neo4j_load.cypher": kg.to_cypher(), "stix_bundle_TLP-GREEN.json": json.dumps(d["bundle"], indent=1, ensure_ascii=False),
             "results.json": json.dumps({k: d[k] for k in ("stats", "correlation", "attribution", "extraction", "benchmark", "challenges", "linkpred", "hunts", "similar", "quarantine", "llm_gate")}, indent=1, ensure_ascii=False)}
    for n, c in files.items():
        (out / n).write_text(c, encoding="utf-8")
    print(f"\nWritten to {out}/: " + ", ".join(files))


def show_checks(d) -> bool:
    ok = True
    for i, n, o, x in checks(d):
        print(f"  [{'PASS' if o else 'FAIL'}] {i:<4} {n:<52} {x}")
        ok &= o
    print("\nRESULT: " + ("ALL CHECKS PASSED" if ok else "SOME CHECKS FAILED"))
    return ok


def demo(out):
    d = collect()
    kg = d["kg"]
    line("1. Build")
    print(f"  {d['stats']['nodes']} nodes, {d['stats']['edges']} relationships, {d['stats']['duplicates_merged']} duplicate claims merged, {len(d['quarantine'])} triples quarantined")
    for q in d["quarantine"]:
        print("  quarantined:", " ".join(q["triple"]), "|", q["reason"])
    line("2. Correlation")
    for c in d["correlation"]["clusters"]:
        print("  case:", ", ".join(c))
    for a, b in (("ALERT-2001", "ALERT-2004"), ("203.0.113.77", "PAPER VAULT")):
        p = best_path(kg, a, b)
        print(f"  {a} to {b}, path score {p['score']}")
        for x in explain(kg, p):
            print("     ", x)
    line("3. Attribution")
    print(" ", d["attribution"]["statement"])
    line("4. AI evaluation")
    for k, v in d["extraction"].items():
        print(f"  extraction {k:<9} P {v['precision']:.2f}  R {v['recall']:.2f}  F1 {v['f1']:.2f}")
    for k in ("random_split", "temporal_split"):
        print(f"  link prediction, {k}: " + "  ".join(f"{m} {x['AUC']:.2f}" for m, x in d["linkpred"][k]["metrics"].items()) + "  (AUC)")
    line("5. TIP against graph")
    for r in d["benchmark"]:
        print(f"  {r['tip_f1']:.2f}  {r['kg_f1']:.2f}  {r['question']}")
    line("6. Research challenges")
    for c in d["challenges"]:
        print(f"  [{'PASS' if c['ok'] else 'FAIL'}] {c['challenge']:<32} {c['with']}")
    line("7. Design requirements")
    ok = show_checks(d)
    write_outputs(d, out)
    return ok


def main(argv=None) -> int:
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, "reconfigure"):
            s.reconfigure(encoding="utf-8", errors="replace")      # Windows consoles default to a legacy code page
    ap = argparse.ArgumentParser(prog="aegis_kg")
    ap.add_argument("--out", default="kg_output", help="output folder")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for c, t in (("demo", "full run, files and checks"), ("verify", "requirement checks only"), ("challenges", "ten research challenges"), ("benchmark", "TIP against graph"),
                 ("extract", "score the extractor"), ("linkpred", "link prediction on ATT&CK"), ("correlate", "cluster alerts"), ("attribution", "competing hypotheses"), ("patch", "patch order"), ("serve", "TAXII server")):
        sub.add_parser(c, help=t)
    p = sub.add_parser("path", help="explain how two entities are connected")
    p.add_argument("start")
    p.add_argument("goal")
    for c in ("neighbours", "blast"):
        sub.add_parser(c).add_argument("entity")
    a = ap.parse_args(argv)
    if a.cmd == "demo":
        return 0 if demo(Path(a.out)) else 1
    if a.cmd == "verify":
        return 0 if show_checks(collect()) else 1
    if a.cmd == "challenges":
        rows = challenges.run()
        for c in rows:
            print(f"[{'PASS' if c['ok'] else 'FAIL'}] {c['challenge']}\n   without: {c['without']}\n   with:    {c['with']}\n   remains: {c['residual']}")
        return 0 if all(c["ok"] for c in rows) else 1
    if a.cmd in ("extract", "linkpred"):
        print(json.dumps((extract if a.cmd == "extract" else linkpred).evaluate(), indent=1, ensure_ascii=False))
        return 0
    kg = build().kg
    if a.cmd in ("path", "neighbours", "blast"):
        for e in ([a.start, a.goal] if a.cmd == "path" else [a.entity]):
            if kg.resolve(e) not in kg.nodes:
                print(f"'{e}' is not in the graph.")
                return 2
    if a.cmd == "path":
        r = best_path(kg, a.start, a.goal)
        print(f"score {r['score']}, {r['hops']} hops" if r else "No credible path.")
        print("\n".join(explain(kg, r)) if r else "")
    elif a.cmd == "neighbours":
        for n, s in pagerank(kg, [a.entity])[:10]:
            print(f"{s:.3f}  {kg.nodes[n].type:<14} {kg.nodes[n].label}")
    elif a.cmd == "blast":
        if kg.nodes[kg.resolve(a.entity)].type != "asset":
            print(f"'{a.entity}' is not a bank asset.")
            return 2
        print(json.dumps(blast_radius(kg, a.entity), indent=1))
    elif a.cmd == "benchmark":
        print(json.dumps(tip.benchmark(kg), indent=1, ensure_ascii=False))
    elif a.cmd == "correlate":
        print(json.dumps(correlate_incidents(kg)["clusters"], indent=1))
    elif a.cmd == "attribution":
        print(sensitivity(kg)["statement"])
    elif a.cmd == "patch":
        print(json.dumps(patch_priority(kg), indent=1))
    elif a.cmd == "serve":
        s = taxii.Server(stix_io.export_bundle(kg, "GREEN"), 8042)
        print(f"TAXII 2.1 at {s.url}/taxii2/  (header: Authorization: Bearer {s.token})  Ctrl+C to stop")
        try:
            s.httpd.serve_forever()
        except KeyboardInterrupt:
            s.httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
