"""Ingestion pipeline: structured feeds + reports -> guards -> graph.

Each guard exists because of a risk in the brief (Task 7). `guards=False`
rebuilds the same graph without them, so the red-team module can measure what
the guards are worth.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import load
from .extract import Extractor, injection_found
from .graph import KnowledgeGraph, OntologyError
from .ontology import canonical, type_of_identifier


@dataclass
class BuildResult:
    kg: KnowledgeGraph
    quarantine: list = field(default_factory=list)
    log: list = field(default_factory=list)


def structured(source="NVD-KEV", ref="", **k):
    return {"source": source, "reliability": "A", "credibility": 1, "ref": ref or source, "method": "structured", **k}


class Pipeline:
    def __init__(self, guards=True, skip_reports=(), extra_reports=(), as_of=None):
        self.guards = guards
        self.env = load("environment.json")
        self.sources = load("sources.json")["sources"]
        self.ex = Extractor()
        self.res = BuildResult(KnowledgeGraph(as_of) if as_of else KnowledgeGraph())
        self.reports = [r for r in load("reports.json")["reports"] if r["id"] not in skip_reports] + list(extra_reports)

    # ------------------------------------------------------------- helpers
    def _technique(self, tid):
        name, tactics, _ = self.ex.attack["techniques"][tid]
        self.res.kg.add_node(tid, "technique", name, tactics=tactics)

    def _ensure(self, value, typ):
        kg = self.res.kg
        if typ == "technique":
            self._technique(value)
        elif kg.resolve(value) not in kg.nodes:
            aliases = load("gazetteer.json").get(typ, {}).get(value, ())
            kg.add_node(value, typ, aliases=aliases)

    def _allowlisted(self, value) -> bool:
        a, t = self.env["allowlist"], type_of_identifier(value)
        return (t == "domain" and value in a["domains"]) or (t == "ip" and value.startswith(tuple(a["ip_prefixes"])))

    # -------------------------------------------------------------- stages
    def structured_data(self):
        kg, env = self.res.kg, self.env
        org = env["organization"]
        self._ensure(org, "organization")
        inv = lambda ref: structured("internal-SIEM", ref)
        for a in env["assets"]:
            kg.add_node(a["id"], "asset", **{k: v for k, v in a.items() if k != "id"})
            kg.add_edge(org, "owns", a["id"], inv("asset-inventory"))
        for s, o in env["reaches"]:
            kg.add_edge(s, "reaches", o, inv("network-map"))
        for r in env["risks"]:
            kg.add_node(r["id"], "risk", r["name"], impact=r["impact"])
            for a in r["assets"]:
                kg.add_edge(a, "exposes-to", r["id"], inv("business-impact-analysis"))
        for c, name in env["cwe"].items():
            kg.add_node(c, "weakness", name)
        for v in env["vulnerabilities"]:
            kg.add_node(v["id"], "vulnerability", v["name"], kev=v["kev"])
            for a in v["assets"]:
                kg.add_edge(v["id"], "affects", a, inv("vuln-scan"))
            if v["cwe"]:
                kg.add_edge(v["id"], "has-weakness", v["cwe"], structured("NVD-KEV"))
        for c, d in env["capec"].items():
            kg.add_node(c, "attack-pattern-class", d["name"])
            for w in d["cwe"]:
                kg.add_edge(w, "abused-by", c, structured("MITRE-CAPEC"))
            for t in d["attack"]:
                self._technique(t)
                kg.add_edge(c, "maps-to", t, structured("MITRE-CAPEC"))

    def incidents(self):
        kg = self.res.kg
        for i in self.env["incidents"]:
            kg.add_node(i["id"], "incident", i["title"], date=i["date"])
            for x in [i["asset"], *i["iocs"], *i["cves"], *i["techniques"]]:
                x = canonical(x)
                if x not in kg.nodes:
                    self._ensure(x, type_of_identifier(x))
                kg.add_edge(i["id"], "involves", x, structured("internal-SIEM", i["id"], seen=i["date"]))

    def report(self, rep):
        src = self.sources.get(rep["source"], {"reliability": "F"})
        by_id = {r["id"]: r for r in self.reports}
        origin = rep
        while origin.get("derived_from") in by_id:
            origin = by_id[origin["derived_from"]]
        tainted = injection_found(rep["text"])
        for t in self.ex.triples(rep["text"]):
            a = {"source": rep["source"], "reliability": src["reliability"], "credibility": rep["credibility"],
                 "ref": rep["id"], "seen": rep["date"], "method": t["method"], "hedge": t["hedge"],
                 "negated": t["negated"], "quote": t["quote"], "origin": origin["source"] + ":" + origin["id"], "tlp": rep["tlp"]}
            why = None
            if self.guards:
                if tainted:
                    why = "report contains a prompt-injection payload"
                elif any(self._allowlisted(x) for x in (t["s"], t["o"])):
                    why = "conflicts with the critical-partner allowlist"
                elif src["reliability"] in "EF" and not self._corroborated(t):
                    why = "low-reliability source without corroboration"
            if why:
                self.res.quarantine.append({"report": rep["id"], "triple": [t["s"], t["r"], t["o"]], "reason": why,
                                            "source": rep["source"]})
                continue
            try:
                self._ensure(t["s"], t["st"])
                self._ensure(t["o"], t["ot"])
                self.res.kg.add_edge(t["s"], t["r"], t["o"], a)
            except OntologyError as e:
                self.res.quarantine.append({"report": rep["id"], "triple": [t["s"], t["r"], t["o"]], "reason": str(e), "source": rep["source"]})

    def _corroborated(self, t) -> bool:
        return self.res.kg.b(t["s"], t["r"], t["o"]) >= 0.5

    def corrections(self):
        kg = self.res.kg
        for c in load("analyst_corrections.json")["corrections"]:
            if c["maker"] == c["checker"] or c["report"] not in {r["id"] for r in self.reports}:
                continue
            rep = next(r for r in self.reports if r["id"] == c["report"])
            base = structured("analyst", c["ref"], seen=c["date"], quote=c["reason"], method="analyst")
            if tuple(c["refute"]) in kg.edges:
                kg.add_edge(*c["refute"], {**base, "negated": True})
            # the claim still comes from the report; the analyst only fixed who the subject is
            kg.add_edge(*c["assert"], {**base, "source": rep["source"], "credibility": rep["credibility"], "seen": rep["date"],
                                       "reliability": self.sources[rep["source"]]["reliability"], "origin": f"{rep['source']}:{rep['id']}"})

    def build(self) -> BuildResult:
        self.structured_data()
        self.incidents()
        for r in self.reports:
            self.report(r)
        self.corrections()
        return self.res


def build(**kw) -> BuildResult:
    return Pipeline(**kw).build()
