import json
import unittest
import urllib.error

from aegis_kg import challenges, extract, stix_io, taxii
from aegis_kg.analytics import best_path, blast_radius, correlate_incidents, patch_priority
from aegis_kg.attribution import sensitivity
from aegis_kg.confidence import belief, noisy_or
from aegis_kg.graph import KnowledgeGraph, OntologyError
from aegis_kg.linkpred import Model, edges, evaluate_split, hunt_suggestions
from aegis_kg.ontology import canonical, type_of_identifier
from aegis_kg.pipeline import build, structured


def A(src="X", rel="B", cred=2, **k):
    return {"source": src, "reliability": rel, "credibility": cred, "ref": src, **k}


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = build()
        cls.kg = cls.res.kg


class Ontology(Base):
    def test_identifiers_are_normalised(self):
        self.assertEqual(canonical("Evil[.]Example"), "evil.example")
        self.assertEqual(type_of_identifier("203.0.113.77"), "ip")
        self.assertIsNone(type_of_identifier("999.1.1.1"))

    def test_illegal_triple_and_missing_provenance_are_refused(self):
        g = KnowledgeGraph()
        g.add_node("1.2.3.4", "ip")
        g.add_node("M", "malware")
        with self.assertRaises(OntologyError):
            g.add_edge("1.2.3.4", "communicates-with", "M", A())
        with self.assertRaises(OntologyError):
            g.add_edge("M", "communicates-with", "1.2.3.4", {"source": "X"})
        self.assertEqual(g.edges, {})

    def test_aliases_resolve_to_one_node(self):
        self.assertEqual(self.kg.resolve("op-glass-ledger"), "GLASS LEDGER")


class Confidence(unittest.TestCase):
    def test_copies_do_not_corroborate(self):
        one = belief([A("a", origin="o")], "uses", "malware")
        copy = belief([A("a", origin="o"), A("b", origin="o")], "uses", "malware")
        two = belief([A("a"), A("b")], "uses", "malware")
        self.assertEqual(one["belief"], copy["belief"])
        self.assertGreater(two["belief"], one["belief"])

    def test_refutation_and_decay(self):
        self.assertLess(belief([A("a"), A("b", negated=True)], "uses", "malware")["belief"], .3)
        self.assertLess(belief([A("a", seen="2024-01-01")], "communicates-with", "ip")["belief"], .02)

    def test_noisy_or_bounds(self):
        self.assertEqual(noisy_or([]), 0)
        self.assertLessEqual(noisy_or([.9] * 50), 1)


class Extraction(unittest.TestCase):
    def test_negation_and_hedging(self):
        ex = extract.Extractor()
        t = ex.triples("We found no evidence that GLASS LEDGER is attributed to VELVET HERON.")[0]
        self.assertTrue(t["negated"])
        self.assertEqual(ex.triples("GLASS LEDGER may be attributed to VELVET HERON.")[0]["hedge"], .5)

    def test_passive_voice(self):
        t = extract.Extractor().triples("LedgerLock is used by COPPER JACKAL.")[0]
        self.assertEqual((t["s"], t["r"], t["o"]), ("COPPER JACKAL", "uses", "LedgerLock"))

    def test_unknown_technique_is_not_invented(self):
        self.assertEqual(extract.Extractor().triples("GLASS LEDGER uses T1999."), [])

    def test_held_out_score_is_reported_lower(self):
        r = extract.evaluate()
        self.assertLess(r["held_out"]["f1"], r["dev"]["f1"])

    def test_llm_gate(self):
        self.assertEqual([x["verdict"] == "accepted" for x in challenges.llm_gate_demo()], [True, True, False, False, False, True])


class Analytics(Base):
    def test_case_and_control(self):
        c = correlate_incidents(self.kg)["clusters"]
        self.assertEqual(len(c[0]), 5)
        self.assertIn(["ALERT-2007"], c)

    def test_paths_do_not_run_through_generic_nodes(self):
        for l in correlate_incidents(self.kg)["links"]:
            keys = [k for k, _, _ in l["steps"]]
            inner = {n for k in keys for n in (k[0], k[2])} - {l["a"], l["b"]}
            self.assertFalse({self.kg.nodes[n].type for n in inner} & {"technique", "asset", "organization"})

    def test_blast_radius_and_patch_order(self):
        self.assertIn("SWIFT-GW-01", blast_radius(self.kg, "VPN-GW-01")["crown_jewels"])
        self.assertEqual(patch_priority(self.kg)[0]["cve"], "CVE-2023-4966")

    def test_no_path_to_unknown(self):
        self.assertIsNone(best_path(self.kg, "ALERT-2007", "GLASS LEDGER"))


class Attribution(Base):
    def test_withheld_and_normalised(self):
        s = sensitivity(self.kg)
        self.assertFalse(s["supports_attribution"])
        self.assertAlmostEqual(sum(s["full"]["posterior"].values()), 1, delta=.02)
        self.assertIn("Human sign-off", s["statement"])


class Security(Base):
    def test_poisoned_report_never_enters(self):
        self.assertNotIn(challenges.PARTNER, self.kg.nodes)
        self.assertNotIn("Wizard Spider", self.kg.nodes)
        self.assertEqual(len(self.res.quarantine), 3)

    def test_all_ten_challenges(self):
        self.assertTrue(all(c["ok"] for c in challenges.run(scale=False)))

    def test_known_gap_trusted_source_passes(self):
        """Documents the residual risk: a compromised B-rated source is believed."""
        r = [{"id": "EVIL", "source": "FinISAC-share", "credibility": 2, "date": "2026-12-15", "tlp": "CLEAR", "derived_from": None, "text": "LedgerLock communicates with innocent-shop[.]example."}]
        self.assertGreater(build(extra_reports=r).kg.b("LedgerLock", "communicates-with", "innocent-shop.example"), .5)


class Sharing(Base):
    def test_round_trip_and_no_leak(self):
        for lvl in ("CLEAR", "GREEN", "AMBER"):
            b = stix_io.export_bundle(self.kg, lvl)
            self.assertLessEqual(stix_io.import_triples(b), set(self.kg.edges))
            self.assertEqual(stix_io.leak_check(b, self.kg), [])
            ids = {o["id"] for o in b["objects"]}
            self.assertTrue(all(o["source_ref"] in ids and o["target_ref"] in ids for o in b["objects"] if o["type"] == "relationship"))

    def test_amber_stays_out_of_green(self):
        b = json.dumps(stix_io.export_bundle(self.kg, "GREEN"))
        self.assertNotIn("FinISAC", b)
        self.assertNotIn("secure-mailbox-verify", b)

    def test_taxii_needs_token(self):
        b = stix_io.export_bundle(self.kg)
        with taxii.Server(b) as s:
            self.assertEqual(len(taxii.pull(s.url, s.token)["objects"]), len(b["objects"]))
            with self.assertRaises(urllib.error.HTTPError):
                taxii.pull(s.url, "wrong")


class LinkPrediction(unittest.TestCase):
    def test_no_training_link_is_ranked(self):
        m = Model([e[:2] for e in edges()])
        g = "G0046"
        self.assertFalse(set(m.rank("graph-conv", g)) & m.G[g])

    def test_beats_random(self):
        E = edges()
        r = evaluate_split([e[:2] for e in E if e[2] < "2025-01-01"], [e[:2] for e in E if e[2] >= "2025-01-01"], methods=("random", "popularity", "graph-conv"))["metrics"]
        self.assertGreater(r["graph-conv"]["AUC"], r["random"]["AUC"] + .1)

    def test_suggestions_are_new(self):
        self.assertFalse({x["technique"] for x in hunt_suggestions(["T1486", "T1490"])} & {"T1486", "T1490"})


if __name__ == "__main__":
    unittest.main()
