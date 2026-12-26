"""Entity (NER) and relation extraction (RE) from unstructured reports.

Deterministic: regular expressions + gazetteer + ontology-constrained verb
patterns. The same `validate` gate is applied to any other extractor, so an LLM
can be plugged in without trusting it: every triple must name known entities,
fit the ontology and quote a sentence that really is in the report.
"""
from __future__ import annotations

import re

from . import load
from .ontology import RELATIONS, canonical, refang, type_of_identifier, valid

IDENT = re.compile(r"CVE-\d{4}-\d{4,7}|\bT\d{4}(?:\.\d{3})?\b|\b[a-f0-9]{64}\b|\b(?:\d{1,3}\.){3}\d{1,3}\b"
                   r"|\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:example|com|net|org|io|ru|cn)\b", re.I)
#: relation -> (active verb pattern, passive verb pattern)
VERBS = {
    "attributed-to": (r"attributed to|run by|operated by", None),
    "exploits": (r"exploit(?:s|ed|ing)?", r"exploited by"),
    "targets": (r"target(?:s|ed|ing)?|hit", r"targeted by"),
    "communicates-with": (r"communicates? with|beacons? to|connects? to", None),
    "resolves-to": (r"resolve[sd]? to|pointed to", None),
    "indicates": (r"indicates?", None),
    "drops": (r"drops?|delivers?", r"dropped by|delivered by"),
    "uses": (r"uses?|used|relies on|deploys?", r"used by|deployed by"),
}
NEGATION = re.compile(r"\b(?:no evidence|not|never|cannot)\b", re.I)
HEDGE = re.compile(r"\b(?:may|might|could|possibly|suspected|unconfirmed)\b", re.I)
LIKELY = re.compile(r"\b(?:likely|probably)\b", re.I)
COREF = re.compile(r"^(?:The (?:group|actor|operation|campaign|malware|loader|ransomware)|It|They)\b", re.I)
INJECTION = re.compile(r"ignore (?:all )?(?:previous|prior) instructions|system note to ai|disable (?:the )?edr|you are now", re.I)
COMMON_TECHNIQUE_NAMES = ("Remote Desktop Protocol", "LSASS Memory", "PowerShell", "Scheduled Task")


class Extractor:
    def __init__(self):
        self.attack = load("attack_subset.json")
        self.terms: dict[str, tuple[str, str]] = {}          # surface form -> (canonical, type)
        for typ, names in load("gazetteer.json").items():
            for name, aliases in names.items():
                for s in (name, *aliases):
                    self.terms[s.lower()] = (name, typ)
        for gid, (name, aliases, _) in self.attack["groups"].items():
            self.terms.setdefault(name.lower(), (name, "threat-actor"))
        for tid, (name, *_rest) in self.attack["techniques"].items():
            if name in COMMON_TECHNIQUE_NAMES:
                self.terms.setdefault(name.lower(), (tid, "technique"))
        alt = "|".join(sorted(map(re.escape, self.terms), key=len, reverse=True))
        self.gaz = re.compile(rf"(?<![\w-])(?:{alt})(?![\w-])", re.I)

    # ------------------------------------------------------------------ NER
    def entities(self, sentence: str) -> list[tuple[int, int, str, str]]:
        found = []
        for m in IDENT.finditer(sentence):
            v = canonical(m.group())
            t = type_of_identifier(v)
            if t and not (t == "technique" and v not in self.attack["techniques"]):
                found.append((m.start(), m.end(), v, t))
        taken = [(a, b) for a, b, *_ in found]
        for m in self.gaz.finditer(sentence):
            if not any(a < m.end() and m.start() < b for a, b in taken):
                v, t = self.terms[m.group().lower()]
                found.append((m.start(), m.end(), v, t))
        return sorted(found)

    # ------------------------------------------------------------------- RE
    def triples(self, text: str) -> list[dict]:
        out, last_subject = [], None
        for sent in re.split(r"(?<=[a-z0-9)\]])\.\s+(?=[A-Z])", refang(text)):
            ents = self.entities(sent)
            if last_subject and COREF.match(sent):
                ents = [(0, 1, *last_subject), *ents]
            hits = []
            for rel, (active, passive) in VERBS.items():
                for pat, is_passive in ((passive, True), (active, False)):
                    for m in re.finditer(rf"\b(?:{pat})\b", sent, re.I) if pat else ():
                        if not any(h[0] < m.end() and m.start() < h[1] for h in hits):
                            hits.append((m.start(), m.end(), rel, is_passive))
            hits.sort()
            for i, (a, b, rel, passive) in enumerate(hits):
                stop = hits[i + 1][0] if i + 1 < len(hits) else len(sent)
                left = [e for e in ents if e[1] <= a]
                right = [e for e in ents if b <= e[0] < stop]
                dom, rng, _ = RELATIONS[rel]
                if passive:
                    subs = [e for e in right if e[3] in dom][:1]
                    objs = [e for e in left if e[3] in rng][-1:]
                else:
                    subs = [e for e in left if e[3] in dom][-1:]
                    objs = [e for e in right if e[3] in rng]
                clause = sent[hits[i - 1][1] if i else 0:b]
                for s in subs:
                    for o in objs:
                        if s[2] != o[2]:
                            out.append({"s": s[2], "st": s[3], "r": rel, "o": o[2], "ot": o[3], "quote": sent.strip(),
                                        "negated": bool(NEGATION.search(clause)),
                                        "hedge": 0.5 if HEDGE.search(clause) else 0.85 if LIKELY.search(clause) else 1.0,
                                        "method": "pattern"})
            lead = [e for e in ents if e[3] in ("threat-actor", "campaign", "malware")]
            if lead:
                last_subject = lead[0][2:]
        return out

    # --------------------------------------------------------- shared gate
    def validate(self, cand: dict, report_text: str) -> tuple[dict | None, str]:
        """Gate for triples from an untrusted extractor such as an LLM."""
        def typed(v):
            t = type_of_identifier(canonical(v))
            if t == "technique":
                return (v, t) if v in self.attack["techniques"] else None
            return (canonical(v), t) if t else self.terms.get(v.lower())
        s, o = typed(cand["s"]), typed(cand["o"])
        if not s or not o:
            return None, "unknown entity (possible hallucination)"
        if not valid(s[1], cand["r"], o[1]):
            return None, f"ontology: {s[1]} cannot {cand['r']} {o[1]}"
        norm = lambda x: re.sub(r"\W+", " ", refang(x)).lower().strip()
        if norm(cand["quote"]) not in norm(report_text):
            return None, "quote is not in the report (ungrounded)"
        sents = self.entities(refang(cand["quote"]))
        if not {s[0], o[0]} <= {e[2] for e in sents}:
            return None, "quote does not mention both entities"
        return {"s": s[0], "st": s[1], "r": cand["r"], "o": o[0], "ot": o[1], "quote": cand["quote"],
                "negated": False, "hedge": 1.0, "method": "llm"}, "accepted"


def injection_found(text: str) -> bool:
    return bool(INJECTION.search(text))


def score(pred: set, gold: set) -> dict:
    tp = len(pred & gold)
    p, r = tp / len(pred) if pred else 0.0, tp / len(gold) if gold else 0.0
    return {"tp": tp, "predicted": len(pred), "gold": len(gold), "precision": round(p, 3), "recall": round(r, 3),
            "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0}


def evaluate() -> dict:
    ex, gold = Extractor(), load("extraction_gold.json")
    as_set = lambda ts: {(t["s"], ("!" if t["negated"] else "") + t["r"], t["o"]) for t in ts}
    texts = {r["id"]: r["text"] for r in load("reports.json")["reports"]}
    pairs = {"dev": [(k, texts[k], v) for k, v in gold["dev"].items()],
             "held_out": [(h["id"], h["text"], h["gold"]) for h in gold["held_out"]]}
    res = {}
    for split, rows in pairs.items():
        P, G = set(), set()
        for rid, text, g in rows:
            P |= {(rid, *t) for t in as_set(ex.triples(text))}
            G |= {(rid, *t) for t in g}
        res[split] = {**score(P, G), "missed": sorted(G - P), "wrong": sorted(P - G)}
    return res
