"""Confidence, decay, corroboration and conflict.

An edge never stores just a number. It stores *assertions* (who said it, when,
how it was extracted, positive or negative), and the number is recomputed:

  assertion = reliability x credibility x hedge x method x decay(age)
  support   = noisy-OR over INDEPENDENT origins (a copy of a report adds nothing)
  belief    = support x (1 - refutation)

This is a transparent heuristic, not a calibrated probability.
"""
from __future__ import annotations

from datetime import date

from . import AS_OF

RELIABILITY = {"A": 0.95, "B": 0.80, "C": 0.60, "D": 0.40, "E": 0.20, "F": 0.30}
CREDIBILITY = {1: 1.0, 2: 0.9, 3: 0.75, 4: 0.5, 5: 0.25, 6: 0.5}
METHOD = {"structured": 1.0, "pattern": 0.95, "llm": 0.85, "analyst": 1.0}
#: Half-life in days. Network indicators rot fast, behaviour and taxonomy slowly.
HALF_LIFE = {"communicates-with": 180, "resolves-to": 180, "uses-ioc": 180, "indicates": 1460,
             "attributed-to": 1460, "uses": 1460, "exploits": 1460, "targets": 730}
CONFIRMED, PROBABLE = 0.75, 0.50


def decay(relation: str, object_type: str, seen: str, as_of: date = AS_OF) -> float:
    key = "uses-ioc" if relation == "uses" and object_type in ("ip", "domain") else relation
    hl = HALF_LIFE.get(key)
    if not hl or not seen:
        return 1.0
    age = max(0, (as_of - date.fromisoformat(seen)).days)
    return 0.5 ** (age / hl)


def assertion_score(a: dict, relation: str, object_type: str, as_of: date = AS_OF) -> float:
    return (RELIABILITY[a["reliability"]] * CREDIBILITY[a["credibility"]] * a.get("hedge", 1.0)
            * METHOD[a.get("method", "structured")] * decay(relation, object_type, a.get("seen", ""), as_of))


def noisy_or(values) -> float:
    miss = 1.0
    for v in values:
        miss *= 1.0 - v
    return 1.0 - miss


def belief(assertions: list[dict], relation: str, object_type: str, as_of: date = AS_OF,
           ignore_source: str | None = None) -> dict:
    pos: dict[str, float] = {}
    neg: dict[str, float] = {}
    for a in assertions:
        if a["source"] == ignore_source:
            continue
        side = neg if a.get("negated") else pos
        s = assertion_score(a, relation, object_type, as_of)
        origin = a.get("origin") or a["source"]          # circular reporting shares one origin
        side[origin] = max(side.get(origin, 0.0), s)
    support, refute = noisy_or(pos.values()), noisy_or(neg.values())
    b = support * (1 - refute)
    label = "confirmed" if b >= CONFIRMED else "probable" if b >= PROBABLE else "tentative"
    return {"belief": round(b, 3), "support": round(support, 3), "refute": round(refute, 3),
            "origins": len(pos), "label": label, "conflict": support >= 0.25 and refute >= 0.25}


ICD203 = [(0.05, "almost no chance"), (0.20, "very unlikely"), (0.45, "unlikely"), (0.55, "roughly even chance"),
          (0.80, "likely"), (0.95, "very likely"), (1.01, "almost certain")]


def likelihood_words(p: float) -> str:
    return next(w for limit, w in ICD203 if p < limit)
