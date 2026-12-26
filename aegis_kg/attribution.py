"""Attribution as competing hypotheses, not as a lookup.

For every piece of incident evidence e and hypothesis H:
    LR = P(e | H) / P(e | some other actor)
P(e|H) comes from edge beliefs; P(e|other) is how COMMON the evidence is (for
techniques: the share of the real ATT&CK groups that use it). So PowerShell
barely moves the result and a private C2 address moves it a lot. Evidence is
correlated, so log-LRs are damped, and the posterior is capped at 0.90.
The result is always an assessment for a human, never an automatic label.
"""
from __future__ import annotations

import math

from . import load
from .confidence import likelihood_words

DAMPING, CAP = 0.5, 0.90
BASE = {"malware": 0.20, "ip": 0.10, "domain": 0.10, "file-hash": 0.10, "vulnerability": 0.30}
OTHER = "OTHER / UNKNOWN ACTOR"


def _prevalence():
    a = load("attack_subset.json")
    n, users = len(a["groups"]), {}
    for g, t, _ in a["uses"]:
        users.setdefault(t, set()).add(g)
    return lambda t: max(0.02, len(users.get(t, ())) / n)


def campaign_evidence(kg, campaign, ignore_source=None) -> dict[str, float]:
    """What we believe the campaign used. Judgements of other people (attributed-to) are excluded."""
    c, ev = kg.resolve(campaign), {}
    for k in kg.out.get(c, ()):
        if k[1] in ("uses", "exploits"):
            b = kg.belief(k, ignore_source)["belief"]
            if b >= 0.3:
                ev[k[2]] = b
    for n, w in list(ev.items()):                        # one level deeper: payloads and C2
        for k in kg.out.get(n, ()):
            b = kg.belief(k, ignore_source)["belief"] * w
            if k[1] in ("drops", "communicates-with", "resolves-to") and b >= 0.3:
                ev[k[2]] = max(ev.get(k[2], 0), b)
    return ev


def actor_link(kg, actor, entity, ignore_source=None) -> float:
    """Direct use, use in an earlier attributed campaign, or through the actor's own malware."""
    a, best = kg.resolve(actor), 0.0
    bel = lambda s, r, o: kg.b(s, r, o, ignore_source)
    for r in ("uses", "exploits"):
        best = max(best, bel(a, r, entity))
    for past in kg.subjects(a, "attributed-to"):
        if kg.nodes[past].props.get("current"):
            continue
        w = bel(past, "attributed-to", a)
        for r in ("uses", "exploits"):
            best = max(best, w * bel(past, r, entity))
        for d in kg.objects(past, "uses"):
            if kg.nodes[d].type == "domain":
                best = max(best, w * bel(past, "uses", d) * bel(d, "resolves-to", entity))
    for m in kg.objects(a, "uses"):
        if kg.nodes[m].type == "malware":
            best = max(best, bel(a, "uses", m) * bel(m, "communicates-with", entity) * 0.8)   # shared tooling discount
    return best


def assess(kg, campaign="GLASS LEDGER", actors=("COPPER JACKAL", "VELVET HERON"), ignore_source=None) -> dict:
    prev = _prevalence()
    kg.nodes[kg.resolve(campaign)].props["current"] = True
    ev = campaign_evidence(kg, campaign, ignore_source)
    logodds, table = {a: 0.0 for a in actors}, []
    for e, strength in sorted(ev.items()):
        t = kg.nodes[e].type
        base = prev(e) if t == "technique" else BASE.get(t, 0.3)
        row = {"evidence": kg.nodes[e].label, "type": t, "strength": round(strength, 2), "base_rate": round(base, 2)}
        for a in actors:
            link = actor_link(kg, a, e, ignore_source)
            # no link = weak evidence against (reporting is incomplete), never proof
            p = base + (0.9 - base) * link if link > 0 else base * 0.8
            llr = math.log(p / base) * strength
            logodds[a] += DAMPING * llr
            row[a] = round(llr, 2)
        table.append(row)
    w = {**{a: math.exp(s) for a, s in logodds.items()}, OTHER: 1.0}
    z = sum(w.values())
    post = {a: v / z for a, v in w.items()}
    top = max(post, key=post.get)
    if post[top] > CAP:
        rest = 1 - post[top]
        post = {a: CAP if a == top else v / rest * (1 - CAP) for a, v in post.items()}
    table.sort(key=lambda r: -max(abs(r[a]) for a in actors))
    diagnostic = [r for r in table if max(r[a] for a in actors) - min(r[a] for a in actors) >= 0.3]
    return {"campaign": campaign, "posterior": {a: round(p, 2) for a, p in post.items()}, "leading": top,
            "words": likelihood_words(post[top]), "evidence": table, "diagnostic": [r["evidence"] for r in diagnostic]}


def sensitivity(kg, campaign="GLASS LEDGER") -> dict:
    """Leave one source out. If one source decides the answer, say so."""
    full = assess(kg, campaign)
    srcs = sorted({a["source"] for e in kg.edges.values() for a in e.assertions}
                  & {"GovCERT-CA", "FinISAC-share", "VendorX-TI", "OSINT-community"})
    runs = {s: assess(kg, campaign, ignore_source=s) for s in srcs}
    lead = full["leading"]
    vals = [r["posterior"][lead] for r in runs.values()]
    stable = all(r["leading"] == lead for r in runs.values())
    conf = ("moderate" if stable and min(vals) >= 0.55 else "low")
    kinds = {r["type"] for r in full["evidence"] if r.get(lead, 0) >= 0.3}
    return {"full": full, "without": {s: {"leading": r["leading"], "p": r["posterior"][lead]} for s, r in runs.items()},
            "stable": stable, "range": [min(vals), max(vals)], "confidence": conf, "evidence_classes": sorted(kinds),
            "supports_attribution": full["posterior"][lead] >= 0.55 and stable and lead != OTHER,
            "statement": _statement(full, lead, conf, vals, stable, campaign)}


def _statement(full, lead, conf, vals, stable, campaign) -> str:
    p = full["posterior"][lead]
    if lead != OTHER and p >= 0.55 and stable:
        head = f"We assess it is {full['words']} ({p:.2f}) that {campaign} is run by {lead}, with {conf} confidence."
    else:
        head = (f"{lead} is the leading hypothesis for {campaign} ({p:.2f}), but the evidence does not support an attribution. "
                f"Confidence is {conf}.")
    tail = "The leader stays the same." if stable else "The leader changes, so one source carries the judgement."
    return (f"{head} Removing one source at a time moves the estimate between {min(vals):.2f} and {max(vals):.2f}. {tail} "
            "Shared loaders and affiliate programmes weaken attribution. Human sign-off is required.")
