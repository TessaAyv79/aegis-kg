"""Graph analytics: explainable paths, incident correlation, similarity, blast radius."""
from __future__ import annotations

import heapq
import math
from collections import Counter, defaultdict, deque
from itertools import combinations

#: Nodes that too many things share. A path may end here but not run THROUGH here,
#: otherwise "both used PowerShell" would look like a link between two campaigns.
GENERIC = {"technique", "organization", "asset", "risk", "incident", "weakness", "attack-pattern-class"}
#: Many unrelated actors exploit the same public CVE, so a path through one is worth half.
SHARED_CVE_DISCOUNT = 0.5


def best_path(kg, start, goal, max_hops=6, min_belief=0.3, block=GENERIC):
    """Most credible path (maximum product of beliefs), as a list of steps."""
    start, goal = kg.resolve(start), kg.resolve(goal)
    if start not in kg.nodes or goal not in kg.nodes:
        return None
    heap, best = [(0.0, 0, start, ())], {}
    while heap:
        cost, hops, n, path = heapq.heappop(heap)
        if n == goal:
            return {"score": round(math.exp(-cost), 3), "hops": hops, "steps": list(path)}
        if hops >= max_hops or best.get((n, hops), 9e9) < cost or (n != start and kg.nodes[n].type in block):
            continue
        for other, key, d, b in kg.neighbours(n, min_belief):
            if n != start and kg.nodes[n].type == "vulnerability":
                b *= SHARED_CVE_DISCOUNT
            c = cost - math.log(b)
            if c < best.get((other, hops + 1), 9e9):
                best[(other, hops + 1)] = c
                heapq.heappush(heap, (c, hops + 1, other, (*path, (key, d, b))))
    return None


def explain(kg, path) -> list[str]:
    if not path:
        return ["no path"]
    lines = []
    for (s, r, o), d, b in path["steps"]:
        refs = sorted({a["ref"] for a in kg.edges[(s, r, o)].assertions})
        lines.append(f"{kg.nodes[s].label} --{r}--> {kg.nodes[o].label}   belief {b:.2f}   evidence {', '.join(refs)}")
    return lines


def correlate_incidents(kg, threshold=0.20, max_hops=6):
    """Link incidents whose best specific path is credible enough, then cluster them."""
    inc = sorted(n.id for n in kg.of_type("incident"))
    parent = {i: i for i in inc}

    def find(x):
        while parent[x] != x:
            x = parent[x]
        return x
    links = []
    for a, b in combinations(inc, 2):
        p = best_path(kg, a, b, max_hops)
        if p and p["score"] >= threshold:
            links.append({"a": a, "b": b, **p})
            parent[find(a)] = find(b)
    groups = defaultdict(list)
    for i in inc:
        groups[find(i)].append(i)
    return {"links": links, "clusters": sorted(groups.values(), key=len, reverse=True)}


def threshold_sweep(kg, values=(0.10, 0.15, 0.20, 0.25, 0.30, 0.40)) -> list[dict]:
    """How much does the clustering depend on the cut-off? Report it instead of hiding it."""
    return [{"threshold": t, "clusters": correlate_incidents(kg, t)["clusters"]} for t in values]


def profile(kg, campaign, min_belief=0.3) -> dict:
    """Two-hop profile: what the campaign uses, plus the infrastructure behind it."""
    prof, frontier = {}, [(kg.resolve(campaign), 1.0, 0)]
    while frontier:
        n, w, depth = frontier.pop()
        for k in kg.out.get(n, ()):
            b = kg.belief(k)["belief"] * w
            if k[1] in ("uses", "exploits", "communicates-with", "resolves-to", "drops") and b >= min_belief and b > prof.get(k[2], 0):
                prof[k[2]] = b
                if depth < 3 and kg.nodes[k[2]].type in ("malware", "domain"):
                    frontier.append((k[2], b, depth + 1))
    return prof


def campaign_similarity(kg, a, b) -> dict:
    """Weighted Jaccard; rare entities count more than popular techniques."""
    camps = [c.id for c in kg.of_type("campaign", "threat-actor")]
    df = Counter(x for c in camps for x in profile(kg, c))
    pa, pb = profile(kg, a), profile(kg, b)
    idf = lambda x: math.log(1 + len(camps) / df[x])
    num = sum(min(pa[x], pb[x]) * idf(x) for x in pa.keys() & pb.keys())
    den = sum(max(pa.get(x, 0), pb.get(x, 0)) * idf(x) for x in pa.keys() | pb.keys())
    return {"score": round(num / den, 3) if den else 0.0, "shared": sorted(pa.keys() & pb.keys())}


def pagerank(kg, seeds, damping=0.85, rounds=40) -> list[tuple[str, float]]:
    """Personalised PageRank from the incident evidence: what should the analyst open next?"""
    seeds = [kg.resolve(s) for s in seeds]
    nb = {n: [(o, b) for o, _, _, b in kg.neighbours(n, 0.2)] for n in kg.nodes}
    rank = {s: 1 / len(seeds) for s in seeds}
    for _ in range(rounds):
        new = defaultdict(float)
        for n, r in rank.items():
            tot = sum(b for _, b in nb[n])
            if not tot:
                for s in seeds:
                    new[s] += damping * r / len(seeds)
            for o, b in nb[n]:
                new[o] += damping * r * b / tot
        for s in seeds:
            new[s] += (1 - damping) / len(seeds)
        rank = new
    return sorted(((n, round(r, 4)) for n, r in rank.items() if n not in seeds), key=lambda x: -x[1])


def blast_radius(kg, asset, max_hops=4) -> dict:
    """Follow network paths from a compromised asset to business risks."""
    start = kg.resolve(asset)
    dist, q = {start: 0}, deque([start])
    while q:
        n = q.popleft()
        for o in kg.objects(n, "reaches"):
            if o not in dist and dist[n] < max_hops:
                dist[o] = dist[n] + 1
                q.append(o)
    risks = {}
    for a, d in dist.items():
        for r in kg.objects(a, "exposes-to"):
            if d < risks.get(r, (99,))[0]:
                risks[r] = (d, a)
    return {"assets": dist, "crown_jewels": sorted(a for a in dist if kg.nodes[a].props.get("crown_jewel")),
            "risks": {r: {"hops": d, "via": a, "impact": kg.nodes[r].props["impact"], "name": kg.nodes[r].name} for r, (d, a) in sorted(risks.items())}}


def patch_priority(kg) -> list[dict]:
    """KEV + exposure + actor use + reachable business impact. Weights are explicit."""
    rows = []
    for v in kg.of_type("vulnerability"):
        for a in kg.objects(v.id, "affects"):
            p, br = kg.nodes[a].props, blast_radius(kg, a)
            users = [s for s in kg.subjects(v.id, "exploits", 0.5)]
            impact = max((r["impact"] / (1 + 0.25 * r["hops"]) for r in br["risks"].values()), default=0)
            s = 2 * bool(v.props.get("kev")) + 3 * p["internet_facing"] + 2 * bool(users) + 0.6 * impact
            rows.append({"cve": v.id, "asset": a, "score": round(s, 2), "used_by": users, "internet_facing": p["internet_facing"],
                         "reachable_risks": len(br["risks"])})
    return sorted(rows, key=lambda r: -r["score"])
