"""Link prediction on REAL data: MITRE ATT&CK group -> technique edges.

Question: if part of a group's known techniques is hidden, can the graph
structure put the hidden ones near the top of a ranked list? Five methods:

  random          lower bound
  popularity      "guess the techniques everybody uses" - the baseline to beat
  adamic-adar     shared-neighbour heuristic on the bipartite graph
  graph-conv      linear, untrained two-hop graph convolution (GF-CF style):
                  the propagation step of a GNN without learned weights
  bpr-embedding   learned node embeddings (matrix factorisation, BPR loss)

Two protocols: random 20 % hold-out (3 seeds) and a TEMPORAL split that trains
on edges published before a date and tests on later ones. The second is the
realistic one, because a SOC always predicts the future.
"""
from __future__ import annotations

import math
import random
from collections import defaultdict

from . import load

METHODS = ("random", "popularity", "adamic-adar", "graph-conv", "bpr-embedding")


def edges():
    return [(g, t, d) for g, t, d in load("attack_subset.json")["uses"]]


class Model:
    def __init__(self, train: list[tuple[str, str]], seed=0):
        self.G, self.T = defaultdict(set), defaultdict(set)
        for g, t in train:
            self.G[g].add(t)
            self.T[t].add(g)
        self.items = sorted(self.T)
        self.rng = random.Random(seed)
        self._emb = None

    def random(self, g):
        return {t: self.rng.random() for t in self.items}

    def popularity(self, g):
        return {t: len(self.T[t]) for t in self.items}

    def adamic_adar(self, g):
        s = defaultdict(float)                             # paths g - t' - g' - t
        for t1 in self.G[g]:
            w = 1 / math.log(1 + len(self.T[t1])) if len(self.T[t1]) > 1 else 0
            for g2 in self.T[t1]:
                if g2 != g:
                    for t in self.G[g2]:
                        s[t] += w
        return s

    def graph_conv(self, g):
        # score = r_g * R_norm^T * R_norm  with symmetric degree normalisation
        s = defaultdict(float)
        for t1 in self.G[g]:
            for g2 in self.T[t1]:
                w = 1 / (len(self.G[g2]) * math.sqrt(len(self.T[t1])))
                for t in self.G[g2]:
                    s[t] += w / math.sqrt(len(self.T[t]))
        return s

    def _train(self, dim=16, epochs=40, lr=0.05, reg=0.01):
        rnd, rg = self.rng, range(dim)
        P = {g: [rnd.gauss(0, .1) for _ in rg] for g in sorted(self.G)}
        Q = {t: [rnd.gauss(0, .1) for _ in rg] for t in self.items}
        B = dict.fromkeys(self.items, 0.0)
        pos = [(g, t) for g in sorted(self.G) for t in sorted(self.G[g])]
        for _ in range(epochs):
            rnd.shuffle(pos)
            for g, i in pos:
                j = rnd.choice(self.items)
                if j in self.G[g]:
                    continue
                p, qi, qj = P[g], Q[i], Q[j]
                x = B[i] - B[j] + sum(p[k] * (qi[k] - qj[k]) for k in rg)
                e = 1 / (1 + math.exp(min(x, 50)))
                B[i] += lr * (e - reg * B[i])
                B[j] -= lr * (e + reg * B[j])
                for k in rg:
                    a, b, c = p[k], qi[k], qj[k]
                    p[k] += lr * (e * (b - c) - reg * a)
                    qi[k] += lr * (e * a - reg * b)
                    qj[k] += lr * (-e * a - reg * c)
        self._emb = (P, Q, B)

    def bpr_embedding(self, g):
        if self._emb is None:
            self._train()
        P, Q, B = self._emb
        return {t: B[t] + sum(a * b for a, b in zip(P[g], Q[t])) for t in self.items}

    def scores(self, method, g):
        return getattr(self, method.replace("-", "_"))(g)

    def rank(self, method, g) -> list[str]:
        s = self.scores(method, g)
        return sorted((t for t in self.items if t not in self.G[g]), key=lambda t: (-s.get(t, 0.0), t))


def evaluate_split(train, test, seed=0, methods=METHODS) -> dict:
    m = Model(train, seed)
    want = defaultdict(set)
    for g, t in test:
        if g in m.G and t in m.T and t not in m.G[g]:
            want[g].add(t)
    res = {}
    for meth in methods:
        auc, p10, r20, mrr = [], [], [], []
        for g, hidden in sorted(want.items()):
            order = m.rank(meth, g)
            pos = [i for i, t in enumerate(order) if t in hidden]
            n_neg = len(order) - len(pos)
            auc.append(sum(n_neg - (i - k) for k, i in enumerate(pos)) / (len(pos) * n_neg))
            p10.append(sum(i < 10 for i in pos) / 10)
            r20.append(sum(i < 20 for i in pos) / len(pos))
            mrr.append(1 / (pos[0] + 1))
        mean = lambda x: round(sum(x) / len(x), 3)
        res[meth] = {"AUC": mean(auc), "P@10": mean(p10), "R@20": mean(r20), "MRR": mean(mrr)}
    return {"groups": len(want), "test_edges": sum(map(len, want.values())), "metrics": res}


def evaluate(cutoff="2025-01-01", seeds=(1, 2, 3)) -> dict:
    E = edges()
    runs = []
    for s in seeds:
        sh = E[:]
        random.Random(s).shuffle(sh)
        k = int(len(sh) * 0.2)
        runs.append(evaluate_split([e[:2] for e in sh[k:]], [e[:2] for e in sh[:k]], s))
    avg = {m: {k: round(sum(r["metrics"][m][k] for r in runs) / len(runs), 3) for k in runs[0]["metrics"][m]} for m in METHODS}
    temporal = evaluate_split([e[:2] for e in E if e[2] < cutoff], [e[:2] for e in E if e[2] >= cutoff], 1)
    return {"data": load("attack_subset.json")["source"], "edges": len(E), "random_split": {"seeds": list(seeds), "metrics": avg},
            "temporal_split": {"cutoff": cutoff, **temporal}}


def hunt_suggestions(observed: list[str], k=8, method="graph-conv") -> list[dict]:
    """Treat the campaign as a new group node and predict what it may do next."""
    a = load("attack_subset.json")
    m = Model([e[:2] for e in edges()] + [("_CAMPAIGN", t) for t in observed if t in a["techniques"]])
    s, out = m.scores(method, "_CAMPAIGN"), []
    for t in m.rank(method, "_CAMPAIGN")[:k]:
        support = sorted(((len(m.G[g] & set(observed)), a["groups"][g][0]) for g in m.T[t] if g != "_CAMPAIGN"), key=lambda x: (-x[0], x[1]))[:3]
        out.append({"technique": t, "name": a["techniques"][t][0], "tactics": a["techniques"][t][1], "score": round(s[t], 4),
                    "because": [f"{g} ({n} shared)" for n, g in support if n]})
    return out


def behavioural_neighbours(observed: list[str], k=5) -> list[dict]:
    """Real ATT&CK groups whose behaviour overlaps. Similar behaviour is NOT attribution."""
    a, G, T = load("attack_subset.json"), defaultdict(set), defaultdict(set)
    for g, t, _ in edges():
        G[g].add(t)
        T[t].add(g)
    idf = lambda t: math.log(len(G) / len(T[t])) if T.get(t) else 0.0
    obs = {t for t in observed if t in T}
    norm = lambda s: math.sqrt(sum(idf(t) ** 2 for t in s)) or 1
    rows = [{"group": g, "name": a["groups"][g][0], "score": round(sum(idf(t) ** 2 for t in obs & ts) / (norm(obs) * norm(ts)), 3),
             "shared": sorted(obs & ts)} for g, ts in G.items()]
    return sorted(rows, key=lambda r: -r["score"])[:k]
