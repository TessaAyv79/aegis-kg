"""Property graph with provenance. Pure Python, small on purpose.

Nodes are keyed by canonical value; edges are keyed by (subject, relation, object)
and carry a list of assertions. `to_cypher` exports the same graph to Neo4j.
"""
from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field

from . import AS_OF
from .confidence import belief
from .ontology import TAXONOMY, canonical, valid


class OntologyError(ValueError):
    pass


@dataclass
class Node:
    id: str
    type: str
    name: str = ""
    aliases: set = field(default_factory=set)
    props: dict = field(default_factory=dict)

    @property
    def label(self) -> str:
        if self.type == "file-hash":
            return self.id[:10] + "…"
        return f"{self.id} {self.name}" if self.name and self.name != self.id else self.id


@dataclass
class Edge:
    s: str
    r: str
    o: str
    assertions: list = field(default_factory=list)

    @property
    def key(self):
        return (self.s, self.r, self.o)


class KnowledgeGraph:
    def __init__(self, as_of=AS_OF):
        self.as_of = as_of
        self.nodes: dict[str, Node] = {}
        self.edges: dict[tuple, Edge] = {}
        self.out: dict[str, set] = defaultdict(set)
        self.inc: dict[str, set] = defaultdict(set)
        self._alias: dict[str, str] = {}
        self._cache: dict[tuple, dict] = {}
        self.duplicates_merged = 0

    # ------------------------------------------------------------- building
    def resolve(self, value: str) -> str:
        v = canonical(value)
        return v if v in self.nodes else self._alias.get(v.lower(), v)

    def add_node(self, value: str, type: str, name: str = "", aliases=(), **props) -> Node:
        nid = self.resolve(value)
        n = self.nodes.get(nid)
        if n is None:
            n = self.nodes[nid] = Node(nid, type, name)
        elif n.type != type:
            raise OntologyError(f"{nid} already exists as {n.type}, not {type}")
        n.name = n.name or name
        n.props.update(props)
        for a in {nid, *aliases}:
            self._alias[a.lower()] = nid
            if a != nid:
                n.aliases.add(a)
        return n

    def add_edge(self, s: str, r: str, o: str, assertion: dict) -> Edge:
        s, o = self.resolve(s), self.resolve(o)
        if s not in self.nodes or o not in self.nodes:
            raise OntologyError(f"unknown node in {s} {r} {o}")
        if not valid(self.nodes[s].type, r, self.nodes[o].type):
            raise OntologyError(f"{self.nodes[s].type} -{r}-> {self.nodes[o].type} is not allowed")
        missing = {"source", "reliability", "credibility", "ref"} - set(assertion)
        if missing:
            raise OntologyError(f"no provenance, missing {sorted(missing)}")
        key = (s, r, o)
        e = self.edges.get(key)
        if e is None:
            e = self.edges[key] = Edge(*key)
            self.out[s].add(key)
            self.inc[o].add(key)
        elif not any(a["ref"] == assertion["ref"] and bool(a.get("negated")) == bool(assertion.get("negated")) for a in e.assertions):
            self.duplicates_merged += 1
        else:
            return e
        e.assertions.append(assertion)
        self._cache.pop(key, None)
        return e

    # ------------------------------------------------------------- reading
    def belief(self, key: tuple, ignore_source: str | None = None) -> dict:
        if ignore_source is None and key in self._cache:
            return self._cache[key]
        e = self.edges[key]
        b = belief(e.assertions, e.r, self.nodes[e.o].type, self.as_of, ignore_source)
        if ignore_source is None:
            self._cache[key] = b
        return b

    def b(self, s, r, o, ignore_source=None) -> float:
        key = (self.resolve(s), r, self.resolve(o))
        return self.belief(key, ignore_source)["belief"] if key in self.edges else 0.0

    def objects(self, s, r=None, min_belief=0.0):
        return sorted(k[2] for k in self.out.get(self.resolve(s), ()) if (r is None or k[1] == r) and self.belief(k)["belief"] >= min_belief)

    def subjects(self, o, r=None, min_belief=0.0):
        return sorted(k[0] for k in self.inc.get(self.resolve(o), ()) if (r is None or k[1] == r) and self.belief(k)["belief"] >= min_belief)

    def of_type(self, *types):
        return [n for n in self.nodes.values() if n.type in types]

    def neighbours(self, nid: str, min_belief: float, skip_taxonomy=True):
        """Undirected step: yields (other, edge key, direction, belief)."""
        for keys, idx, d in ((self.out.get(nid, ()), 2, ">"), (self.inc.get(nid, ()), 0, "<")):
            for k in sorted(keys):
                if skip_taxonomy and k[1] in TAXONOMY:
                    continue
                b = self.belief(k)["belief"]
                if b >= min_belief:
                    yield k[idx], k, d, b

    def stats(self) -> dict:
        types = defaultdict(int)
        for n in self.nodes.values():
            types[n.type] += 1
        return {"nodes": len(self.nodes), "edges": len(self.edges),
                "assertions": sum(len(e.assertions) for e in self.edges.values()),
                "duplicates_merged": self.duplicates_merged, "types": dict(sorted(types.items()))}

    # ------------------------------------------------------------- export
    def to_json(self) -> dict:
        return {"as_of": self.as_of.isoformat(),
                "nodes": [{"id": n.id, "type": n.type, "name": n.name, "aliases": sorted(n.aliases), "props": n.props}
                          for n in self.nodes.values()],
                "edges": [{"s": e.s, "r": e.r, "o": e.o, **self.belief(e.key), "assertions": e.assertions}
                          for e in self.edges.values()]}

    def to_cypher(self) -> str:
        q = lambda v: json.dumps(v, ensure_ascii=False)
        lab = lambda t: "".join(p.title() for p in t.split("-"))
        out = ["// Load into an EMPTY Neo4j database", "CREATE CONSTRAINT cti_id IF NOT EXISTS FOR (n:Entity) REQUIRE n.id IS UNIQUE;"]
        for n in self.nodes.values():
            out.append(f"MERGE (n:Entity {{id:{q(n.id)}}}) SET n:{lab(n.type)}, n.name={q(n.name or n.id)};")
        for e in self.edges.values():
            b = self.belief(e.key)
            out.append(f"MATCH (a:Entity {{id:{q(e.s)}}}),(b:Entity {{id:{q(e.o)}}}) MERGE (a)-[r:{e.r.upper().replace('-', '_')}]->(b) "
                       f"SET r.belief={b['belief']}, r.sources={q(sorted({a['source'] for a in e.assertions}))};")
        return "\n".join(out) + "\n"
