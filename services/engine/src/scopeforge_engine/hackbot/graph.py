"""Attack-surface graph: typed nodes/edges + A* attack-path search.

Deterministic node ids (hash of type+key) make ingestion idempotent:
re-observing the same asset merges attributes instead of duplicating nodes.
"""
from __future__ import annotations

import hashlib
import heapq
import math
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

NODE_TYPES = {
    "host", "service", "endpoint", "parameter", "technology",
    "identity", "auth_boundary", "data_store", "secret_hint",
    "file_sink", "redirector", "finding",
}
GOAL_TYPES = {"data_store", "auth_boundary", "secret_hint"}


def _node_id(ntype: str, key: str) -> str:
    return hashlib.sha256(f"{ntype}:{key}".encode()).hexdigest()[:16]


@dataclass
class Node:
    id: str
    type: str
    key: str
    attrs: Dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.5

    def to_dict(self) -> Dict[str, Any]:
        return {"id": self.id, "type": self.type, "key": self.key,
                "attrs": self.attrs, "confidence": self.confidence}


@dataclass
class Edge:
    src: str
    dst: str
    kind: str
    prob: float = 0.5  # planner's belief this link is exploitable/real

    @property
    def cost(self) -> float:
        p = min(max(self.prob, 0.01), 0.99)
        return -math.log(p)


class AttackGraph:
    def __init__(self) -> None:
        self.nodes: Dict[str, Node] = {}
        self._adj: Dict[str, List[Edge]] = {}
        self._radj: Dict[str, List[Edge]] = {}

    # -- mutation -------------------------------------------------------
    def add_node(self, ntype: str, key: str, attrs: Optional[Dict[str, Any]] = None,
                 confidence: float = 0.8) -> Node:
        if ntype not in NODE_TYPES:
            ntype = "finding"
        nid = _node_id(ntype, key.lower().strip())
        node = self.nodes.get(nid)
        if node is None:
            node = Node(id=nid, type=ntype, key=key.strip(),
                        attrs=dict(attrs or {}), confidence=confidence)
            self.nodes[nid] = node
        else:
            node.attrs.update(attrs or {})
            node.confidence = max(node.confidence, confidence)
        return node

    def add_edge(self, src: Node, dst: Node, kind: str, prob: float = 0.5) -> Edge:
        e = Edge(src=src.id, dst=dst.id, kind=kind, prob=prob)
        for lst, other in ((self._adj.setdefault(src.id, []), dst.id),
                           (self._radj.setdefault(dst.id, []), src.id)):
            if not any(x.dst == other and x.src == src.id and x.kind == kind for x in lst):
                lst.append(e)
        return e

    def link(self, a_type: str, a_key: str, b_type: str, b_key: str, kind: str,
             prob: float = 0.5, a_attrs=None, b_attrs=None) -> Tuple[Node, Node]:
        a = self.add_node(a_type, a_key, a_attrs)
        b = self.add_node(b_type, b_key, b_attrs)
        self.add_edge(a, b, kind, prob)
        return a, b

    # -- queries --------------------------------------------------------
    def get(self, ntype: str, key: str) -> Optional[Node]:
        return self.nodes.get(_node_id(ntype, key.lower().strip()))

    def by_type(self, ntype: str) -> List[Node]:
        return [n for n in self.nodes.values() if n.type == ntype]

    def neighbors(self, node: Node, reverse: bool = False) -> List[Tuple[Edge, Node]]:
        edges = (self._radj if reverse else self._adj).get(node.id, [])
        out = []
        for e in edges:
            other = self.nodes[e.src if reverse else e.dst]
            out.append((e, other))
        return out

    def reachable(self, start: Node, max_depth: int = 6) -> Set[str]:
        seen = {start.id}
        frontier = {start.id}
        for _ in range(max_depth):
            nxt = set()
            for nid in frontier:
                for e in self._adj.get(nid, []):
                    if e.dst not in seen:
                        seen.add(e.dst)
                        nxt.add(e.dst)
            frontier = nxt
            if not frontier:
                break
        return seen

    # -- attack-path search (A* with exact heuristic) -------------------
    def attack_paths(self, goal_types: Optional[Set[str]] = None,
                     limit: int = 5, max_hops: int = 6) -> List[Dict[str, Any]]:
        """Cheapest paths from any entry node to goal nodes.

        Cost model: -ln(prob) per edge, so maximizing path probability and
        minimizing cost coincide (log-likelihood). Heuristic = exact reverse
        Dijkstra distance to the nearest goal (admissible + consistent),
        which makes A* optimal here.
        """
        goals = goal_types or GOAL_TYPES
        goal_ids = {n.id for n in self.nodes.values() if n.type in goals}
        if not goal_ids:
            return []
        # Reverse Dijkstra: dist-to-goal for every node.
        dist_goal: Dict[str, float] = {g: 0.0 for g in goal_ids}
        pq = [(0.0, g) for g in goal_ids]
        heapq.heapify(pq)
        while pq:
            d, u = heapq.heappop(pq)
            if d > dist_goal.get(u, math.inf):
                continue
            for e in self._radj.get(u, []):
                nd = d + e.cost
                if nd < dist_goal.get(e.src, math.inf):
                    dist_goal[e.src] = nd
                    heapq.heappush(pq, (nd, e.src))

        results: List[Dict[str, Any]] = []
        seen_paths: Set[Tuple[str, ...]] = set()
        starts = [n for n in self.nodes.values()
                  if self._adj.get(n.id) and n.type not in goals]
        for s in starts:
            path = self._astar(s.id, goal_ids, dist_goal, max_hops)
            if not path:
                continue
            key = tuple(path)
            if key in seen_paths:
                continue
            seen_paths.add(key)
            prob = 1.0
            steps = []
            for a, b in zip(path, path[1:]):
                e = next(x for x in self._adj[a] if x.dst == b)
                prob *= e.prob
                steps.append({"from": self.nodes[a].key, "to": self.nodes[b].key,
                              "via": e.kind, "prob": e.prob})
            results.append({
                "path": [self.nodes[n].key for n in path],
                "types": [self.nodes[n].type for n in path],
                "probability": round(prob, 4),
                "steps": steps,
            })
        results.sort(key=lambda r: -r["probability"])
        return results[:limit]

    def _astar(self, start: str, goal_ids: Set[str],
               dist_goal: Dict[str, float], max_hops: int) -> List[str]:
        if start not in dist_goal:
            return []
        def h(n: str) -> float:
            return dist_goal.get(n, math.inf)
        open_pq = [(h(start), 0.0, start, [start])]
        best: Dict[str, float] = {start: 0.0}
        while open_pq:
            _, g, u, path = heapq.heappop(open_pq)
            if u in goal_ids:
                return path
            if g > best.get(u, math.inf) or len(path) > max_hops:
                continue
            for e in self._adj.get(u, []):
                if e.dst in path:  # no cycles
                    continue
                ng = g + e.cost
                if ng < best.get(e.dst, math.inf):
                    best[e.dst] = ng
                    heapq.heappush(open_pq, (ng + h(e.dst), ng, e.dst, path + [e.dst]))
        return []

    # -- serialization ----------------------------------------------------
    def to_dict(self) -> Dict[str, Any]:
        edges = [e for lst in self._adj.values() for e in lst]
        return {"nodes": [n.to_dict() for n in self.nodes.values()],
                "edges": [{"src": e.src, "dst": e.dst, "kind": e.kind, "prob": e.prob}
                          for e in edges]}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AttackGraph":
        g = cls()
        for nd in data.get("nodes", []):
            g.nodes[nd["id"]] = Node(id=nd["id"], type=nd["type"], key=nd["key"],
                                     attrs=dict(nd.get("attrs") or {}),
                                     confidence=float(nd.get("confidence", 0.5)))
        for ed in data.get("edges", []):
            if ed["src"] in g.nodes and ed["dst"] in g.nodes:
                g.add_edge(g.nodes[ed["src"]], g.nodes[ed["dst"]],
                           ed["kind"], float(ed.get("prob", 0.5)))
        return g
