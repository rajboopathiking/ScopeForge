"""Observation-driven scenario planner.

No static checklist: hypotheses are GENERATED from observed facts (graph
patterns), scored by expected information gain, updated Bayesian-style from
test outcomes, and pruned when evidence kills them. Chained scenarios come
from attack paths over the graph, not from a fixed playbook order.
"""
from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .graph import AttackGraph

# Test characteristics per hypothesis kind: (sensitivity, specificity)
_LR = {
    "bola": (0.92, 0.95), "ssrf": (0.85, 0.97), "auth_missing": (0.9, 0.9),
    "upload": (0.8, 0.9), "open_redirect": (0.95, 0.98), "injection": (0.8, 0.92),
    "cve_reachability": (0.75, 0.85), "takeover": (0.9, 0.97),
    "chained_path": (0.85, 0.95), "default": (0.85, 0.92),
}
_OBJECT_ID_HINTS = ("id", "uuid", "account", "user", "order", "tenant", "org", "document", "file")
_URL_PARAM_HINTS = ("url", "uri", "callback", "webhook", "redirect", "next", "return", "target", "host", "endpoint", "fetch", "proxy")


@dataclass
class Hypothesis:
    id: str
    kind: str
    target: str                       # graph node key
    target_type: str
    scenario: List[Dict[str, Any]]     # ordered steps: tool, args, expected, falsifies
    prior: float
    posterior: float
    needs_outputs: List[str] = field(default_factory=list)
    dimension: str = "authz"
    evidence_refs: List[str] = field(default_factory=list)
    status: str = "open"               # open | lead | ruled_out | confirmed

    def to_dict(self) -> Dict[str, Any]:
        return {"id": self.id, "kind": self.kind, "target": self.target,
                "target_type": self.target_type, "prior": round(self.prior, 3),
                "posterior": round(self.posterior, 3), "status": self.status,
                "dimension": self.dimension, "scenario": self.scenario,
                "needs_outputs": self.needs_outputs}


def _hid(kind: str, target: str) -> str:
    return "H-" + hashlib.sha256(f"{kind}:{target}".encode()).hexdigest()[:10]


def _entropy(p: float) -> float:
    p = min(max(p, 1e-9), 1 - 1e-9)
    return -(p * math.log2(p) + (1 - p) * math.log2(1 - p))


def information_gain(posterior: float, sens: float, spec: float) -> float:
    """Expected entropy reduction from one falsifiable test."""
    p_pos_if_true, p_pos_if_false = sens, 1 - spec
    p_pos = posterior * p_pos_if_true + (1 - posterior) * p_pos_if_false
    def post_after(pos: bool) -> float:
        num = posterior * (p_pos_if_true if pos else 1 - p_pos_if_true)
        den = num + (1 - posterior) * (p_pos_if_false if pos else spec)
        return num / den if den else posterior
    exp_post_ent = p_pos * _entropy(post_after(True)) + (1 - p_pos) * _entropy(post_after(False))
    return max(0.0, _entropy(posterior) - exp_post_ent)


def bayes_update(prior: float, kind: str, signal: str) -> float:
    sens, spec = _LR.get(kind, _LR["default"])
    lr = (sens / (1 - spec)) if signal == "positive" else ((1 - sens) / spec)
    odds = (prior / max(1e-9, 1 - prior)) * lr
    return odds / (1 + odds)


class Planner:
    """Generates hypotheses from graph patterns; owns posterior bookkeeping."""

    def __init__(self, graph: AttackGraph) -> None:
        self.graph = graph
        self.hypotheses: Dict[str, Hypothesis] = {}

    # -- generation -----------------------------------------------------
    def _add(self, hyp: Hypothesis) -> Hypothesis:
        existing = self.hypotheses.get(hyp.id)
        if existing is None:
            self.hypotheses[hyp.id] = hyp
            return hyp
        existing.scenario = hyp.scenario
        return existing

    def generate(self) -> List[Hypothesis]:
        g = self.graph
        new: List[Hypothesis] = []

        endpoints = g.by_type("endpoint")
        auth_nodes = g.by_type("auth_boundary")

        for ep in endpoints:
            a = ep.attrs
            params = [str(p).lower() for p in a.get("params", [])]
            has_obj_id = bool(a.get("has_object_id")) or any(
                p.rstrip("s") in _OBJECT_ID_HINTS or p.endswith("id") for p in params)
            accepts_url = bool(a.get("accepts_url")) or any(
                any(h in p for h in _URL_PARAM_HINTS) for p in params)
            is_upload = bool(a.get("file_upload")) or "upload" in ep.key.lower() or "multipart" in str(a.get("content_type", "")).lower()
            is_redirect = bool(a.get("redirect_param")) or any(
                p in ("next", "redirect", "return", "callback", "continue") for p in params)
            injectable = [p for p in params if p in
                          ("q", "query", "search", "keyword", "name", "comment", "input", "filter", "sort")]

            if has_obj_id and auth_nodes:
                new.append(self._add(Hypothesis(
                    id=_hid("bola", ep.key), kind="bola", target=ep.key, target_type="endpoint",
                    prior=0.45, posterior=0.45, dimension="authz",
                    needs_outputs=["response_diff", "finding_verdict"],
                    scenario=[
                        {"tool": "falsifiable_poc_runner", "action": "baseline actor-a reads own object",
                         "expected": "200 with actor-a data", "falsifies_if": "baseline fails"},
                        {"tool": "falsifiable_poc_runner", "action": "variant: actor-a requests actor-b object id, one variable changed",
                         "expected": "403/404 (healthy) or actor-b data (vulnerable)", "falsifies_if": "variant denied"},
                        {"tool": "verify_finding_proof", "action": "gate promotion on immutable evidence",
                         "expected": "validated finding only with diff", "falsifies_if": "no diff artifact"},
                    ])))
            if accepts_url:
                new.append(self._add(Hypothesis(
                    id=_hid("ssrf", ep.key), kind="ssrf", target=ep.key, target_type="endpoint",
                    prior=0.4, posterior=0.4, dimension="ssrf_surface",
                    needs_outputs=["response_diff"],
                    scenario=[
                        {"tool": "falsifiable_poc_runner", "action": "baseline URL param -> known-good lab URL",
                         "expected": "server fetches lab URL", "falsifies_if": "no fetch observed"},
                        {"tool": "falsifiable_poc_runner", "action": "variant: internal/metadata address (only if engagement authorizes lab range)",
                         "expected": "blocked by egress policy (healthy) or internal response (vulnerable)", "falsifies_if": "egress denies"},
                    ])))
            if is_upload:
                new.append(self._add(Hypothesis(
                    id=_hid("upload", ep.key), kind="upload", target=ep.key, target_type="endpoint",
                    prior=0.35, posterior=0.35, dimension="file_handling",
                    needs_outputs=["response_diff", "finding_signal"],
                    scenario=[
                        {"tool": "web_surface_probe", "action": "enumerate accepted types/size/auth limits (live only)",
                         "expected": "validation behavior mapped", "falsifies_if": "endpoint absent"},
                        {"tool": "falsifiable_poc_runner", "action": "variant filename/content-type, one variable at a time (lab only)",
                         "expected": "stored/served safely or unsafe handling", "falsifies_if": "rejected consistently"},
                    ])))
            if is_redirect and not accepts_url:
                new.append(self._add(Hypothesis(
                    id=_hid("open_redirect", ep.key), kind="open_redirect", target=ep.key, target_type="endpoint",
                    prior=0.5, posterior=0.5, dimension="input_validation",
                    needs_outputs=["response_diff"],
                    scenario=[{"tool": "falsifiable_poc_runner", "action": "variant redirect target -> external lab host",
                               "expected": "relative/same-origin redirect only", "falsifies_if": "external Location honored"}])))
            for p in injectable:
                new.append(self._add(Hypothesis(
                    id=_hid("injection", f"{ep.key}#{p}"), kind="injection",
                    target=f"{ep.key}#{p}", target_type="parameter",
                    prior=0.3, posterior=0.3, dimension="input_validation",
                    needs_outputs=["response_diff"],
                    scenario=[{"tool": "falsifiable_poc_runner", "action": "baseline vs one-char-class variant on this param only",
                               "expected": "parameterised handling", "falsifies_if": "no differential signal"}])))

        # Auth inconsistency anomaly: endpoint without auth hint among authed siblings.
        authed = [e for e in endpoints if e.attrs.get("auth_required")]
        open_eps = [e for e in endpoints if e.attrs.get("auth_required") is False]
        if authed and open_eps:
            for ep in open_eps:
                new.append(self._add(Hypothesis(
                    id=_hid("auth_missing", ep.key), kind="auth_missing", target=ep.key,
                    target_type="endpoint", prior=0.55, posterior=0.55, dimension="authn",
                    needs_outputs=["response_diff"],
                    scenario=[{"tool": "falsifiable_poc_runner", "action": "unauthenticated baseline request",
                               "expected": "401/403 (healthy) or data returned", "falsifies_if": "properly challenged"}])))

        # Takeover: host node flagged dangling_cname.
        for h in g.by_type("host"):
            if h.attrs.get("dangling_cname"):
                new.append(self._add(Hypothesis(
                    id=_hid("takeover", h.key), kind="takeover", target=h.key, target_type="host",
                    prior=0.6, posterior=0.6, dimension="discovery",
                    needs_outputs=["finding_signal"],
                    scenario=[{"tool": "cve_advisory_search", "action": "confirm claimability of CNAME target (passive)",
                               "expected": "unclaimed resource", "falsifies_if": "target resolves to owned service"}])))

        # CVE reachability: technology+version present.
        for t in g.by_type("technology"):
            if t.attrs.get("version"):
                new.append(self._add(Hypothesis(
                    id=_hid("cve_reachability", t.key), kind="cve_reachability", target=t.key,
                    target_type="technology", prior=0.35, posterior=0.35, dimension="fingerprint",
                    needs_outputs=["finding_signal"],
                    scenario=[{"tool": "cve_advisory_search", "action": "match version against advisories, check feature enabled/reachable",
                               "expected": "reachable vulnerable feature or ruled out", "falsifies_if": "version patched/not enabled"}])))

        # Chained scenarios from attack paths (composition, not checklist).
        for i, path in enumerate(g.attack_paths(limit=3)):
            if len(path["path"]) < 3:
                continue
            goal = path["path"][-1]
            new.append(self._add(Hypothesis(
                id=_hid("chained_path", goal), kind="chained_path", target=goal,
                target_type="data_store" if "store" in str(path["types"][-1]) else path["types"][-1],
                prior=min(0.7, path["probability"]), posterior=min(0.7, path["probability"]),
                dimension="data_access", needs_outputs=["response_diff", "finding_verdict"],
                scenario=[{"tool": "falsifiable_poc_runner", "action": f"walk chain: {' -> '.join(path['path'][:4])}",
                           "expected": "each hop's precondition holds", "falsifies_if": "any hop denied"},
                          {"tool": "verify_finding_proof", "action": "promote only with per-hop evidence",
                           "expected": "validated chain", "falsifies_if": "missing hop evidence"}])))
        return new

    # -- scoring / frontier ---------------------------------------------
    def score(self, hyp: Hypothesis) -> float:
        sens, spec = _LR.get(hyp.kind, _LR["default"])
        ig = information_gain(hyp.posterior, sens, spec)
        # UCB-style exploration bonus for under-tested hypotheses.
        bonus = 0.05 if hyp.status == "open" and not hyp.evidence_refs else 0.0
        return round(hyp.posterior * (0.5 + ig) + bonus, 4)

    def frontier(self, limit: int = 20) -> List[Hypothesis]:
        live = [h for h in self.hypotheses.values() if h.status in ("open", "lead")]
        live.sort(key=lambda h: -self.score(h))
        return live[:limit]

    # -- evidence update --------------------------------------------------
    def apply_signal(self, hyp_id: str, signal: str, evidence_ref: str = "") -> Optional[Hypothesis]:
        hyp = self.hypotheses.get(hyp_id)
        if hyp is None or signal not in ("positive", "negative", "inconclusive"):
            return None
        if evidence_ref:
            hyp.evidence_refs.append(evidence_ref)
        if signal != "inconclusive":
            hyp.posterior = bayes_update(hyp.posterior, hyp.kind, signal)
        if hyp.posterior >= 0.8:
            hyp.status = "lead"
        elif hyp.posterior < 0.02:
            hyp.status = "ruled_out"
        return hyp

    def to_dict(self) -> Dict[str, Any]:
        return {"hypotheses": [{**h.to_dict(), "evidence_refs": h.evidence_refs,
                                 "status": h.status} for h in self.hypotheses.values()]}

    @classmethod
    def from_dict(cls, graph: AttackGraph, data: Dict[str, Any]) -> "Planner":
        p = cls(graph)
        for hd in data.get("hypotheses", []):
            hyp = Hypothesis(id=hd["id"], kind=hd["kind"], target=hd["target"],
                             target_type=hd["target_type"], scenario=hd.get("scenario", []),
                             prior=hd.get("prior", 0.3), posterior=hd.get("posterior", 0.3),
                             needs_outputs=hd.get("needs_outputs", []),
                             dimension=hd.get("dimension", "authz"),
                             evidence_refs=hd.get("evidence_refs", []),
                             status=hd.get("status", "open"))
            p.hypotheses[hyp.id] = hyp
        return p
