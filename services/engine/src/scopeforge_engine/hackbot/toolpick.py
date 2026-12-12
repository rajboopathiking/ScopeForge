"""Tool capability registry + picker.

Each ScopeForge tool declares what it consumes/produces, its egress class and
target footprint. The picker ranks tools for a hypothesis by output match,
uncovered-dimension value, cost, and footprint (profile-dependent).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class ToolCap:
    name: str                 # real ScopeForge tool name
    produces: tuple           # observation kinds this tool can yield
    egress: str               # none | passive | active
    footprint: str            # low | medium | high (target-side noise)
    cost_s: float = 5.0       # expected wall-clock seconds
    needs_live: bool = False  # only meaningful in live mode


# Mirrors ScopeForge's real tool surface (sec_tools/*).
REGISTRY: List[ToolCap] = [
    ToolCap("map_attack_surface", ("endpoint_observed", "technology_detected"), "none", "low", 8),
    ToolCap("parse_security_artifact", ("endpoint_observed", "finding_signal"), "none", "low", 2),
    ToolCap("trace_code_symbols", ("endpoint_observed",), "none", "low", 6),
    ToolCap("sast_code_audit", ("finding_signal", "endpoint_observed"), "none", "low", 30),
    ToolCap("cve_advisory_search", ("finding_signal",), "passive", "low", 4),
    ToolCap("google_web_search", ("technology_detected",), "passive", "low", 4),
    ToolCap("diff_security_evidence", ("response_diff",), "none", "low", 1),
    ToolCap("verify_finding_proof", ("finding_verdict",), "none", "low", 1),
    ToolCap("evidence_recorder", ("finding_signal",), "none", "low", 1),
    ToolCap("recon_port_scan", ("service_observed", "technology_detected"), "active", "medium", 45, True),
    ToolCap("web_surface_probe", ("service_observed", "endpoint_observed", "response_diff"), "active", "medium", 20, True),
    ToolCap("capture_screenshot", ("finding_signal",), "active", "medium", 15, True),
    ToolCap("falsifiable_poc_runner", ("response_diff", "finding_verdict"), "active", "low", 10, True),
    ToolCap("bash_security_exec", ("service_observed",), "active", "high", 30, True),
]

# footprint -> target-noise penalty weight (stealth profiles pay ~3x)
_FOOTPRINT = {"low": 0.05, "medium": 0.5, "high": 1.5}
_EGRESS = {"none": 0.0, "passive": 0.1, "active": 0.6}


def ranked_tools(needed_outputs: List[str], profile: Dict[str, Any],
                 allow_active: bool) -> List[Dict[str, Any]]:
    """Rank registered tools for producing `needed_outputs` under a profile."""
    stealth = float(profile.get("stealth_weight", 1.0))
    scored = []
    for cap in REGISTRY:
        if cap.egress == "active" and not allow_active:
            continue
        if cap.needs_live and not allow_active:
            continue
        match = sum(1 for o in needed_outputs if o in cap.produces)
        if match == 0:
            continue
        quality = match * 3.0
        quality -= cap.cost_s * 0.01
        quality -= _FOOTPRINT.get(cap.footprint, 0.5) * stealth
        quality -= _EGRESS.get(cap.egress, 0.5) * (0.5 + stealth * 0.5)
        scored.append((quality, cap))
    scored.sort(key=lambda x: -x[0])
    return [{"tool": c.name, "egress": c.egress, "footprint": c.footprint,
             "cost_s": c.cost_s, "score": round(q, 3),
             "produces": list(c.produces)} for q, c in scored]
