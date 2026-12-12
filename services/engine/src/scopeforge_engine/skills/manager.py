"""SkillManager for discovery, activation, and prompt augmentation."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, List, Optional
from ..store import resolve_home
from .models import Skill


DEFAULT_SKILLS = [
    {
        "name": "subdomain-recon",
        "description": "Passive OSINT and Certificate Transparency reconnaissance for authorized asset discovery.",
        "triggers": ["subdomain", "dns", "crt.sh", "ct logs", "asset discovery", "recon"],
        "instructions": (
            "### Subdomain & Asset Discovery Methodology\n\n"
            "1. **Passive First**: Query Certificate Transparency logs (crt.sh) and public DNS records before active probing.\n"
            "2. **Boundary Validation**: Check every discovered hostname against the ScopeGate authorized target list.\n"
            "3. **CNAME Mapping**: Check for dangling DNS records (e.g. GitHub Pages, S3, Heroku) pointing to unallocated resources (Subdomain Takeover risk).\n"
            "4. **Telemetry Preservation**: Save discovered domain lists into `.scopeforge/evidence/`."
        ),
    },
    {
        "name": "api-idor-audit",
        "description": "Techniques for detecting Broken Object Level Authorization (BOLA/IDOR) in REST and GraphQL APIs.",
        "triggers": ["idor", "bola", "api", "graphql", "authorization bypass", "object level"],
        "instructions": (
            "### API BOLA / IDOR Testing Playbook\n\n"
            "1. **Endpoint Identification**: Locate endpoints featuring resource identifiers (e.g. `/api/v1/orders/{order_id}`).\n"
            "2. **Differential Testing**: Submit request with User A's auth token requesting User B's resource ID.\n"
            "3. **Falsifiable Assertion**: Baseline (User A accesses Resource A -> 200 OK). Test (User A accesses Resource B -> Expected 403 Forbidden).\n"
            "4. **Defensive Verification**: Confirm if tenant isolation is enforced at the database query layer."
        ),
    },
    {
        "name": "cve-triage",
        "description": "Systematic CVE vulnerability severity validation and CVSS v3.1 scoring.",
        "triggers": ["cve", "cvss", "triage", "severity", "exploit-db", "nvd"],
        "instructions": (
            "### CVE Triage & False-Positive Elimination\n\n"
            "1. **Version Verification**: Confirm exact installed version and whether the vulnerable module/feature is actually compiled or enabled.\n"
            "2. **Reachability Analysis**: Determine if the vulnerable code path can be triggered from an untrusted network input.\n"
            "3. **CVSS v3.1 Metrics**: Calculate Vector String (Attack Vector, Complexity, Privileges Required, User Interaction, Scope, Confidentiality, Integrity, Availability).\n"
            "4. **Remediation**: Prioritize official vendor patches over workarounds."
        ),
    },
    {
        "name": "reverse-proxy-bypass",
        "description": "Auditing HTTP reverse proxy header rewrites, hop-by-hop headers, and path normalizations.",
        "triggers": ["proxy", "hop-by-hop", "x-forwarded", "waf bypass", "path traversal", "nginx"],
        "instructions": (
            "### Reverse Proxy & Gateway Audit Playbook\n\n"
            "1. **Header Normalization**: Test header casing and duplicate header behavior (e.g. `Transfer-Encoding`, `Host`).\n"
            "2. **Hop-by-Hop Headers**: Check if `Connection: close, X-Forwarded-For` strips downstream authentication headers.\n"
            "3. **Path Traversal Deltas**: Compare origin behavior for URI encoded sequences (`%2e%2e%2f`, `..;/`).\n"
            "4. **ScopeGate Check**: Verify origin target remains within authorized engagement boundaries."
        ),
    },
    {
        "name": "autonomous-hackbot",
        "description": "Observation-driven autonomous attack planning over an attack-surface graph with Bayesian hypothesis tracking, coverage accounting, and parallel tool execution (authorized targets only).",
        "triggers": ["hackbot", "autonomous", "attack planning", "attack path", "chaining", "recon coverage", "overlooked findings", "hunt"],
        "instructions": (
            "### Autonomous Hackbot Doctrine (engine: scopeforge_engine.hackbot)\n\n"
            "Not a checklist: behavior is driven by the attack-surface graph, coverage ledger, "
            "Bayesian hypotheses generated from observed patterns, and a health-aware parallel scheduler.\n\n"
            "1. **Observe passive-first**: ingest parse_security_artifact/map_attack_surface/SAST output via "
            "`hackbot_ingest_tool_result`, or explicit observations via `hackbot_ingest_plan`, before any active probe.\n"
            "2. **Orient**: hypotheses are generated from graph patterns (object-id + auth boundary => BOLA scenario; "
            "authed siblings beside an open endpoint => auth anomaly); chained scenarios come from A* attack paths.\n"
            "3. **Decide**: act on the ranked frontier (information gain x posterior / cost); the tool picker prefers "
            "low-footprint tools under the stealth profile.\n"
            "4. **Act parallel**: independent actions run concurrently under per-host rate caps, AIMD concurrency, "
            "circuit breakers, and jitter. Halt hosts that block/challenge.\n"
            "5. **Learn**: close every test with `hackbot_apply_result` (positive/negative/inconclusive + evidence ref). "
            "Promote only via verify_finding_proof/ProofGate. Coverage gaps are recon debt — never skip silently.\n\n"
            "Authorized scope only; empty scope = no live tests. Low noise = fewer, slower, justified requests; "
            "never delete/alter target logs or state, never persist. MCP: enable server `hackbot` "
            "(`scopeforge-hackbot-mcp`) for the same engine in any MCP client."
        ),
    },
]


class SkillManager:
    """Manages skill discovery, loading, and automatic prompt injection."""

    def __init__(self, skills_dir: Optional[Path] = None):
        self.skills_dir = skills_dir or (resolve_home() / "skills")
        self.skills_dir.mkdir(parents=True, exist_ok=True)
        self.skills: Dict[str, Skill] = {}
        self.active_skills: set[str] = set()

        self._seed_defaults()
        self._load_all()

    def _seed_defaults(self):
        """Seed default cybersecurity skills if directory is empty."""
        for d in DEFAULT_SKILLS:
            skill_folder = self.skills_dir / d["name"]
            skill_file = skill_folder / "SKILL.md"
            if not skill_file.exists():
                skill_folder.mkdir(parents=True, exist_ok=True)
                skill = Skill(
                    name=d["name"],
                    description=d["description"],
                    triggers=d["triggers"],
                    instructions=d["instructions"],
                    path=str(skill_file),
                )
                skill_file.write_text(skill.to_markdown(), encoding="utf-8")

    def _load_all(self):
        """Scan skills directories (.scopeforge/skills, root skills/, and ~/.scopeforge/skills) and load all valid SKILL.md files."""
        self.skills.clear()
        search_dirs = [
            self.skills_dir,
            Path("skills"),
        ]
        if not os.environ.get("SCOPEFORGE_HOME"):
            search_dirs.append(Path.home() / ".scopeforge" / "skills")
        for s_dir in search_dirs:
            try:
                if s_dir.exists():
                    for p in s_dir.glob("*/SKILL.md"):
                        skill = Skill.from_skill_file(p)
                        if skill and skill.name not in self.skills:
                            self.skills[skill.name] = skill
            except OSError:
                continue

    def list_skills(self) -> List[Skill]:
        """Return all discovered skills."""
        return list(self.skills.values())

    def reload(self) -> Dict[str, int]:
        """Rescan disk (future skill/MCP additions apply without restart)."""
        try:
            self._prompt_cache = {}
        except Exception:
            pass
        before = set(self.skills)
        self._load_all()
        # Drop activations for deleted skills (stale state never persists)
        self.active_skills = {n for n in self.active_skills if n in self.skills}
        after = set(self.skills)
        return {"loaded": len(after), "added": len(after - before), "removed": len(before - after)}

    def get_skill(self, name: str) -> Optional[Skill]:
        """Get skill by name."""
        return self.skills.get(name)

    def activate_skill(self, name: str) -> bool:
        """Explicitly activate a skill for subsequent agent turns."""
        if name in self.skills:
            self.active_skills.add(name)
            return True
        return False

    def deactivate_skill(self, name: str) -> bool:
        if name in self.active_skills:
            self.active_skills.remove(name)
            return True
        return False

    def auto_match_skills(self, query: str) -> List[Skill]:
        """Automatically match skills against user query terms, ranked by relevance."""
        q_lower = query.lower()
        scored: List[tuple[int, Skill]] = []
        for s in self.skills.values():
            # disable-model-invocation: only explicit operator activation counts.
            if getattr(s, "disable_model_invocation", False) and s.name not in self.active_skills:
                continue
            score = 0
            if s.name.lower() in q_lower:
                score += 10
            for t in s.triggers:
                t_low = t.lower()
                if t_low in q_lower:
                    score += 3 if len(t_low) > 3 else 1
            if s.name in self.active_skills:
                score += 5
            if score > 0:
                scored.append((score, s))
        scored.sort(key=lambda x: x[0], reverse=True)
        return [s for _, s in scored[:3]]

    def matched_skills(self, query: str) -> List[Skill]:
        """Skills that would be injected for this query (auto-match + active)."""
        matched = self.auto_match_skills(query) if query else []
        for name in self.active_skills:
            s = self.skills.get(name)
            if s is not None and s not in matched:
                matched.append(s)
        return matched

    @staticmethod
    def allowed_tool_union(skills: List[Skill]) -> Optional[set]:
        """Union of allowed_tools across restricted skills; None = unrestricted."""
        union: set = set()
        restricted = False
        for s in skills:
            tools = getattr(s, "allowed_tools", []) or []
            if tools:
                restricted = True
                union.update(tools)
        return union if restricted else None

    def install_skill_from_repo(self, repo_url: str) -> tuple[bool, str, List[str]]:
        """Clone a git repository and install all skills found within it into ScopeForge."""
        import shutil
        import subprocess
        import tempfile

        repo_url = repo_url.strip()
        if not repo_url:
            return False, "Repository URL cannot be empty.", []

        temp_dir = Path(tempfile.mkdtemp(prefix="scopeforge_skill_"))
        try:
            res = subprocess.run(
                ["git", "clone", "--depth", "1", repo_url, str(temp_dir)],
                capture_output=True,
                text=True,
                timeout=60,
            )
            if res.returncode != 0:
                return False, f"git clone failed: {res.stderr.strip() or res.stdout.strip()}", []

            installed: List[str] = []
            candidates: List[Path] = []
            if (temp_dir / "skills").exists() and (temp_dir / "skills").is_dir():
                candidates.extend((temp_dir / "skills").glob("*"))
            else:
                candidates.extend(temp_dir.glob("*"))

            target_dirs = [self.skills_dir]
            if not os.environ.get("SCOPEFORGE_HOME"):
                target_dirs.append(Path.home() / ".scopeforge" / "skills")
            for cand in candidates:
                if cand.is_dir() and (cand / "SKILL.md").exists():
                    s_name = cand.name
                    for t_dir in target_dirs:
                        try:
                            t_dir.mkdir(parents=True, exist_ok=True)
                            dest = t_dir / s_name
                            if dest.exists():
                                shutil.rmtree(dest)
                            shutil.copytree(cand, dest)
                        except OSError:
                            continue
                    installed.append(s_name)

            if not installed and (temp_dir / "SKILL.md").exists():
                s_name = repo_url.rstrip("/").split("/")[-1].replace(".git", "")
                for t_dir in target_dirs:
                    try:
                        dest = t_dir / s_name
                        dest.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(temp_dir / "SKILL.md", dest / "SKILL.md")
                    except OSError:
                        continue
                installed.append(s_name)

            self._load_all()
            if installed:
                return True, f"Successfully installed {len(installed)} skills: {', '.join(installed)}", installed
            return False, "No valid SKILL.md skills found in the repository.", []
        except Exception as e:
            return False, f"Failed to install skill: {e}", []
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def get_prompt_instructions(self, query: str = "") -> str:
        """Generate formatted skill instructions to augment the LLM system prompt (cached per query+state)."""
        _cache_key = (query or "", frozenset(self.active_skills), tuple(sorted(self.skills.keys())))
        _cache = getattr(self, "_prompt_cache", None)
        if _cache is None:
            _cache = {}
            self._prompt_cache = _cache
        if _cache_key in _cache:
            return _cache[_cache_key]
        matched = self.auto_match_skills(query) if query else [self.skills[k] for k in self.active_skills if k in self.skills]
        if not matched:
            return ""

        blocks = []
        for s in matched:
            if getattr(s, "context_isolation", "") == "fork":
                blocks.append(
                    f"#### Isolated Skill Available: [{s.name}]\n{s.description}\n"
                    f"Run it in isolation via run_isolated_skill(skill_name=\"{s.name}\", task=\"...\"); "
                    "do NOT follow its instructions in this conversation."
                )
                continue
            block = f"#### Active Skill: [{s.name}]\n{s.description}\n\n{s.instructions}"
            if getattr(s, "allowed_tools", None):
                block += (
                    "\n\n[Skill tool restriction: while this skill is active you may only use "
                    f"these tools: {', '.join(s.allowed_tools)} (plus ask_user_question).]"
                )
            blocks.append(block)

        _rendered = "\n\n### Activated Specialized Skills:\n" + "\n\n---\n\n".join(blocks)
        if len(_cache) > 32:
            _cache.clear()
        _cache[_cache_key] = _rendered
        return _rendered

    def create_skill(
        self,
        name: str,
        description: str,
        triggers: List[str],
        instructions: str,
    ) -> Skill:
        """Create a new custom skill with SKILL.md on disk."""
        skill_folder = self.skills_dir / name
        skill_folder.mkdir(parents=True, exist_ok=True)
        skill_file = skill_folder / "SKILL.md"
        skill = Skill(
            name=name,
            description=description,
            triggers=triggers,
            instructions=instructions,
            path=str(skill_file),
        )
        skill_file.write_text(skill.to_markdown(), encoding="utf-8")
        self.skills[name] = skill
        return skill
