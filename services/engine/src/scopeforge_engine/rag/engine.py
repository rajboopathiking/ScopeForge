"""Persisted SQLite FTS5 + BM25 Cybersecurity Knowledge RAG Engine.

Replaces in-memory keyword substring counting with persisted full-text BM25
retrieval under `.scopeforge/rag_store/rag.db`, requiring zero remote embedding
API keys and remaining air-gapped safe.
"""
from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..store import resolve_home


@dataclass
class Document:
    """Lightweight document container compatible with LlamaIndex Document fields."""

    text: str
    metadata: Dict[str, Any] = field(default_factory=dict)

    def get_content(self) -> str:
        return self.text

DEFAULT_SECURITY_KNOWLEDGE = [
    Document(
        text=(
            "OWASP Top 10 - A01:2021 Broken Access Control (BOLA/IDOR & Tenant Isolation): "
            "Verify server-side object ownership and tenant boundaries per actor identity across "
            "REST, GraphQL, export, and batch endpoints. Falsifiable IDOR rule: User A accessing "
            "User A's object returns 200; User A accessing User B's object must return 403/404."
        ),
        metadata={"category": "OWASP", "topic": "Broken Access Control", "severity": "CRITICAL"},
    ),
    Document(
        text=(
            "OWASP Top 10 - A03:2021 Injection (SQLi, OS Command Injection, SSTI): "
            "Check dataflow from untrusted inputs (query/body/headers/filenames) into raw SQL "
            "concatenation/f-strings, subprocess shell=True, eval/exec, or unescaped templates. "
            "Fix via parameterized SQL queries, shell=False argument lists, and context-aware escaping."
        ),
        metadata={"category": "OWASP", "topic": "Injection", "severity": "CRITICAL"},
    ),
    Document(
        text=(
            "OWASP Top 10 - A10:2021 Server-Side Request Forgery (SSRF) & DNS Rebinding: "
            "Validate URL scheme (http/https only), resolve DNS once and pin the validated IP, "
            "reject loopback/RFC1918/link-local/cloud metadata (169.254.169.254, 100.100.100.200, fd00:ec2::254), "
            "and re-validate every HTTP redirect hop while stripping Authorization/Cookie cross-origin."
        ),
        metadata={"category": "OWASP", "topic": "SSRF", "severity": "HIGH"},
    ),
    Document(
        text=(
            "OWASP API Security Top 10 - Auth, JWT, Mass Assignment & Reverse Proxy Bypass: "
            "Audit JWT signature/alg validation (`none`, HS256/RS256 confusion), hop-by-hop header "
            "stripping (`Connection: X-Forwarded-For`), path normalization deltas (`..;/`, `%2e%2e`), "
            "and excessive data exposure / mass-assignment fields (`role`, `is_admin`, `tenant_id`)."
        ),
        metadata={"category": "OWASP-API", "topic": "API & Auth Bypass", "severity": "HIGH"},
    ),
    Document(
        text=(
            "ScopeForge Falsifiable Bug Bounty & Evidence Methodology: "
            "1. Policy First: Verify target in active scope and mode (`plan`/`artifacts` = zero egress). "
            "2. Artifact Review: Parse HAR, Burp XML, OpenAPI, GraphQL, and source code before live probing. "
            "3. Single-Variable Experiment: Compare clean baseline against one changed variable. "
            "4. ProofGate: Link immutable SHA-256 evidence before promoting a lead to validated_finding."
        ),
        metadata={"category": "Methodology", "topic": "ScopeForge RoE", "severity": "INFO"},
    ),
]


class LlamaSecRAG:
    """Persisted BM25 / FTS5 cybersecurity RAG store with LlamaIndex Document model compatibility."""

    def __init__(self, storage_dir: Optional[Path] = None):
        self.storage_dir = storage_dir or (resolve_home() / "rag_store")
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.storage_dir / "rag.db"
        self.documents: List[Document] = []
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(str(self.db_path))

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS docs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    text TEXT NOT NULL,
                    metadata_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS docs_fts
                USING fts5(text, metadata_json, content='docs', content_rowid='id')
                """
            )
            count = conn.execute("SELECT COUNT(*) FROM docs").fetchone()[0]
            if count == 0:
                for doc in DEFAULT_SECURITY_KNOWLEDGE:
                    self._insert_row(conn, doc.text, doc.metadata)
            rows = conn.execute("SELECT text, metadata_json FROM docs ORDER BY id").fetchall()
            self.documents = [
                Document(text=text, metadata=json.loads(meta_json))
                for text, meta_json in rows
            ]

    @staticmethod
    def _insert_row(conn: sqlite3.Connection, text: str, metadata: Dict[str, Any]) -> None:
        meta_json = json.dumps(metadata, sort_keys=True)
        cur = conn.execute(
            "INSERT INTO docs (text, metadata_json) VALUES (?, ?)",
            (text, meta_json),
        )
        conn.execute(
            "INSERT INTO docs_fts (rowid, text, metadata_json) VALUES (?, ?, ?)",
            (cur.lastrowid, text, meta_json),
        )

    def ingest_text(self, text: str, metadata: Optional[Dict[str, Any]] = None) -> str:
        """Persist plain text snippet into the FTS5 RAG index."""
        meta = metadata or {"source": "manual_ingest"}
        doc = Document(text=text, metadata=meta)
        with self._connect() as conn:
            self._insert_row(conn, text, meta)
        self.documents.append(doc)
        return f"Ingested document ({len(text)} chars)"

    def ingest_file(self, file_path: str) -> str:
        """Ingest a file from disk into persisted RAG storage."""
        path = Path(file_path)
        if not path.exists():
            return f"Error: File '{file_path}' does not exist."
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
            meta = {"source": path.name, "path": str(path)}
            doc = Document(text=content, metadata=meta)
            with self._connect() as conn:
                self._insert_row(conn, content, meta)
            self.documents.append(doc)
            return f"Successfully ingested '{path.name}' ({len(content)} chars) into RAG index."
        except Exception as e:
            return f"Failed to ingest file: {e}"

    def query(self, query_str: str, top_k: int = 3) -> List[Dict[str, Any]]:
        """Retrieve relevant cybersecurity knowledge snippets using SQLite FTS5 BM25 ranking."""
        terms = [t for t in re.findall(r"[A-Za-z0-9_]{2,}", query_str.lower())]
        results: List[Dict[str, Any]] = []
        if terms:
            fts_expr = " OR ".join(f'"{t}"' for t in dict.fromkeys(terms[:12]))
            try:
                with self._connect() as conn:
                    rows = conn.execute(
                        """
                        SELECT d.text, d.metadata_json, -bm25(docs_fts) AS score
                        FROM docs_fts
                        JOIN docs d ON d.id = docs_fts.rowid
                        WHERE docs_fts MATCH ?
                        ORDER BY bm25(docs_fts) ASC
                        LIMIT ?
                        """,
                        (fts_expr, top_k),
                    ).fetchall()
                for text, meta_json, score in rows:
                    results.append({
                        "score": round(float(score), 4),
                        "text": text,
                        "metadata": json.loads(meta_json),
                    })
            except sqlite3.Error:
                results = []

        if not results:
            # Lexical fallback if punctuation/short tokens produced no FTS hits
            q_terms = set(re.findall(r"\w+", query_str.lower()))
            scored_docs = []
            for doc in self.documents:
                t_low = doc.text.lower()
                score = sum(t_low.count(term) for term in q_terms if len(term) > 2)
                if score > 0:
                    scored_docs.append((score, doc))
            scored_docs.sort(key=lambda x: x[0], reverse=True)
            for score, doc in scored_docs[:top_k]:
                results.append({"score": float(score), "text": doc.text, "metadata": doc.metadata})

        if not results and self.documents:
            for doc in self.documents[: min(2, top_k)]:
                results.append({"score": 0.1, "text": doc.text, "metadata": doc.metadata})

        return results

    def get_context_for_prompt(self, query_str: str) -> str:
        """Format retrieved knowledge for agent prompt injection."""
        hits = self.query(query_str, top_k=2)
        if not hits:
            return ""
        context_blocks = [
            f"[{i}] ({hit['metadata'].get('category', 'SecOps')}) {hit['text']}"
            for i, hit in enumerate(hits, 1)
        ]
        return "\n\n### Relevant Security Knowledge (RAG):\n" + "\n".join(context_blocks)
