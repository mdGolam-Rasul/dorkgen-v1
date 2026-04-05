"""engines/netlas.py — Netlas query builder with real-world dork categories."""

from __future__ import annotations
from ..parser import ParsedTarget
from .base import BaseEngine, DorkQuery


class NetlasEngine(BaseEngine):
    name  = "netlas"
    label = "Netlas"
    url   = "https://app.netlas.io/responses/?q="

    def queries(self, target: ParsedTarget) -> list[DorkQuery]:
        if not target.is_valid:
            return []

        h  = target.hostname
        rd = target.root_domain
        seen: set[str] = set()
        qs: list[DorkQuery] = []

        def add(label: str, query: str) -> None:
            key = query.strip().lower()
            if key not in seen:
                seen.add(key)
                qs.append(DorkQuery(label, query, self._link(query)))

        # ── Asset Discovery ───────────────────────────────────────────────
        add("Exact host",               f'host:"{h}"')
        if rd != h:
            add("Root domain",          f'domain:"{rd}"')

        # ── SSL / Certificate ─────────────────────────────────────────────
        add("Cert CN — exact",          f'certificate.subject.common_name:"{h}"')
        add("Cert CN — wildcard",       f'certificate.subject.common_name:"*.{rd}"')
        add("Cert issuer CN",           f'certificate.issuer.common_name:"{rd}"')

        # ── Exposed Services ──────────────────────────────────────────────
        add("RDP — exposed",            f'data:"RDP" AND host:"{rd}"')
        add("SSH — exposed",            f'data:"SSH" AND host:"{rd}"')
        add("MongoDB — exposed",        f'data:"MongoDB" AND host:"{rd}"')
        add("Elasticsearch — exposed",  f'port:9200 AND host:"{rd}"')
        add("Jenkins — dashboard",      f'http.title:"Dashboard [Jenkins]" AND host:"{rd}"')
        add("GitLab — login",           f'http.title:"GitLab" AND host:"{rd}"')
        add("Jupyter Notebook",         f'http.title:"Jupyter" AND host:"{rd}"')
        add("Webcam — mjpg stream",     f'data:"mjpg" AND host:"{rd}"')
        add("MikroTik router",          f'data:"MikroTik" AND host:"{rd}"')
        add("API key exposed",          f'data:"api_key" AND host:"{rd}"')

        # ── CVE-based ─────────────────────────────────────────────────────
        # These are broad — researcher fills in the specific CVE target host
        add("GitLab CVE-2023 (fill host)", f'http.meta:"Gitlab" AND host:"{rd}"')

        # ── Path-aware ────────────────────────────────────────────────────
        if target.has_path:
            add("HTTP body contains path", f'http.body:"{target.path}" AND host:"{h}"')

        return qs
