"""engines/zoomeye.py — ZoomEye query builder with real-world dork categories."""

from __future__ import annotations
from ..parser import ParsedTarget
from .base import BaseEngine, DorkQuery


class ZoomEyeEngine(BaseEngine):
    name  = "zoomeye"
    label = "ZoomEye"
    url   = "https://www.zoomeye.org/searchResult?q="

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
        add("Exact hostname",           f'hostname:"{h}"')
        if rd != h:
            add("Site — root domain",   f'site:"{rd}"')

        # ── SSL / Certificate ─────────────────────────────────────────────
        add("SSL cert — exact",         f'ssl:"{h}"')
        add("SSL cert — wildcard",      f'ssl:"*.{rd}"')

        # ── Exposed Services ──────────────────────────────────────────────
        add("MongoDB — exposed",        f'app:"MongoDB" +site:"{rd}" +port:27017')
        add("Jenkins — exposed",        f'app:"Jenkins" +site:"{rd}"')
        add("GitLab — exposed",         f'app:"GitLab" +site:"{rd}"')
        add("Kubernetes Dashboard",     f'app:"Kubernetes Dashboard" +site:"{rd}"')
        add("RDP servers",              f'app:"RDP" +site:"{rd}"')
        add("SSH servers",              f'app:"SSH" +site:"{rd}"')
        add("FTP servers",              f'app:"FTP" +site:"{rd}"')
        add("Webcams",                  f'app:"webcam" +site:"{rd}"')

        # ── Sensitive / Vuln ──────────────────────────────────────────────
        add("API key leaks — JSON",     f'"api_key" +extension:json +hostname:"{rd}"')
        add("WAF bypass — 403 pages",   f'title:"403 Forbidden" +site:"{rd}"')
        add("ICS — Siemens PLC",        f'device:"Siemens PLC" +site:"{rd}"')

        # ── Path-aware ────────────────────────────────────────────────────
        if target.has_path:
            add("Title + hostname (path target)", f'hostname:"{h}" title:"{rd}"')

        return qs
