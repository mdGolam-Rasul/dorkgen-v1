"""engines/fofa.py — FOFA query builder with real-world dork categories."""

from __future__ import annotations
import base64
from ..parser import ParsedTarget
from .base import BaseEngine, DorkQuery


class FofaEngine(BaseEngine):
    name  = "fofa"
    label = "FOFA"
    url   = "https://fofa.info/result?qbase64="

    def _fofa_link(self, query: str) -> str:
        return self.url + base64.b64encode(query.encode()).decode()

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
                qs.append(DorkQuery(label, query, self._fofa_link(query)))

        # ── Asset Discovery ───────────────────────────────────────────────
        add("Exact host",               f'host="{h}"')
        if rd != h:
            add("Root domain",          f'domain="{rd}"')

        # ── SSL / Certificate ─────────────────────────────────────────────
        add("SSL cert — exact",         f'cert="{h}"')
        add("SSL cert subject — exact", f'cert.subject="{h}"')
        add("SSL cert subject — wildcard", f'cert.subject="*.{rd}"')

        # ── Exposed Services ──────────────────────────────────────────────
        add("Elasticsearch — exposed",  f'host="{rd}" && port="9200" && protocol="http"')
        add("Jenkins — unauth",         f'host="{rd}" && title="Dashboard [Jenkins]"')
        add("Jupyter Notebook",         f'host="{rd}" && title="Jupyter Notebook"')
        add("GitLab — login page",      f'host="{rd}" && title="GitLab"')
        add("phpMyAdmin",               f'host="{rd}" && title="phpMyAdmin"')
        add("Mongo Express — exposed",  f'host="{rd}" && title="Mongo Express"')
        add("WordPress admin panel",    f'host="{rd}" && title="wp-admin"')
        add("Login / Admin panels",     f'host="{rd}" && title="Login" && body="admin"')

        # ── Sensitive Data ────────────────────────────────────────────────
        add("API key in JS file",       f'host="{rd}" && extension="js" && body="api_key"')
        add("AWS key leaked",           f'host="{rd}" && body="aws_access_key_id"')
        add("Misconfigured S3 bucket",  f'host="{rd}" && body="NoSuchBucket"')
        add("API docs with key",        f'host="{rd}" && title="API Documentation" && body="api_key"')

        # ── C2 Infrastructure ─────────────────────────────────────────────
        add("Cobalt Strike C2 server",  f'host="{rd}" && server="CobaltStrike"')

        # ── Path-aware ────────────────────────────────────────────────────
        if target.has_path:
            add("Body contains path (path target)", f'host="{h}" && body="{target.path}"')

        # ── Placeholder ───────────────────────────────────────────────────
        add("ASN — fill in number",     f'asn="AS<NUMBER>" && domain="{rd}"')

        return qs
