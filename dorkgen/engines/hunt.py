"""engines/hunt.py — Hunt / hunter.how query builder with real-world dork categories."""

from __future__ import annotations
from ..parser import ParsedTarget
from .base import BaseEngine, DorkQuery


class HuntEngine(BaseEngine):
    name  = "hunt"
    label = "Hunt (hunter.how)"
    url   = "https://hunter.how/list?searchValue="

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
        add("Exact domain",             f'domain="{h}"')
        if rd != h:
            add("Root domain",          f'domain="{rd}"')
        add("Domain suffix — all subs", f'domain.suffix="{rd}"')

        # ── SSL / Certificate ─────────────────────────────────────────────
        # Merge cert exact + cert wildcard into two distinct useful queries
        add("Cert subject — exact",     f'cert.subject="{h}"')
        add("Cert subject — wildcard",  f'cert.subject="*.{rd}"')
        add("Cert issuer — Let's Encrypt", f'certificate.issuer="Let\'s Encrypt" && domain.suffix="{rd}"')

        # ── Exposed Services ──────────────────────────────────────────────
        add("MongoDB — exposed",        f'product.name="MongoDB" && domain.suffix="{rd}"')
        add("Elasticsearch — exposed",  f'product.name="Elasticsearch" && domain.suffix="{rd}"')
        add("Jenkins — exposed",        f'product.name="Jenkins" && domain.suffix="{rd}"')
        add("GitLab — exposed",         f'product.name="GitLab" && domain.suffix="{rd}"')
        add("RDP servers",              f'product.name="RDP" && domain.suffix="{rd}"')
        add("SSH servers",              f'product.name="SSH" && domain.suffix="{rd}"')
        add("FTP servers",              f'product.name="FTP" && domain.suffix="{rd}"')
        add("Webcams",                  f'product.name="Webcam" && domain.suffix="{rd}"')
        add("Outlook Web App",          f'product.name="Outlook Web App" && domain.suffix="{rd}"')

        return qs
