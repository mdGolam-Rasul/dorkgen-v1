"""engines/censys.py — Censys query builder with real-world dork categories."""

from __future__ import annotations
from ..parser import ParsedTarget
from .base import BaseEngine, DorkQuery


class CensysEngine(BaseEngine):
    name  = "censys"
    label = "Censys"
    url   = "https://search.censys.io/search?resource=hosts&q="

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
        add("Reverse DNS — exact",
            f'dns.reverse_dns.reverse_dns="{h}"')
        if rd != h:
            add("Reverse DNS — root domain suffix",
                f'dns.reverse_dns.reverse_dns=ends_with(".{rd}")')

        # ── TLS / Certificate ─────────────────────────────────────────────
        # Merge: CN exact and SAN exact into one representative query each
        add("TLS cert CN — exact",
            f'services.tls.certificates.leaf_data.subject.common_name="{h}"')
        add("TLS cert CN — wildcard",
            f'services.tls.certificates.leaf_data.subject.common_name="*.{rd}"')
        add("TLS SAN — contains hostname",
            f'services.tls.certificates.leaf_data.names="{h}"')

        # ── Exposed Services ──────────────────────────────────────────────
        add("RDP — exposed",
            f'services.port=3389 and dns.reverse_dns.reverse_dns=ends_with(".{rd}")')
        add("SSH — exposed",
            f'services.port=22 and dns.reverse_dns.reverse_dns=ends_with(".{rd}")')
        add("MongoDB — exposed",
            f'services.port=27017 and dns.reverse_dns.reverse_dns=ends_with(".{rd}")')
        add("Elasticsearch — exposed",
            f'services.port=9200 and dns.reverse_dns.reverse_dns=ends_with(".{rd}")')
        add("Jenkins — unauth dashboard",
            f'services.http.response.html_title="Dashboard [Jenkins]" and dns.reverse_dns.reverse_dns=ends_with(".{rd}")')
        add("GitLab — login page",
            f'services.http.response.html_title="GitLab" and dns.reverse_dns.reverse_dns=ends_with(".{rd}")')
        add("Jupyter Notebook — exposed",
            f'services.http.response.html_title="Jupyter Notebook" and dns.reverse_dns.reverse_dns=ends_with(".{rd}")')
        add("Kubernetes Dashboard",
            f'services.http.response.html_title="Kubernetes Dashboard" and dns.reverse_dns.reverse_dns=ends_with(".{rd}")')
        add("Webcam — live view",
            f'services.http.response.html_title="Live View" and dns.reverse_dns.reverse_dns=ends_with(".{rd}")')
        add("ICS — Modbus",
            f'services.service_name="MODBUS" and dns.reverse_dns.reverse_dns=ends_with(".{rd}")')

        # ── Subdomain Takeover ────────────────────────────────────────────
        add("Possible subdomain takeover (404)",
            f'services.http.response.html_title="404 Not Found" and dns.reverse_dns.reverse_dns=ends_with(".{rd}")')

        # ── HTTP ──────────────────────────────────────────────────────────
        add("HTTP title — root domain",
            f'services.http.response.html_title="{rd}"')

        # ── Placeholder ───────────────────────────────────────────────────
        add("ASN — fill in number",
            f'autonomous_system.asn=<NUMBER> and services.tls.certificates.leaf_data.names="{rd}"')

        return qs
