"""engines/shodan.py — Shodan query builder with real-world dork categories."""

from __future__ import annotations

from ..parser import ParsedTarget
from .base import BaseEngine, DorkQuery


class ShodanEngine(BaseEngine):
    name  = "shodan"
    label = "Shodan"
    url   = "https://www.shodan.io/search?query="

    def queries(self, target: ParsedTarget) -> list[DorkQuery]:
        if not target.is_valid:
            return []

        h  = target.hostname
        rd = target.root_domain
        seen: set[str] = set()
        qs: list[DorkQuery] = []

        def add(label: str, query: str, url: str = "") -> None:
            key = query.strip().lower()
            if key not in seen:
                seen.add(key)
                qs.append(DorkQuery(label, query, url or self._link(query)))

        # ── Asset Discovery ───────────────────────────────────────────────
        add("Exact hostname",
            f'hostname:"{h}"')
        if rd != h:
            add("All subdomains (root domain)",
                f'hostname:"{rd}"')

        # ── SSL / Certificate ─────────────────────────────────────────────
        add("SSL cert CN — exact",       f'ssl.cert.subject.cn:"{h}"')
        add("SSL cert CN — wildcard",    f'ssl.cert.subject.cn:"*.{rd}"')
        add("SSL SAN — wildcard",        f'ssl:"*.{rd}"')

        # ── Exposed Services ──────────────────────────────────────────────
        add("RDP — auth disabled",       f'hostname:"{rd}" port:3389 "Authentication: disabled"')
        add("MongoDB — open",            f'hostname:"{rd}" product:"MongoDB" port:27017')
        add("Redis — open",              f'hostname:"{rd}" product:"Redis key-value store"')
        add("Elasticsearch — exposed",   f'hostname:"{rd}" port:9200')
        add("Jenkins — unauth dashboard",f'hostname:"{rd}" http.title:"Dashboard [Jenkins]"')
        add("Jupyter Notebook — exposed",f'hostname:"{rd}" http.title:"Jupyter" port:8888')
        add("phpMyAdmin — login page",   f'hostname:"{rd}" http.title:"phpMyAdmin"')
        add("GitLab — login page",       f'hostname:"{rd}" http.title:"GitLab" "Sign in"')
        add("Docker API — exposed",      f'hostname:"{rd}" "Docker Containers:" port:2375')
        add("Kubernetes Dashboard",      f'hostname:"{rd}" http.title:"Kubernetes Dashboard"')
        add("Git config — exposed",      f'hostname:"{rd}" http.title:"Index of /.git/config"')
        add("WordPress — wp-config hint",f'hostname:"{rd}" http.html:"wp-config.php creation script"')
        add("FTP — anonymous login",     f'hostname:"{rd}" "230 Login successful." port:21')
        add("Webcam — generic",          f'hostname:"{rd}" title:camera')
        add("Webcam — with screenshot",  f'hostname:"{rd}" webcam has_screenshot:true')

        # ── C2 / Threat Infrastructure ────────────────────────────────────
        add("Cobalt Strike — default cert",  f'hostname:"{rd}" ssl.cert.serial:146473198')
        add("Cobalt Strike — JARM",          f'hostname:"{rd}" ssl.jarm:07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1')
        add("Metasploit — self-signed CA",   f'hostname:"{rd}" ssl:"MetasploitSelfSignedCA"')

        # ── Path-aware ────────────────────────────────────────────────────
        if target.has_path:
            add("HTTP title hint (path target)", f'hostname:"{h}" http.title:"{rd}"')

        # ── Placeholders ──────────────────────────────────────────────────
        add("Favicon hash (fill in hash)",          f'http.favicon.hash:<HASH> hostname:"{rd}"', "")
        add("JARM fingerprint (fill in)",           f'ssl.jarm:<JARM> hostname:"{rd}"', "")
        add("ASN — all assets (fill in ASN number)",f'asn:AS<NUMBER> hostname:"{rd}"', "")

        return qs
