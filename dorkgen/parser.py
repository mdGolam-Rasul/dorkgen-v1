"""
parser.py — input normalization and domain component extraction.

Handles three input forms:
  - root domain      : example.com
  - subdomain        : api.example.com
  - URL / path       : https://app.example.com/login
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlparse


# ---------------------------------------------------------------------------
# Public suffixes that are two-part (co.uk, com.au, etc.)
# A minimal embedded set so we have zero network dependency.
# Extend this list as needed; or replace with the `tldextract` package.
# ---------------------------------------------------------------------------
_TWO_PART_TLDS: frozenset[str] = frozenset(
    {
        "co.uk", "co.in", "co.jp", "co.nz", "co.za", "co.kr",
        "com.au", "com.br", "com.cn", "com.mx", "com.ar",
        "net.au", "org.uk", "gov.uk", "ac.uk", "me.uk",
        "or.jp", "ne.jp", "go.jp", "ed.jp",
    }
)


@dataclass
class ParsedTarget:
    """All extracted components from a raw user-supplied input string."""

    raw: str                          # original input, untouched
    scheme: str = ""                  # "https", "http", or ""
    hostname: str = ""                # full hostname  e.g. api.example.com
    root_domain: str = ""             # registrable domain  e.g. example.com
    subdomain: str = ""               # left-of-root portion  e.g. api
    tld: str = ""                     # top-level domain  e.g. com
    path: str = ""                    # URL path component  e.g. /login
    port: Optional[int] = None        # explicit port if present
    errors: list[str] = field(default_factory=list)

    @property
    def is_valid(self) -> bool:
        return bool(self.hostname) and not self.errors

    @property
    def wildcard_domain(self) -> str:
        """*.example.com form for certificate / DNS wildcard queries."""
        return f"*.{self.root_domain}" if self.root_domain else ""

    @property
    def has_path(self) -> bool:
        return bool(self.path and self.path != "/")


def parse(raw: str) -> ParsedTarget:
    """
    Normalize *raw* into a ParsedTarget.

    Accepts:
      - example.com
      - api.example.com
      - https://app.example.com/login
      - http://example.com:8080/path?q=1
    """
    raw = raw.strip()
    if not raw:
        return ParsedTarget(raw=raw, errors=["Empty input"])

    target = ParsedTarget(raw=raw)

    # -----------------------------------------------------------------------
    # 1. Detect and strip scheme
    # -----------------------------------------------------------------------
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+\-.]*://", raw):
        parsed = urlparse(raw)
        target.scheme = parsed.scheme.lower()
        target.hostname = (parsed.hostname or "").lower()
        target.path = parsed.path or ""
        target.port = parsed.port
    else:
        # No scheme — treat as bare hostname (possibly with path)
        # Prepend a dummy scheme so urlparse works reliably
        parsed = urlparse("https://" + raw)
        target.hostname = (parsed.hostname or "").lower()
        target.path = parsed.path or ""
        target.port = parsed.port

    # -----------------------------------------------------------------------
    # 2. Basic hostname validation
    # -----------------------------------------------------------------------
    if not target.hostname:
        target.errors.append("Could not extract a hostname from the input")
        return target

    hostname_re = re.compile(
        r"^(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$"
    )
    if not hostname_re.match(target.hostname):
        target.errors.append(f"Invalid hostname: {target.hostname!r}")
        return target

    # -----------------------------------------------------------------------
    # 3. Extract root domain, subdomain, TLD
    # -----------------------------------------------------------------------
    parts = target.hostname.split(".")

    # Check two-part TLD first (e.g. co.uk)
    if len(parts) >= 3:
        candidate_two = ".".join(parts[-2:])
        if candidate_two in _TWO_PART_TLDS:
            target.tld = candidate_two
            target.root_domain = ".".join(parts[-3:])
            target.subdomain = ".".join(parts[:-3]) if len(parts) > 3 else ""
        else:
            target.tld = parts[-1]
            target.root_domain = ".".join(parts[-2:])
            target.subdomain = ".".join(parts[:-2]) if len(parts) > 2 else ""
    elif len(parts) == 2:
        target.tld = parts[-1]
        target.root_domain = target.hostname
        target.subdomain = ""
    else:
        # Single label — not a valid public domain
        target.errors.append(f"Single-label hostname not supported: {target.hostname!r}")

    return target


def parse_many(lines: list[str]) -> list[ParsedTarget]:
    """Parse a list of raw input strings, skipping blank lines and comments."""
    results: list[ParsedTarget] = []
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        results.append(parse(line))
    return results
