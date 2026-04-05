"""
engines/base.py — abstract base class for all dork-generation engines.

To add a new engine:
  1. Create  dorkgen/engines/myengine.py
  2. Subclass BaseEngine
  3. Implement name, url, and queries()
  4. Register in dorkgen/engines/__init__.py
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional

from ..parser import ParsedTarget


@dataclass
class DorkQuery:
    """A single generated query for one engine."""
    label: str        # human-readable description of what this query finds
    query: str        # the raw query string, ready to paste into the search UI
    url: str = ""     # optional deep-link into the search engine UI


class BaseEngine(ABC):
    """
    All engines inherit from this class.

    Subclasses must define:
      - name  : short identifier  (e.g. "shodan")
      - label : display name      (e.g. "Shodan")
      - url   : base search URL   (e.g. "https://www.shodan.io/search?query=")
    """

    name: str  = ""
    label: str = ""
    url: str   = ""

    @abstractmethod
    def queries(self, target: ParsedTarget) -> list[DorkQuery]:
        """
        Return a list of DorkQuery objects for *target*.
        Should never raise — return an empty list on unsupported input.
        """

    def _link(self, query: str) -> str:
        """Build a clickable URL for the query, if a base URL is set."""
        if not self.url:
            return ""
        from urllib.parse import quote_plus
        return self.url + quote_plus(query)
