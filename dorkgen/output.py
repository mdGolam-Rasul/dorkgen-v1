"""
output.py — rendering layer for terminal (ANSI) and JSON output.

Keeps all display logic separate from parsing and query generation.
"""

from __future__ import annotations

import json
import sys
from typing import TextIO

from .engines.base import DorkQuery
from .parser import ParsedTarget


# ---------------------------------------------------------------------------
# ANSI colour helpers (gracefully degrade when colour is not supported)
# ---------------------------------------------------------------------------

def _supports_color(stream: TextIO) -> bool:
    return hasattr(stream, "isatty") and stream.isatty()


class _C:
    """Minimal ANSI colour codes."""
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    CYAN   = "\033[36m"
    GREEN  = "\033[32m"
    YELLOW = "\033[33m"
    RED    = "\033[31m"
    BLUE   = "\033[34m"
    MAGENTA= "\033[35m"

_NO_COLOR = _C()
for _attr in vars(_C):
    if not _attr.startswith("_"):
        setattr(_NO_COLOR, _attr, "")


def _colors(stream: TextIO) -> _C:
    return _C() if _supports_color(stream) else _NO_COLOR


# ---------------------------------------------------------------------------
# Terminal renderer
# ---------------------------------------------------------------------------

BANNER = r"""
  ____             _     ____
 |  _ \  ___  _ __| | __/ ___| ___ _ __
 | | | |/ _ \| '__| |/ / |  _ / _ \ '_ \
 | |_| | (_) | |  |   <| |_| |  __/ | | |
 |____/ \___/|_|  |_|\_\\____|\___|_| |_|

 passive recon query generator  •  v1.0.0
"""


def print_banner(stream: TextIO = sys.stdout) -> None:
    c = _colors(stream)
    stream.write(f"{c.CYAN}{c.BOLD}{BANNER}{c.RESET}\n")


def print_parsed(target: ParsedTarget, stream: TextIO = sys.stdout) -> None:
    """Print the parsed components of a target in a readable table."""
    c = _colors(stream)

    stream.write(f"{c.BOLD}{'─' * 60}{c.RESET}\n")
    stream.write(f"{c.BOLD}  Target  :{c.RESET} {c.YELLOW}{target.raw}{c.RESET}\n")

    if not target.is_valid:
        for err in target.errors:
            stream.write(f"  {c.RED}✗ {err}{c.RESET}\n")
        stream.write("\n")
        return

    rows = [
        ("Hostname",    target.hostname),
        ("Root domain", target.root_domain),
        ("Subdomain",   target.subdomain or "(none)"),
        ("TLD",         target.tld),
        ("Path",        target.path or "(none)"),
        ("Scheme",      target.scheme or "(none)"),
        ("Port",        str(target.port) if target.port else "(none)"),
        ("Wildcard",    target.wildcard_domain),
    ]
    for label, value in rows:
        stream.write(
            f"  {c.DIM}{label:<12}{c.RESET} {c.GREEN}{value}{c.RESET}\n"
        )
    stream.write("\n")


def print_queries(
    engine_label: str,
    queries: list[DorkQuery],
    verbose: bool = False,
    stream: TextIO = sys.stdout,
) -> None:
    """Print all queries for a single engine."""
    c = _colors(stream)

    stream.write(
        f"  {c.BOLD}{c.BLUE}[{engine_label}]{c.RESET}\n"
    )

    if not queries:
        stream.write(f"    {c.DIM}(no queries generated){c.RESET}\n\n")
        return

    for dq in queries:
        stream.write(f"    {c.DIM}# {dq.label}{c.RESET}\n")
        stream.write(f"    {c.CYAN}{dq.query}{c.RESET}\n")
        if verbose and dq.url:
            stream.write(f"    {c.DIM}↳ {dq.url}{c.RESET}\n")
        stream.write("\n")


# ---------------------------------------------------------------------------
# JSON renderer
# ---------------------------------------------------------------------------

def render_json(
    targets: list[ParsedTarget],
    engine_results: list[tuple[str, str, list[DorkQuery]]],
    stream: TextIO = sys.stdout,
) -> None:
    """
    Emit a structured JSON document.

    engine_results: list of (engine_name, engine_label, queries)
    """
    output: list[dict] = []

    # Group results by target
    target_map: dict[str, dict] = {}

    for target in targets:
        entry: dict = {
            "input": target.raw,
            "valid": target.is_valid,
            "parsed": {},
            "engines": {},
        }
        if target.is_valid:
            entry["parsed"] = {
                "hostname":    target.hostname,
                "root_domain": target.root_domain,
                "subdomain":   target.subdomain,
                "tld":         target.tld,
                "path":        target.path,
                "scheme":      target.scheme,
                "port":        target.port,
                "wildcard":    target.wildcard_domain,
            }
        else:
            entry["errors"] = target.errors

        target_map[target.raw] = entry
        output.append(entry)

    for raw, engine_name, engine_label, queries in engine_results:
        if raw in target_map:
            target_map[raw]["engines"][engine_name] = {
                "label":   engine_label,
                "queries": [
                    {"label": dq.label, "query": dq.query, "url": dq.url}
                    for dq in queries
                ],
            }

    json.dump(output, stream, indent=2, ensure_ascii=False)
    stream.write("\n")
