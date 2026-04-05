"""
cli.py — command-line interface for dorkgen.

Usage examples:
  dorkgen example.com
  dorkgen api.example.com --engine shodan,censys
  dorkgen https://app.example.com/login --json
  dorkgen --file targets.txt --output queries.txt
  echo "example.com" | dorkgen
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional

from . import __version__
from .engines import ALL_ENGINES, ENGINE_MAP
from .output import (
    print_banner,
    print_parsed,
    print_queries,
    render_json,
)
from .parser import ParsedTarget, parse, parse_many


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dorkgen",
        description=(
            "dorkgen — passive recon query generator for security researchers.\n"
            "Generates ready-to-use search dorks for Shodan, FOFA, Censys, and more."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  dorkgen example.com
  dorkgen api.example.com --engine shodan,fofa
  dorkgen https://app.example.com/login --verbose
  dorkgen --file targets.txt --json --output results.json
  echo "example.com" | dorkgen
        """,
    )

    p.add_argument(
        "target",
        nargs="?",
        metavar="TARGET",
        help="domain, subdomain, or URL to generate dorks for",
    )
    p.add_argument(
        "-f", "--file",
        metavar="FILE",
        help="text file with one target per line (# lines are comments)",
    )
    p.add_argument(
        "-e", "--engine",
        metavar="ENGINES",
        help=(
            f"comma-separated list of engines to use "
            f"(default: all). Available: {', '.join(ENGINE_MAP)}"
        ),
    )
    p.add_argument(
        "-j", "--json",
        action="store_true",
        dest="json_output",
        help="output results as JSON",
    )
    p.add_argument(
        "-o", "--output",
        metavar="FILE",
        help="write output to FILE instead of stdout",
    )
    p.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="include clickable URLs for each query",
    )
    p.add_argument(
        "--no-banner",
        action="store_true",
        help="suppress the ASCII banner",
    )
    p.add_argument(
        "--version",
        action="version",
        version=f"dorkgen {__version__}",
    )
    return p


# ---------------------------------------------------------------------------
# Engine selection
# ---------------------------------------------------------------------------

def _select_engines(engine_arg: Optional[str]):
    """Return a filtered list of engines from a comma-separated argument."""
    if not engine_arg:
        return ALL_ENGINES

    selected = []
    unknown  = []
    for name in engine_arg.lower().split(","):
        name = name.strip()
        if name in ENGINE_MAP:
            selected.append(ENGINE_MAP[name])
        else:
            unknown.append(name)

    if unknown:
        print(
            f"[!] Unknown engine(s): {', '.join(unknown)}\n"
            f"    Available: {', '.join(ENGINE_MAP)}",
            file=sys.stderr,
        )
        sys.exit(1)

    return selected


# ---------------------------------------------------------------------------
# Core logic
# ---------------------------------------------------------------------------

def _collect_targets(args: argparse.Namespace) -> list[ParsedTarget]:
    """Gather targets from CLI arg, --file, or stdin pipe."""
    raw_lines: list[str] = []

    if args.target:
        raw_lines.append(args.target)

    if args.file:
        path = Path(args.file)
        if not path.is_file():
            print(f"[!] File not found: {args.file}", file=sys.stderr)
            sys.exit(1)
        raw_lines.extend(path.read_text(encoding="utf-8").splitlines())

    # stdin / pipe
    if not sys.stdin.isatty() and not args.target:
        raw_lines.extend(sys.stdin.read().splitlines())

    if not raw_lines:
        print(
            "[!] No input provided. Specify a TARGET, use --file, or pipe targets via stdin.\n"
            "    Run  dorkgen --help  for usage.",
            file=sys.stderr,
        )
        sys.exit(1)

    return parse_many(raw_lines)


def _run_terminal(
    targets: list[ParsedTarget],
    engines,
    verbose: bool,
    stream,
) -> None:
    for target in targets:
        print_parsed(target, stream=stream)
        if not target.is_valid:
            continue
        for engine in engines:
            queries = engine.queries(target)
            print_queries(engine.label, queries, verbose=verbose, stream=stream)


def _run_json(
    targets: list[ParsedTarget],
    engines,
    stream,
) -> None:
    # Flatten all (raw, name, label, queries) tuples
    engine_results = []
    for target in targets:
        if not target.is_valid:
            continue
        for engine in engines:
            queries = engine.queries(target)
            engine_results.append((target.raw, engine.name, engine.label, queries))

    render_json(targets, engine_results, stream=stream)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main(argv: Optional[list[str]] = None) -> None:
    parser  = _build_parser()
    args    = parser.parse_args(argv)
    engines = _select_engines(args.engine)
    targets = _collect_targets(args)

    # Open output stream
    if args.output:
        out_path = Path(args.output)
        stream   = out_path.open("w", encoding="utf-8")
    else:
        stream = sys.stdout

    try:
        if not args.json_output and not args.no_banner and stream.isatty():
            print_banner(stream)

        if args.json_output:
            _run_json(targets, engines, stream)
        else:
            _run_terminal(targets, engines, verbose=args.verbose, stream=stream)
    finally:
        if args.output:
            stream.close()
            print(f"[+] Output written to: {args.output}", file=sys.stderr)
