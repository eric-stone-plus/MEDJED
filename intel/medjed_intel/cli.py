"""Operator CLI for the intel package.

Live calls are opt-in with ``--live``. Without it, commands read the local
corpus and any existing cache; they never open a socket. ``--json`` makes every
command machine-readable.
"""

from __future__ import annotations

import argparse
import json
import sys

from . import Intel
from .corpus import CorpusError
from .http import HttpError
from .mcp import Server


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="medjed-intel",
        description="Local corpus and live vulnerability lookups.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    lookup = commands.add_parser("lookup-product", help="find CVEs for a product")
    lookup.add_argument("--vendor", default="")
    lookup.add_argument("--product", required=True)
    lookup.add_argument("--version", default="")
    _common(lookup)

    cve = commands.add_parser("cve", help="join one CVE from every source")
    cve.add_argument("cve_id")
    _common(cve)

    exploit = commands.add_parser("exploit", help="find exploit code")
    selector = exploit.add_mutually_exclusive_group(required=True)
    selector.add_argument("--cve", dest="cve_id")
    selector.add_argument("--product")
    exploit.add_argument("--searchsploit", default=None, help="path to the searchsploit binary")
    _common(exploit)

    prioritize = commands.add_parser("prioritize", help="score CVEs for triage")
    prioritize.add_argument("cve_ids", nargs="+")
    prioritize.add_argument("--criticality", type=float, default=1.0)
    _common(prioritize)

    advisory = commands.add_parser("advisory", help="search advisories")
    advisory.add_argument("keyword")
    advisory.add_argument("--ecosystem", default=None)
    _common(advisory)

    mcp = commands.add_parser("mcp", help="serve the five tools over stdio MCP")
    _common(mcp, json_output=False)
    return parser


def _common(parser: argparse.ArgumentParser, json_output: bool = True) -> None:
    parser.add_argument("--corpus", default=None, help="corpus directory")
    parser.add_argument("--cache", default=None, help="cache directory")
    parser.add_argument("--live", action="store_true", help="allow live API calls")
    if json_output:
        parser.add_argument("--json", action="store_true", help="machine-readable output")


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "mcp":
        try:
            intel = _intel(args)
        except (ValueError, CorpusError, HttpError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        Server(intel).serve(sys.stdin, sys.stdout)
        return 0

    try:
        intel = _intel(args)
        payload = _dispatch(args, intel)
    except (ValueError, CorpusError, HttpError, OSError) as exc:
        if getattr(args, "json", False):
            print(json.dumps({"error": str(exc)}, ensure_ascii=False))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        try:
            output = json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False)
        except (TypeError, ValueError, RecursionError) as exc:
            print(json.dumps({"error": str(exc)}, ensure_ascii=False))
            return 1
        print(output)
    else:
        print(_render(args.command, payload))
    return 0


def _intel(args) -> Intel:
    return Intel(
        corpus_dir=args.corpus,
        cache_dir=args.cache,
        live=args.live,
        searchsploit=getattr(args, "searchsploit", None),
    )


def _dispatch(args, intel: Intel) -> dict:
    if args.command == "lookup-product":
        return intel.lookup_product(args.vendor, args.product, args.version)
    if args.command == "cve":
        return intel.cve_get(args.cve_id)
    if args.command == "exploit":
        return intel.exploit_search(args.cve_id, args.product)
    if args.command == "prioritize":
        return intel.prioritize(args.cve_ids, args.criticality)
    if args.command == "advisory":
        return intel.advisory_search(args.keyword, args.ecosystem)
    raise ValueError(f"unknown command {args.command!r}")


def _render(command: str, payload: dict) -> str:
    if command == "lookup-product":
        return _render_lookup(payload)
    if command == "cve":
        return _render_cve(payload)
    if command == "exploit":
        return _render_exploit(payload)
    if command == "prioritize":
        return _render_prioritize(payload)
    if command == "advisory":
        return _render_advisory(payload)
    return json.dumps(payload, ensure_ascii=False, indent=2)


def _render_lookup(payload: dict) -> str:
    query = payload["query"]
    lines = [f"query: vendor={query['vendor']} product={query['product']} version={query['version']}"]
    for row in payload["results"]:
        if row.get("origin") == "corpus":
            lines.append(
                f"corpus  {row.get('cve', '')} {row.get('title', '')}  {row.get('source', '')}"
            )
        else:
            lines.append(
                f"nvd     {row.get('id', '')} {row.get('severity') or '-'} "
                f"{row.get('score') or '-'}  {str(row.get('description', ''))[:120]}"
            )
    if not payload["results"]:
        lines.append("no results")
    return "\n".join(lines)


def _render_cve(payload: dict) -> str:
    lines = [payload["cve"], f"local: {len(payload['local'])} row(s)"]
    for row in payload["local"]:
        lines.append(f"  {row.get('source', '')}  {row.get('title', '')}")
    lines.append(f"nvd: {payload['sources']['nvd']['status']}")
    if payload.get("nvd"):
        nvd = payload["nvd"]
        lines.append(f"  score={nvd.get('score')} severity={nvd.get('severity')}")
        lines.append(f"  {nvd.get('description', '')}")
    lines.append(f"kev: {payload['sources']['kev']['status']}")
    if payload.get("kev"):
        kev = payload["kev"]
        lines.append(f"  {kev.get('vendorProject', '')} {kev.get('product', '')} added={kev.get('dateAdded')}")
    lines.append(f"epss: {payload['sources']['epss']['status']}")
    if payload.get("epss"):
        epss = payload["epss"]
        lines.append(f"  {epss.get('epss')} (percentile {epss.get('percentile')}) on {epss.get('date')}")
    return "\n".join(lines)


def _render_exploit(payload: dict) -> str:
    query = payload["query"]
    lines = [f"query: cve={query['cve']} product={query['product']}"]
    for row in payload["results"]:
        label = row.get("edb_id") or ""
        title = row.get("title") or row.get("path") or ""
        lines.append(f"{row.get('origin', ''):12} {label:8} {title}  {row.get('source', '')}")
    if not payload["results"]:
        lines.append("no results")
    state = "available" if payload["searchsploit"]["available"] else "not installed"
    lines.append(f"searchsploit: {state}")
    if payload["searchsploit"].get("error"):
        lines.append(f"searchsploit error: {payload['searchsploit']['error']}")
    return "\n".join(lines)


def _render_prioritize(payload: dict) -> str:
    lines = ["score    cve             epss   kev exploit criticality"]
    for row in payload["results"]:
        lines.append(
            f"{row['score']:<8.4f} {row['cve']:<15} {row['epss']:<6.3f} "
            f"{row['kev']:<3} {row['exploit']:<7} {row['asset_criticality']}"
        )
    return "\n".join(lines)


def _render_advisory(payload: dict) -> str:
    lines = [f"mode: {payload['mode']}"]
    for row in payload["results"]:
        identifier = row.get("id") or row.get("cve") or ""
        summary = row.get("summary") or row.get("description") or ""
        lines.append(f"{row.get('origin', ''):8} {identifier} {str(summary)[:120]}")
    if not payload["results"]:
        lines.append("no results")
    return "\n".join(lines)


if __name__ == "__main__":
    raise SystemExit(main())
