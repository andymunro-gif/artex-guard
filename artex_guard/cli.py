"""ARTEX Guard command line interface.

Exit codes:
  0  scan finished, no findings at or above the chosen severity; or --verify-self passed
  1  scan finished, one or more findings
  2  error (bad arguments, missing path, unreadable rules file); or self-integrity check failed
"""
from __future__ import annotations

import argparse
import os
import json
import sys

from . import __version__
from . import integrity
from .integrity import verify_manifest, write_manifest
from .live import scan_live
from .scanner import (DEFAULT_MAX_DEPTH, DEFAULT_MAX_FILES, DEFAULT_MAX_HASH_BYTES, DEFAULT_MAX_SCAN_BYTES,
                      DEFAULT_RULES_PATH, RuleError, Scanner, filter_severity, finding_to_dict,
                      load_rules, sanitise_for_terminal, sort_findings, stats_to_dict)

EXIT_CLEAN, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="artex_guard",
        description="Offline, read-only checker for signs of ARTEX and similar agentic AI attack frameworks.",
        epilog="Exit codes: 0 clean, 1 findings, 2 error. No network calls, no telemetry.")
    p.add_argument("paths", nargs="*", help="files or folders to scan")
    p.add_argument("--live", action="store_true",
                   help="also check running process command lines and listening TCP ports (read only, "
                        "no memory reads); can be used with no paths for a live-only check")
    p.add_argument("--json", action="store_true", help="print results as JSON")
    p.add_argument("--severity", choices=["low", "medium", "high"], default="low",
                   help="only report findings at or above this severity (default: low)")
    p.add_argument("--rules", default=DEFAULT_RULES_PATH, help="path to the rules JSON file")
    p.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES, help=f"stop after this many files (default {DEFAULT_MAX_FILES})")
    p.add_argument("--max-depth", type=int, default=DEFAULT_MAX_DEPTH, help=f"maximum folder depth (default {DEFAULT_MAX_DEPTH})")
    p.add_argument("--max-scan-bytes", "--max-bytes", dest="max_scan_bytes", type=int, default=DEFAULT_MAX_SCAN_BYTES,
                   help=f"maximum bytes of text scanned per file, counted after decompression for .gz logs (default {DEFAULT_MAX_SCAN_BYTES}); --max-bytes is an alias")
    p.add_argument("--max-hash-mb", type=int, default=DEFAULT_MAX_HASH_BYTES // (1024 * 1024), help="skip SHA-256 for files larger than this many MB")
    p.add_argument("--follow-symlinks", action="store_true", help="follow symlinks (loops are still detected and skipped)")
    p.add_argument("--burst-lines", type=int, default=None, help="timestamped lines within 10 minutes that count as a burst (default 50)")
    p.add_argument("--list-rules", action="store_true", help="list loaded rules with their sources and exit")
    p.add_argument("--verify-self", action="store_true", help="check core files against MANIFEST.sha256 and exit")
    p.add_argument("--verify-manifest", metavar="PATH", help="check core files against a manifest stored elsewhere (for example read-only media)")
    p.add_argument("--write-manifest", action="store_true", help="rewrite MANIFEST.sha256 after a legitimate update, then exit")
    p.add_argument("--version", action="version", version=f"artex-guard {__version__}")
    return p


def _verify(manifest_path: str, as_json: bool) -> int:
    ok, problems, checked = verify_manifest(manifest_path, integrity.PROJECT_ROOT)
    if as_json:
        print(json.dumps({"tool": "artex-guard", "manifest": manifest_path, "ok": ok,
                          "files_checked": checked, "problems": problems}, indent=2, ensure_ascii=True))
    elif ok:
        print(f"Self-integrity OK: {checked} files match {sanitise_for_terminal(manifest_path)}")
    else:
        print(f"Self-integrity FAILED against {sanitise_for_terminal(manifest_path)}:")
        for p in problems:
            print("  " + sanitise_for_terminal(p))
    return EXIT_CLEAN if ok else EXIT_ERROR


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    if args.write_manifest:
        try:
            print(f"wrote {write_manifest()}")
            return EXIT_CLEAN
        except OSError as exc:
            print(f"error: cannot write manifest: {exc}", file=sys.stderr)
            return EXIT_ERROR
    if args.verify_self or args.verify_manifest:
        return _verify(args.verify_manifest or os.path.join(integrity.PROJECT_ROOT, "MANIFEST.sha256"), args.json)

    try:
        rules = load_rules(args.rules)
    except RuleError as exc:
        print(f"error: {sanitise_for_terminal(str(exc))}", file=sys.stderr)
        return EXIT_ERROR

    if args.list_rules:
        for r in rules["indicators"] + rules["heuristics"]:
            print(f"{r['id']:<14} {r['severity']:<6} {r['kind']:<22} {r['title']}  [{r['source_url']}]")
        print(f"IOC-HASH       -      verified_public_ioc    {len(rules['sha256'])} SHA-256 hashes")
        return EXIT_CLEAN

    if not args.paths and not args.live:
        print("error: give at least one file or folder to scan (or use --live, --list-rules or --verify-self)", file=sys.stderr)
        return EXIT_ERROR
    for name in ("max_files", "max_depth", "max_scan_bytes", "max_hash_mb"):
        if getattr(args, name) < 0:
            print(f"error: --{name.replace('_', '-')} must be zero or more", file=sys.stderr)
            return EXIT_ERROR

    scanner = Scanner(rules, max_files=args.max_files, max_depth=args.max_depth,
                      max_scan_bytes=args.max_scan_bytes,
                      max_hash_bytes=args.max_hash_mb * 1024 * 1024, follow_symlinks=args.follow_symlinks,
                      burst_lines=args.burst_lines)
    live_stats = None
    try:
        findings = scanner.scan(args.paths) if args.paths else []
        if args.live:
            live_findings, live_stats = scan_live(rules)
            findings = findings + live_findings
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return EXIT_ERROR
    except Exception as exc:  # keep the exit code contract: unexpected failure is an error
        print(f"error: scan failed: {sanitise_for_terminal(str(exc))}", file=sys.stderr)
        return EXIT_ERROR

    st = scanner.stats
    missing = [w for w in st.warnings if w.startswith("path not found:")]
    findings = sort_findings(filter_severity(findings, args.severity))
    safe = sanitise_for_terminal

    warnings = list(st.warnings) + (list(live_stats.warnings) if live_stats is not None else [])

    if args.json:
        # json.dumps with ensure_ascii escapes every control character, so JSON output is terminal safe.
        payload = {
            "tool": "artex-guard",
            "version": __version__,
            "rules_version": rules.get("version"),
            "paths": args.paths,
            "severity_filter": args.severity,
            "finding_count": len(findings),
            "findings": [finding_to_dict(f) for f in findings],
            "limits_hit": st.limits_hit,
            "warnings": warnings,
            "stats": stats_to_dict(scanner.stats),
        }
        if live_stats is not None:
            live_dict = stats_to_dict(live_stats)
            live_dict.pop("warnings", None)
            payload["live"] = dict({"enabled": True}, **live_dict)
        print(json.dumps(payload, indent=2, ensure_ascii=True))
    else:
        for f in findings:
            where = f.path + (f":{f.line}" if f.line else "")
            print(f"[{f.severity.upper():<6}] {f.rule_id:<13} {safe(where)}")
            print(f"         {safe(f.title)}")
            print(f"         evidence: {safe(f.evidence)}")
            print(f"         source: {safe(f.source)} <{safe(f.source_url)}>")
        # Warnings go to stdout so they stay next to the results, and limit warnings stand out.
        for w in warnings:
            print(f"warning: {safe(w)}")
        if st.limits_hit:
            print(f"WARNING: scan limits reached ({', '.join(st.limits_hit)}). Some content was NOT checked.")
        if args.paths or not args.live:
            print(f"Scanned {st.files_scanned} files in {st.dirs_seen} folders. "
                  f"Findings ({args.severity}+): {len(findings)}. "
                  f"Skipped: {st.skipped_symlinks} symlinks, {st.skipped_special} special files. "
                  f"Truncated: {st.truncated_files}.")
        if live_stats is not None:
            print(f"Live check ({live_stats.method}): inspected {live_stats.processes_inspected} processes, "
                  f"checked {live_stats.listening_sockets_checked} listening TCP sockets. "
                  f"Unreadable processes: {live_stats.processes_unreadable}. "
                  f"Findings ({args.severity}+): {len(findings)}.")
        if not findings:
            print("No findings at this severity. Absence of a match does not prove a system is clean.")

    if missing:
        return EXIT_ERROR
    return EXIT_FINDINGS if findings else EXIT_CLEAN
