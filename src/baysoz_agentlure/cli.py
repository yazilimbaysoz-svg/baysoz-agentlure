from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from . import __author__, __email__, __version__
from .rules import RULES
from .sarif import to_sarif
from .scanner import discover_paths, scan_paths


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agentlure",
        description=(
            "baysoz-agentlure: offline agent-instruction and rule-file prompt-injection oracle. "
            f"By {__author__} <{__email__}>."
        ),
    )
    p.add_argument(
        "--version",
        action="version",
        version=f"agentlure {__version__} ({__author__} <{__email__}>)",
    )
    sub = p.add_subparsers(dest="command", required=True)

    scan = sub.add_parser(
        "scan",
        help="Scan agent instruction/rule files for prompt-injection indicators",
    )
    scan.add_argument("paths", nargs="+", help="Files or directories to scan")
    scan.add_argument(
        "--format",
        choices=["text", "json", "sarif"],
        default="text",
        help="Output format",
    )
    scan.add_argument("--output", "-o", help="Write report to file instead of stdout")
    scan.add_argument(
        "--all-files",
        action="store_true",
        help="Scan all text-like files, not just known instruction files",
    )
    scan.add_argument(
        "--fail-on",
        choices=["none", "warning", "error"],
        default="error",
        help="Exit non-zero threshold",
    )
    scan.add_argument("--list-rules", action="store_true", help="List rules and exit")

    rules_cmd = sub.add_parser("rules", help="List detection rules")
    rules_cmd.add_argument("--format", choices=["text", "json"], default="text")
    return p


def _severity_rank(sev: str) -> int:
    return {"note": 1, "warning": 2, "error": 3}.get(sev, 0)


def _should_fail(findings, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = _severity_rank(fail_on)
    return any(_severity_rank(f.severity) >= threshold for f in findings)


def _render_text(findings) -> str:
    if not findings:
        return "No findings. Scanned agent instruction surfaces cleanly."
    lines = []
    for f in findings:
        lines.append(
            f"{f.severity.upper()} {f.rule_id} {f.path}:{f.line}:{f.column} "
            f"{f.title} :: {f.snippet}"
        )
    errors = sum(1 for f in findings if f.severity == "error")
    warnings = sum(1 for f in findings if f.severity == "warning")
    notes = sum(1 for f in findings if f.severity == "note")
    lines.append(
        "Summary: "
        f"{len(findings)} findings (error={errors}, warning={warnings}, note={notes})"
    )
    return "\n".join(lines)


def _render_rules_text() -> str:
    lines = []
    for r in RULES:
        lines.append(f"{r.rule_id} [{r.severity}/{r.confidence}] {r.title}")
    return "\n".join(lines)


def _emit(text: str, output: str | None) -> None:
    if output:
        with open(output, "w", encoding="utf-8") as fh:
            fh.write(text)
            if not text.endswith("\n"):
                fh.write("\n")
    else:
        sys.stdout.write(text + ("\n" if not text.endswith("\n") else ""))


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        if args.format == "json":
            payload = [
                {
                    "id": r.rule_id,
                    "severity": r.severity,
                    "confidence": r.confidence,
                    "title": r.title,
                    "message": r.message,
                    "tags": list(r.tags),
                }
                for r in RULES
            ]
            _emit(json.dumps(payload, indent=2, ensure_ascii=False), None)
        else:
            _emit(_render_rules_text(), None)
        return 0

    if args.command == "scan":
        if args.list_rules:
            _emit(_render_rules_text(), None)
            return 0
        paths = discover_paths(args.paths, scan_all=args.all_files)
        findings = scan_paths(paths)
        if args.format == "json":
            report = {
                "tool": "baysoz-agentlure",
                "version": __version__,
                "vendor": f"{__author__} <{__email__}>",
                "scanned_files": [p.as_posix() for p in paths],
                "findings": [f.to_dict() for f in findings],
                "summary": {
                    "total": len(findings),
                    "error": sum(1 for f in findings if f.severity == "error"),
                    "warning": sum(1 for f in findings if f.severity == "warning"),
                    "note": sum(1 for f in findings if f.severity == "note"),
                },
            }
            _emit(json.dumps(report, indent=2, ensure_ascii=False), args.output)
        elif args.format == "sarif":
            _emit(json.dumps(to_sarif(findings), indent=2, ensure_ascii=False), args.output)
        else:
            header = f"baysoz-agentlure {__version__} — {__author__} <{__email__}>"
            body = _render_text(findings)
            _emit(header + "\n" + body, args.output)
        return 1 if _should_fail(findings, args.fail_on) else 0

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
