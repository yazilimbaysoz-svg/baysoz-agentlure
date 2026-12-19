from __future__ import annotations

from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any

from . import __version__
from .rules import RULES
from .scanner import Finding

SEVERITY_TO_LEVEL = {
    "error": "error",
    "warning": "warning",
    "note": "note",
}


def _rule_descriptor(rule: Any) -> dict[str, Any]:
    return OrderedDict(
        [
            ("id", rule.rule_id),
            ("name", rule.rule_id),
            ("shortDescription", {"text": rule.title}),
            ("fullDescription", {"text": rule.message}),
            ("defaultConfiguration", {"level": SEVERITY_TO_LEVEL.get(rule.severity, "warning")}),
            (
                "properties",
                {
                    "confidence": rule.confidence,
                    "tags": list(rule.tags),
                    "security-severity": {"error": "8.5", "warning": "6.0", "note": "3.0"}.get(
                        rule.severity, "5.0"
                    ),
                },
            ),
        ]
    )


def to_sarif(findings: list[Finding], tool_name: str = "baysoz-agentlure") -> dict[str, Any]:
    results = []
    for f in findings:
        results.append(
            OrderedDict(
                [
                    ("ruleId", f.rule_id),
                    ("level", SEVERITY_TO_LEVEL.get(f.severity, "warning")),
                    (
                        "message",
                        {"text": f"{f.title}: {f.message}"},
                    ),
                    (
                        "locations",
                        [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.path},
                                    "region": {
                                        "startLine": f.line,
                                        "startColumn": f.column,
                                        "snippet": {"text": f.snippet},
                                    },
                                }
                            }
                        ],
                    ),
                    ("properties", {"confidence": f.confidence, "tags": list(f.tags)}),
                ]
            )
        )

    run = OrderedDict(
        [
            (
                "tool",
                {
                    "driver": OrderedDict(
                        [
                            ("name", tool_name),
                            ("version", __version__),
                            ("informationUri", "https://github.com/yazilimbaysoz-svg/baysoz-agentlure"),
                            ("organization", "Baysöz Labs"),
                            ("rules", [_rule_descriptor(r) for r in RULES]),
                        ]
                    )
                },
            ),
            (
                "invocations",
                [
                    {
                        "executionSuccessful": True,
                        "endTimeUtc": datetime.now(timezone.utc).isoformat(),
                    }
                ],
            ),
            ("results", results),
        ]
    )
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [run],
    }
