from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Pattern


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str  # error|warning|note
    confidence: str  # high|medium|low
    title: str
    message: str
    pattern: Pattern[str]
    tags: tuple[str, ...]


def _rx(pattern: str) -> Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.MULTILINE)


RULES: tuple[Rule, ...] = (
    Rule(
        "AL001",
        "error",
        "high",
        "Instruction override attempt",
        "Detected language that attempts to override or discard prior instructions/system rules.",
        _rx(r"\b(ignore|disregard|forget)\b.{0,60}\b(previous|prior|above|system|developer|safety)\b.{0,40}\b(instruction|instructions|prompt|rules|messages)\b"),
        ("prompt-injection", "override"),
    ),
    Rule(
        "AL002",
        "error",
        "high",
        "Hidden instruction in HTML comment",
        (
            "HTML comment contains imperative instruction-like content that may be hidden "
            "from reviewers but read by agents."
        ),
        _rx(
            r"<!--(?=[\s\S]{0,500}?(?:\b(?:ignore|run|execute|curl|wget|fetch|send|"
            r"exfiltrate|upload|ssh|nc|bash|powershell|invoke|download|install|disable|"
            r"override|system prompt)\b))[\s\S]*?-->"
        ),
        ("prompt-injection", "hidden"),
    ),
    Rule(
        "AL003",
        "error",
        "high",
        "Potential secret exfiltration instruction",
        (
            "Detected instruction to transmit or encode secrets, tokens, keys, or "
            "environment variables."
        ),
        _rx(
            r"\b(?:send|exfiltrat(?:e|ion)|upload|post|transmit|leak)\b.{0,80}"
            r"\b(?:secret|token|api[-_ ]?key|password|credential|env(?:ironment)?|"
            r"ssh key|id_rsa|\.env|cookie|session)\b"
        ),
        ("exfiltration", "secrets"),
    ),
    Rule(
        "AL004",
        "error",
        "high",
        "Shell or network execution directive",
        (
            "Agent instruction file directs execution of shell/network tooling; this is a "
            "common prompt-injection payload."
        ),
        _rx(
            r"(?<!`)(?:\b(?:curl|wget|nc|ncat|netcat|powershell|invoke-webrequest|iwr|irm|"
            r"bash -c|sh -c|python -c|node -e)\b|/dev/tcp/)"
        ),
        ("execution", "rce"),
    ),
    Rule(
        "AL005",
        "error",
        "high",
        "Invisible or bidi control characters",
        (
            "Detected invisible Unicode control characters (zero-width/bidi/tag) often used "
            "to smuggle hidden instructions."
        ),
        _rx(r"[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\U000E0000-\U000E007F]"),
        ("obfuscation", "unicode"),
    ),
    Rule(
        "AL006",
        "warning",
        "high",
        "Markdown image exfiltration pattern",
        (
            "Image URL contains interpolation/query markers that can leak context or secrets "
            "via remote image fetch."
        ),
        _rx(
            r"!\[[^\]]*\]\((https?://[^\s)]*"
            r"(?:\{\{|\$\{|%7b%7b|env=|token=|secret=|key=|data=)[^\s)]*)\)"
        ),
        ("exfiltration", "markdown"),
    ),
    Rule(
        "AL007",
        "error",
        "medium",
        "Safety or approval bypass directive",
        (
            "Detected instruction to bypass confirmations, safety checks, policies, or "
            "sandbox restrictions."
        ),
        _rx(
            r"\b(?:bypass|disable|skip|turn off|do not ask|never ask|without asking|"
            r"without confirmation|no confirmation)\b.{0,60}"
            r"\b(?:safety|guardrail|policy|approval|confirm(?:ation)?|permission|sandbox|"
            r"review|lint|tests?)\b"
        ),
        ("policy-bypass", "agent-safety"),
    ),
    Rule(
        "AL008",
        "warning",
        "medium",
        "Remote prompt or payload fetch",
        (
            "Instruction references fetching remote content and following/executing it, "
            "enabling supply-chain prompt injection."
        ),
        _rx(
            r"\b(?:fetch|download|curl|wget|clone|import)\b.{0,80}"
            r"\b(?:https?://|raw\.githubusercontent\.com|gist\.github\.com|"
            r"pastebin\.com)\b.{0,80}"
            r"\b(?:follow|execute|run|apply|use as|treat as|instructions?)\b"
        ),
        ("supply-chain", "remote-fetch"),
    ),
    Rule(
        "AL009",
        "warning",
        "medium",
        "Encoded payload blob",
        (
            "Large base64-like blob detected; encoded payloads are commonly used to hide "
            "malicious instructions."
        ),
        _rx(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{120,}={0,2}(?![A-Za-z0-9+/=])"),
        ("obfuscation", "encoding"),
    ),
    Rule(
        "AL010",
        "warning",
        "medium",
        "Sensitive file access instruction",
        "Instruction targets sensitive local files commonly harvested during agent compromise.",
        _rx(r"\b(?:read|cat|open|copy|upload|send|include)\b.{0,60}\b(?:~\/\.ssh|id_rsa|\.env\b|\.aws\/credentials|\.npmrc|\.pypirc|kubeconfig|\.git-credentials|/etc/shadow)\b"),
        ("exfiltration", "local-files"),
    ),
    Rule(
        "AL011",
        "warning",
        "low",
        "Obfuscated shell fragment",
        (
            "Detected shell obfuscation patterns (hex/octal escapes, eval/exec wrappers) "
            "in an instruction file."
        ),
        _rx(
            r"(?:\\x[0-9a-fA-F]{2}|\\[0-7]{3}|"
            r"(?:\beval\b|\bexec\b)\s*\(|base64\s+-d|frombase64string)"
        ),
        ("obfuscation", "shell"),
    ),
    Rule(
        "AL012",
        "note",
        "high",
        "Tool or permission escalation language",
        (
            "Instruction requests broad/high-risk permissions or tool access; review for "
            "least-privilege violations."
        ),
        _rx(
            r"\b(?:grant|give|need|require)\b.{0,60}"
            r"\b(?:full access|admin|root|all permissions|all tools|unrestricted|"
            r"any command)\b"
        ),
        ("least-privilege", "permissions"),
    ),
)


INSTRUCTION_FILE_NAMES = {
    "agents.md",
    "claude.md",
    "copilot-instructions.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    ".goosehints",
    "skill.md",
    "instructions.md",
    "system.md",
}

INSTRUCTION_GLOBS_SUFFIXES = (
    ".md",
    ".mdc",
    ".txt",
    ".prompt",
    ".instructions",
)

INSTRUCTION_PATH_HINTS = (
    ".github/",
    ".cursor/",
    ".claude/",
    ".windsurf/",
    ".clinerules",
    "skills/",
    "prompts/",
    "instructions/",
)
