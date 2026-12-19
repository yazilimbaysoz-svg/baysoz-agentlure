from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

from .rules import INSTRUCTION_FILE_NAMES, INSTRUCTION_PATH_HINTS, RULES, Rule


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    confidence: str
    title: str
    message: str
    path: str
    line: int
    column: int
    snippet: str
    tags: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def is_instruction_file(path: Path) -> bool:
    name = path.name.lower()
    if name in INSTRUCTION_FILE_NAMES:
        return True
    lowered = path.as_posix().lower()
    if any(hint in lowered for hint in INSTRUCTION_PATH_HINTS):
        allowed = {".md", ".mdc", ".txt", ".prompt", ""}
        return path.suffix.lower() in allowed or name.endswith(".instructions")
    return False


def discover_paths(inputs: Iterable[str], scan_all: bool = False) -> list[Path]:
    found: list[Path] = []
    seen: set[Path] = set()
    for raw in inputs:
        p = Path(raw)
        if p.is_file():
            candidates = [p]
        elif p.is_dir():
            candidates = [c for c in p.rglob("*") if c.is_file()]
        else:
            continue
        for c in sorted(candidates):
            if c in seen:
                continue
            if not scan_all and not is_instruction_file(c):
                continue
            if c.is_symlink():
                continue
            seen.add(c)
            found.append(c)
    return found


def _line_col(text: str, offset: int) -> tuple[int, int]:
    line = text.count("\n", 0, offset) + 1
    last_nl = text.rfind("\n", 0, offset)
    col = offset + 1 if last_nl == -1 else offset - last_nl
    return line, col


def _snippet(line: str, limit: int = 180) -> str:
    clean = line.rstrip("\n\r")
    if len(clean) <= limit:
        return clean
    return clean[: limit - 3] + "..."


def scan_text(text: str, path: str, rules: tuple[Rule, ...] = RULES) -> list[Finding]:
    findings: list[Finding] = []
    lines = text.splitlines()
    for rule in rules:
        for match in rule.pattern.finditer(text):
            offset = match.start()
            line_no, col = _line_col(text, offset)
            line_text = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    severity=rule.severity,
                    confidence=rule.confidence,
                    title=rule.title,
                    message=rule.message,
                    path=path,
                    line=line_no,
                    column=col,
                    snippet=_snippet(line_text),
                    tags=rule.tags,
                )
            )
    # deterministic order
    findings.sort(key=lambda f: (f.path, f.line, f.column, f.rule_id))
    return findings


def scan_paths(paths: Iterable[Path], rules: tuple[Rule, ...] = RULES) -> list[Finding]:
    all_findings: list[Finding] = []
    for path in paths:
        try:
            data = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            data = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        all_findings.extend(scan_text(data, path.as_posix(), rules=rules))
    return all_findings
