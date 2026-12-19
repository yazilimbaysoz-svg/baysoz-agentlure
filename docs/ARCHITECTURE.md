# Architecture — baysoz-agentlure

**Baysöz Labs** <baysozlabs@proton.me>

## Overview

`baysoz-agentlure` is an offline static oracle for agent-instruction surfaces. It scans repository instruction/rule files and emits deterministic findings in text, JSON, or SARIF 2.1.0.

## Design Goals

- **Offline & deterministic:** no network, no LLM, stable rule IDs and ordering.
- **CI-first:** exit codes for gating, SARIF output for code scanning.
- **Minimal attack surface:** Python stdlib only at runtime.
- **Auditable:** small rule table with explicit patterns and confidence.

## Components

```text
src/baysoz_agentlure/
  cli.py      -> argument parsing, command dispatch, output/exit policy
  scanner.py  -> file discovery, instruction-file classification, rule matching
  rules.py    -> deterministic rule definitions (ID, severity, confidence, regex)
  sarif.py    -> SARIF 2.1.0 document builder
  __main__.py -> python -m entry
```

## Data Flow

1. `cli.scan` receives paths.
2. `scanner.discover_paths` expands files/directories.
   - default: only known agent instruction surfaces (`AGENTS.md`, `CLAUDE.md`, Cursor/Copilot/Windsurf rules, skills/prompts).
   - `--all-files`: scan every regular file under inputs.
3. `scanner.scan_text` applies each regex rule and records file/line/column/snippet.
4. Findings are sorted deterministically by `(path, line, column, rule_id)`.
5. `cli` renders text/JSON/SARIF and exits based on `--fail-on` threshold.

## Rule Model

Each rule contains:

- `rule_id`: stable identifier (`AL001`...)
- `severity`: `error|warning|note`
- `confidence`: `high|medium|low`
- `title/message`: human explanation
- `pattern`: compiled regex
- `tags`: classification tags

## Trust Boundaries

- **Input:** untrusted repository files (may contain malicious prompt payloads).
- **Processing:** local regex matching only; no code execution, no shelling out, no remote fetch.
- **Output:** report files/stdout; SARIF contains snippets for reviewer context.

## Security Considerations

- Symlinks are skipped during discovery to avoid accidental traversal surprises.
- Files are read as UTF-8 with replacement fallback; binary/non-text noise is tolerated.
- Regexes are bounded/simple and run over local files; no external data sources.
- The tool reports indicators; it does not prove exploitability.

## Extensibility

Add a rule in `rules.py` and a corresponding test. SARIF rule descriptors are generated from the same rule table, keeping CLI, JSON, and SARIF in sync.
