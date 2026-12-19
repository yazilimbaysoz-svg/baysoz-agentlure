# Changelog

All notable changes to this project will be documented in this file.

## [0.1.0] - 2026-12-19

### Added
- Initial release of `baysoz-agentlure` by Baysöz Labs <baysozlabs@proton.me>.
- Offline scanner for agent instruction/rule files (`AGENTS.md`, `CLAUDE.md`, Cursor/Copilot/Windsurf rules, skills/prompts).
- 12 deterministic detection rules for prompt-injection, hidden instructions, exfiltration, shell execution, Unicode obfuscation, policy bypass, and risky permission language.
- Text, JSON, and SARIF 2.1.0 output formats.
- CLI with `scan` and `rules` commands, `--fail-on` gating, and version/help attribution.
- Pytest suite, Ruff config, Semgrep-compatible clean source, and GitHub Actions CI.
