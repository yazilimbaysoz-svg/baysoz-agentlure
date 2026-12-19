# Plan — baysoz-agentlure

Built by Baysöz Labs <baysozlabs@proton.me>.

## v0.1.0 (this release)

- [x] Define agent-instruction file discovery for AGENTS/CLAUDE/Cursor/Copilot/Windsurf/skill surfaces.
- [x] Implement deterministic regex rule engine with stable IDs.
- [x] Detect override, hidden HTML comments, exfiltration, shell/network execution, invisible Unicode, markdown image exfil, policy bypass, remote prompt fetch, encoded blobs, sensitive file access.
- [x] Emit text, JSON, and SARIF 2.1.0.
- [x] CI-friendly exit codes (`--fail-on`).
- [x] Pytest coverage for scanner and CLI.
- [x] Ruff + Semgrep clean gates.

## v0.2.0

- [ ] Add YAML policy allowlist/waivers for accepted findings.
- [ ] Add JSON schema for JSON report.
- [ ] Add fixture corpus from real-world red-team samples (sanitized).
- [ ] Add `--ignore-path` and config file support.

## v0.3.0

- [ ] Add language-aware parsing for Markdown/code fences to reduce false positives.
- [ ] Add MCP manifest cross-check mode (pair with baysoz-mcpshade findings).
- [ ] Add GitHub Action reusable workflow.
- [ ] Add baseline/diff mode for PR-only regressions.
