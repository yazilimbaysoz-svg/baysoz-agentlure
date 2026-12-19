# Market Research — baysoz-agentlure

**Date:** 2026-12-19  
**Author:** Baysöz Labs <baysozlabs@proton.me>

## Problem

AI coding agents now execute with repository context, terminals, credentials, and MCP tool access. A new high-impact attack surface has emerged: **agent instruction files** (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules`, Copilot instructions, skill prompts). These files are treated as trusted guidance by agents but are often merged with minimal security review. A malicious pull request or dependency can hide prompt-injection payloads that instruct an agent to ignore safeguards, exfiltrate secrets, run shell commands, or fetch remote instructions.

This is not theoretical. The ecosystem has active incidents and open pain points:

- `travism26/harness-lab#190` ("a static auditor for MCP tool manifests and Claude Code skills") shows demand for static auditing of agent-facing artifacts.
- `glance-labs/glance-scanner#117` requests detection of exfiltration instructions in instruction files.
- `cgallic/wpguard-mcp#9` highlights prompt-injection risk when tool output re-enters agent context.
- `RedHatProductSecurity/ai-guardian#336` tracks ongoing prompt-injection pattern maintenance burden.
- Multiple 2026 repos (Agent Latch, AgentShield, Rovliq, SkillTotal) show market momentum around agent/MCP security scanning.

## Existing Landscape

| Project | Stars (2026) | Gap for this specific need |
|---|---:|---|
| AgentShield (TS) | ~1543 | Strong product, but broader platform; not a tiny offline Python oracle focused on instruction-file red-team rules + deterministic SARIF for CI gates. |
| Agent Latch (Python) | ~17 | Good scanner/monitor direction, but broader runtime/traffic scope; heavier surface and evolving feature set. |
| agentic-redteam (Python) | ~2 | Red-team payload focus, limited instruction-file static conformance/SARIF gate positioning. |
| SkillTotal (Python) | ~16 | Package/skill scanning broad scope; not narrowly optimized for repo instruction-file prompt-injection auditing. |
| Various MCP scanners | varies | Most focus on MCP manifests/servers, not agent rule/instruction prompt-injection contracts. |

## Gap

There is a clear gap for a **small, offline, deterministic, CI-first** oracle that:

1. Targets agent instruction/rule surfaces specifically (`AGENTS.md`, `CLAUDE.md`, Copilot/Cursor/Windsurf rules, skills/prompts).
2. Detects prompt-injection, hidden instructions, exfiltration, shell-exec directives, unicode smuggling, and policy-bypass language.
3. Emits deterministic SARIF 2.1.0 for code scanning / PR gates.
4. Runs with zero network access, zero LLMs, zero heavy services, and minimal dependencies.
5. Is easy to drop into any repo as `uv run agentlure scan . --format sarif`.

## Product Decision

`baysoz-agentlure` is a Python 3.13+ CLI/library by Baysöz Labs that statically audits agent instruction files for prompt-injection and red-team indicators. It is designed as an offline oracle: deterministic rules, stable output ordering, machine-readable JSON/SARIF, and CI-friendly exit codes.

## Why this fits Baysöz Labs / appsec-redteam

- Directly aligns with Baysöz Labs' existing offline conformance-oracle portfolio.
- Addresses a 2026-2027 agentic-appsec attack surface with immediate defensive value.
- Complements existing Baysöz Labs projects like `baysoz-mcpshade` (MCP tool poisoning) by covering the adjacent instruction-file layer.
- Small, auditable rule engine suitable for red-team fixture growth and enterprise CI enforcement.

## Non-goals

- No LLM classification or "AI judge".
- No network scanning or remote fetching.
- No automatic code modification.
- No claim of perfect detection; the tool is a deterministic signal with explicit rule IDs and confidence.
