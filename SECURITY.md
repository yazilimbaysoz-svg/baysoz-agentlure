# Security Policy — baysoz-agentlure

**Baysöz Labs** <baysozlabs@proton.me>

## Supported Versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Reporting a Vulnerability

Please report security issues privately to **baysozlabs@proton.me**.

Include:
- affected version (`agentlure --version`)
- reproduction input/file (sanitized if needed)
- expected vs actual behavior
- impact assessment

We aim to acknowledge reports within 5 business days and provide a remediation plan or status update as soon as validation is complete.

## Security Model

- The scanner is **offline** and makes no network calls.
- The scanner does **not** execute scanned content.
- Runtime dependencies are Python stdlib only.
- Findings are deterministic pattern matches, not proof of exploitation.

## Safe Use

- Review findings in context; false positives/negatives are possible.
- Treat agent instruction files as untrusted inputs in CI.
- Use SARIF gating as one control in a layered appsec program.
