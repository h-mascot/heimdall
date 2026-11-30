# Heimdall — Vision

A security scanner for AI agent skills. Your agent runs with high privileges,
API keys, and filesystem access; Heimdall inspects skills and toolkits for
malicious patterns *before* installation — pattern rules plus AI narrative
analysis for the threats rules can't name.

## Who it serves

Anyone installing third-party agent skills. The default today is
`git clone` and hope; Heimdall is the pre-install check.

## What works today

- `skill-scan --analyze ./target-skill` CLI with context-aware rule scanning.
- AI-powered narrative analysis layer for advanced threats.
- Python 3.10+, MIT, OpenClaw-compatible packaging.

## Roadmap

- [ ] Gate real installs: wire Heimdall into the skill-install path
- [ ] Grow the malicious-pattern corpus from captured real-world samples
- [ ] Publish: package and docs for external users
