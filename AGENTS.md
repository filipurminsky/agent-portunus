# AGENTS.md

Guidance for AI agents working on this repository. User-facing docs are in `README.md`.

A Docker sandbox for running Claude Code and Codex. The agent container sees only
`$SANDBOX_DIR` (default `~/sandbox`) at `/workspace`, and its only way to the internet is a
TLS-intercepting mitmproxy container that audit-logs every request and enforces an egress
policy (`log` or `strict` mode, switched live).

**This is security tooling.** A change that "just makes it work" by widening access is a
regression unless the user explicitly asked for it. Read
[security invariants](docs/agents/security-invariants.md) before touching
`docker-compose.yml`, `sandbox/`, or `proxy/`.

## Layout

| Path | Role |
|---|---|
| `docker-compose.yml` | two networks: `internal` (sandbox + proxy, `internal: true`) and `egress` (proxy only) |
| `sandbox/Dockerfile`, `entrypoint.sh`, `sync-dotfiles` | Ubuntu 24.04 image, non-root `agent`, CA install, read-only dotfile copy |
| `proxy/Dockerfile`, `launch.py`, `healthcheck.py` | proxy image: addon baked in, launcher (no `-s`, no reload, exits if the addon fails), enforcement-proving healthcheck |
| `proxy/audit.py` | mitmproxy addon: connect gatekeeper, policy enforcement, revocation, JSONL audit log |
| `proxy/policy.py` | pure policy parser/matcher, file reloaders, CLI (`--check`, `--test`, `--mode`) |
| `proxy/redact.py` | stdlib-only credential redaction for URLs, JSON, form bodies |
| `proxy/apiguard.py` | stdlib-only model-API guard: refuses remote MCP, web_fetch, URL sources, hosted agents |
| `proxy/pins.py` | stdlib-only credential pinning: which credentials a request carries, login window, hash store |
| `proxy/test_policy.py` | unittest suite for `policy.py`, `redact.py`, `pins.py` and the shipped policy (runs on the host) |
| `proxy/test_audit.py` | pinning tests through the real addon hooks; needs mitmproxy, runs in the proxy container |
| `policy/strict.policy` | curated allowlist (committed, public): no company/personal hosts |
| `policy/local.policy` | the user's own hosts (company domains, `sandbox allow`); optional, gitignored, merged live |
| `policy/mode` | runtime state `log`/`strict` (missing/invalid = strict), written by the host, gitignored |
| `policy/pin-window` | login window end (epoch s), written by `sandbox login`, gitignored |
| `state/pins.json` | SHA-256 hashes of pinned AI credentials; proxy-only mount, gitignored |
| `bin/sandbox` | host-side bash wrapper for everything (up, shell, mode, allow, denied, import, ...) |
| `bin/selftest.sh` | `sandbox selftest [--modes]`: end-to-end checks of the running stack, audit log as oracle |
| `logs/`, `ca/`, `bundles/` | audit log, proxy CA private key, exported git bundles; gitignored, never commit or print keys |

## Quick checks (no containers needed)

```sh
python3 proxy/test_policy.py          # policy engine + shipped-policy expectations
bash -n bin/sandbox                   # wrapper syntax
bin/sandbox policy-check              # validate strict.policy
```

With the stack running, `bin/sandbox selftest` checks the invariants end to end.

## Always

- Don't commit unless asked. Never commit `logs/`, `ca/`, `state/`, `policy/mode`,
  `policy/local.policy`, `policy/pin-window`, `.managed.override.yml`, or `bundles/`.
- The repository is public: no company names, internal hosts, personal paths or emails in
  committed files. User-specific hosts go in `policy/local.policy`.

## Detailed instructions

- [Security invariants](docs/agents/security-invariants.md): mounts, network, IP block,
  fail-closed, domain fronting, hardening, logging
- [Editing the strict policy](docs/agents/strict-policy.md): format and what may be allowed
- [Code conventions](docs/agents/conventions.md): bash 3.2, Python, pinned versions, docs sync
- [Testing and verification](docs/agents/testing.md): container checks, restart rules
