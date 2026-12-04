# AGENTS.md

Guidance for AI agents working on this repository. The [README](README.md) contains the quick start and links to the user guides in `docs/`.

A Docker sandbox for running Claude Code and Codex. The agent's workspace at
`/workspace` defaults to a project-scoped Docker named volume. With
`SANDBOX_WORKSPACE=bind`, the workspace comes from `$SANDBOX_DIR` (default
`~/sandbox`). The agent's only way to the internet is a
TLS-intercepting mitmproxy container that audit-logs every request and enforces an egress
policy (`log` or `strict` mode, switched live). On macOS it runs on Docker Desktop or on a
dedicated Colima VM (`sandbox vm`), which mounts only what the stack needs and adds Sysbox so
the agent can have its own Docker daemon.

**This is security tooling.** A change that "just makes it work" by widening access is a
regression unless the user explicitly asked for it. Read
[security invariants](docs/agents/security-invariants.md) before touching
`docker-compose*.yml`, `sandbox/`, `proxy/`, `policy/`, or `bin/sandbox`.

## Layout

| Path | Role |
|---|---|
| `docker-compose.yml` | two networks: `internal` (sandbox + proxy, `internal: true`) and `egress` (proxy only); project name = `COMPOSE_PROJECT_NAME` (set by `bin/sandbox`, default `agent-portunus`) |
| `docker-compose.dind.yml` | `docker` service (on `internal` too): Docker daemon for the agent under Sysbox; added only when the daemon has `sysbox-runc` |
| `sandbox/Dockerfile`, `entrypoint.sh`, `sync-dotfiles` | Ubuntu 24.04 image, non-root `agent`, CA install, read-only dotfile copy |
| `sandbox/push-help` | in the image: prints the host commands (`sandbox out` / `git-push`) for the agent's branches |
| `sandbox/yazi-tmux-popup` | in the image: yazi wrapper for the tmux config's prefix-y popup (cd's the origin pane on quit) |
| `sandbox/agent-instructions.md` | what the agents are told about the sandbox: `/etc/claude-code/CLAUDE.md` + top of Codex's `AGENTS.md`; keep in sync with what the policy and `bin/sandbox` do |
| `proxy/Dockerfile`, `launch.py`, `healthcheck.py` | proxy image: addon baked in, launcher (no `-s`, no reload, exits if the addon fails), enforcement-proving healthcheck |
| `proxy/audit.py` | mitmproxy addon: connect gatekeeper, policy enforcement, revocation, JSONL audit log |
| `proxy/policy.py` | pure policy parser/matcher (temporary `until=` rules on its own clock), file reloaders, CLI (`--check`, `--test`, `--temporary`, `--mode`) |
| `proxy/redact.py` | stdlib-only credential redaction for URLs, JSON, form bodies |
| `proxy/apiguard.py` | stdlib-only model-API guard: refuses remote MCP, web_fetch, URL sources, hosted agents, OpenAI live web search and off-endpoint WebSockets |
| `proxy/uploads.py` | stdlib-only log-mode upload limits (per request/connection, per hour) |
| `proxy/pins.py` | stdlib-only credential pinning: which credentials a request carries, login window, hash store |
| `proxy/approve.py` | stdlib-only hold-and-approve: approve-window reader, which refusals may be held, hold caps, narrowest-rule proposals, CLI for `denied --pick` / `approve` (`--pick`, `--propose`, `--check-rule`) |
| `proxy/vault.py` | stdlib-only credential vault (placeholders for Claude/Codex tokens) and host secrets (`portunus-secret-NAME`): placeholder format, token response rewrite, header / token-body substitution, stores |
| `proxy/test_policy.py` | unittest suite for `policy.py`, `redact.py`, `pins.py`, `uploads.py`, `apiguard.py`, `approve.py`, `vault.py` (imports `test_vault.py`) and the shipped policy (runs on the host) |
| `proxy/test_vault.py` | `vault.py` unit tests, run as part of `test_policy.py` |
| `proxy/test_audit.py` | pinning, hold-and-approve and vault tests through the real addon hooks; needs mitmproxy, runs in the proxy container |
| `policy/strict.policy` | curated allowlist (committed, public): no company/personal hosts |
| `policy/local.policy` | the user's own hosts (company domains, `sandbox allow`); optional, gitignored, merged live |
| `policy/mode` | runtime state `log`/`strict` (missing/invalid = strict), written by the host, gitignored |
| `policy/pin-window` | login window end (epoch s), written by `sandbox login`, gitignored |
| `policy/approve-window` | approve window end (epoch s, now+30, refreshed every 10 s; missing/invalid/past/>120 s ahead = closed), written only by `sandbox approve` while it runs (tmp file `.approve-window.tmp`, lock `.approve.lock/`), gitignored |
| `policy/mode-until` | when log mode ends (epoch s or `never`; missing/invalid/past = strict), written by `sandbox mode log`, gitignored |
| `state/pins.json` | SHA-256 hashes of pinned AI credentials; proxy-only mount, gitignored |
| `state/vault.json` | credential vault: real Claude/Codex tokens behind the sandbox's placeholders (`SANDBOX_CREDENTIAL_VAULT=1`); proxy-only mount, 0600, gitignored |
| `secrets/` | host secrets written by `sandbox secret set` (0700, files 0600); read-only in the proxy only, never in the sandbox; gitignored |
| `state/uploads.sqlite3` | rolling log-mode upload counts by second, shared across proxy restarts; proxy-only mount, gitignored |
| `state/mode-ended` | written by the proxy when the agent ends log mode (`POST http://sandbox-mode.invalid/strict`): copy of mode-until; removed by `sandbox mode`; gitignored |
| `bin/sandbox` | host-side bash wrapper for everything (up, shell, mode, allow, denied [--pick], approve, in, out, git-push, vm, ...); `vm_mounts` = what the Colima VM sees |
| `completions/_sandbox` | zsh completion; never runs git (reads dir names and ref files) |
| `bin/selftest.sh` | `sandbox selftest [--modes]`: end-to-end checks of the running stack, audit log as oracle |
| `logs/`, `ca/`, `bundles/` | audit log, proxy CA private key, exported git bundles; gitignored, never commit or print keys |

## Quick checks (no Docker needed)

```sh
python3 proxy/test_policy.py          # policy engine + shipped-policy expectations (+ vault.py)
bash -n bin/sandbox                   # wrapper syntax
python3 proxy/policy.py --check policy/strict.policy   # validate the shipped policy
```

`bin/sandbox policy-check` validates `strict.policy` + `local.policy` with the proxy's Python,
so it needs a Docker daemon (on Colima: the VM running).

With the stack running, `bin/sandbox selftest` checks the invariants end to end.

## Always

- Don't commit unless asked. Never commit `logs/`, `ca/`, `state/`, `secrets/`, `policy/mode`,
  `policy/mode-until`, `policy/local.policy`, `policy/pin-window`, `policy/approve-window`
  (and its `.approve-window.tmp`), `.managed.override.yml`, or `bundles/`.
- The repository is public: no company names, internal hosts, personal paths or emails in
  committed files. User-specific hosts go in `policy/local.policy`.

## Detailed instructions

- [Security invariants](docs/agents/security-invariants.md): mounts, network, IP block,
  fail-closed, domain fronting, hardening, pinning, logging, Docker inside the sandbox
  (Sysbox only), Colima VM mounts, credential vault and secrets
- [Editing the strict policy](docs/agents/strict-policy.md): format and what may be allowed
- [Code conventions](docs/agents/conventions.md): bash 3.2, Python, pinned versions, docs sync
- [Testing and verification](docs/agents/testing.md): container checks, restart rules
