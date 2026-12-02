# Security Invariants

Applies to any change to `docker-compose.yml`, `sandbox/`, `proxy/`, `policy/`, or
`bin/sandbox`. Do not break these. Widening access is a regression unless the user
explicitly asked for it.

1. **Mounts:** never mount `~`, `~/.ssh`, `~/.aws`, `~/.config` as a whole, host `~/.claude`
   or `~/.codex`, or the Docker socket. Dotfiles are mounted read-only, as
   specific config dirs (or allowlisted entries, like yazi's and lazygit's: never `vfs.toml` or
   lazygit's `state.yml`); nothing that names remote systems, host paths or holds credentials
   (`~/.gitconfig`, `vfs.toml`, `state.yml`). Filter at the bind mount, not in `sync-dotfiles`:
   the mount itself is readable by the agent. Only the CA *public*
   cert goes into the sandbox.
2. **Network:** the sandbox service is on `internal` only. Don't add `egress`, `ports`,
   `network_mode: host`, or `extra_hosts` to it.
3. **Non-public IP block is always on**, in every mode, and the policy file can't override
   it. `server_connect` checks every resolved IP with `is_global` and pins the connection to
   the checked IP (DNS rebinding). (mitmproxy's `block_global` option is about which
   *clients* may connect, not destinations; it is unrelated to this check.)
4. **Fail closed:** `policy/mode` must say exactly `log` (one trailing newline allowed; no
   case folding or whitespace stripping) for log mode; missing, empty,
   unreadable, invalid UTF-8 or unknown means `strict`, and a failed read is never cached.
   The host reads the mode with the same parser (`policy.py --mode`). A policy file with
   errors keeps the last good policy, and if none exists strict denies everything. Every
   addon hook fails closed on an exception (connection refused, flow killed, messages
   dropped). The addon is baked into the proxy image and loaded by `proxy/launch.py`
   (no `-s`, no live reload); if it fails to import, the proxy exits before listening, and
   the healthcheck passes only when a request to a non-public address is refused. Writes
   to `policy/` are atomic (tmp file + `mv`), because the proxy watches by (inode, mtime,
   ctime, size) through a directory bind mount.
5. **No domain fronting:** the verdict is computed on the Host header / `:authority`, which
   must equal the client SNI and the hostname the upstream connection was opened for
   (`_TARGET`). Don't match on `request.host`: after IP pinning it is an IP.
6. **Strict mode:** https on port 443 only, no IP literals, raw TCP killed, deny by default.
   Tightening applies to open connections too: WebSocket messages are re-evaluated and
   dropped, raw TCP data is dropped once the mode is strict. Don't enable hosts that fetch an
   origin chosen by the request (module mirrors like `proxy.golang.org`, `pkg.go.dev`).
7. **Container hardening:** non-root `agent` matching the host UID/GID, `cap_drop: ALL`
   (CHOWN/SETUID/SETGID only for the entrypoint, dropped via `gosu`), `no-new-privileges`,
   no sudo, pid/mem/cpu limits. No git or registry credentials in the image. The entrypoint
   runs as root with a root-owned `PATH` only; agent bin dirs are added after `gosu`. Don't
   `exec` as root into the sandbox. The proxy runs read-only, non-root, caps SETUID/SETGID
   only. Build inputs are pinned (base digest, NodeSource key fingerprint + version, Neovim
   sha256, nvm / uv / rustup sha256, CLI versions); upgrades are explicit ARG bumps.
8. **Host git never runs inside an agent-controlled repo.** Changes leave the sandbox as a
   `git bundle` imported into a host-owned clone; `sandbox check` is advisory only. Repos
   enter the same way (`sandbox in`): host git runs only in the host clone (`host_clone`
   checks it is outside `$SANDBOX_DIR`), and the bundle is streamed into the container over
   stdin. The host never writes into `$SANDBOX_DIR` (the agent could plant symlinks there).
   Default refs exclude `refs/stash` and remotes (no `--all`).
   `out` moves only refs in the host clone (local branches: create or fast-forward, never
   one checked out in a worktree, never a checkout). `git-push` pushes from the host clone,
   asks first, never forces. A CLONE found from the current directory is located by walking
   up to `.git` by hand and still goes through `host_clone`. Shell completion never runs git.
9. **Credential pinning:** requests to Anthropic/OpenAI hosts (`pins.PINNED_DOMAINS`) may
   carry only credentials whose SHA-256 is pinned (strict: 403, log: `would-deny`), so the
   agent can't use someone else's account to carry data out. Pins are learned only (a) while
   the host-written `policy/pin-window` is open, or (b) from a `TOKEN_ENDPOINTS` response to an
   unambiguous refresh / token exchange (`pins.lineage_ok`): exactly one `grant_type` from
   `LINEAGE_GRANTS`, exactly one credential field (that grant's, pinned), no other
   credential-like field of any length or name, nothing credential-like in the query, a
   single JSON object or form body, every header credential pinned. Never "all values I can
   see are pinned": the agent can read the user's pinned tokens and add its own next to them.
   Never learn from other responses (agent-controlled content), nor from a flow whose Host
   doesn't match its SNI and connection target (`_identity_mismatch`): log mode forwards such
   a request to a server the agent chose. Expiry (`TTL_DAYS`) is checked on every lookup, not
   only at startup. Token fields pinned from responses use `redact.is_sensitive`, so anything
   pinned is also redacted in the log.
   Only hashes are stored, in `state/` (proxy-only mount, 0600); tokens never go to disk or
   the log. `state/` and `policy/` must never be mounted into the sandbox.
10. **Model API guard** (`apiguard.py`): requests to provider hosts that make the provider
    fetch a request-chosen URL are denied like policy violations: `mcp_servers`, `mcp*` /
    `web_fetch*` tools, tools with `server_url` / `connector_id`, `url` content sources,
    http(s) `image_url` / `file_url`, Managed Agents endpoints. Model endpoints need an
    inspectable JSON body. Client WebSocket messages are checked too. Only the `input` of
    `*tool_use` blocks is skipped.
11. **No request streaming:** never enable `stream_large_bodies` (`launch.py` refuses it). A
    streamed request is forwarded before the `request` hook runs, and mitmproxy can switch to
    streaming mid-body. Memory is bounded by the proxy's `mem_limit` instead.
12. **Logging:** metadata only by default (`AUDIT_BODIES=0`: no bodies, URL query and
   fragment stripped; denial reasons never embed the query). mitmdump's console flow dumper is
   off (`launch.py` forces `flow_detail=0`), so `docker logs` never carries URLs;
   credential keys in queries/JSON/forms and auth headers are always redacted; the log is
   0600 in a 0700 dir. `FLOW_FILE` captures are unredacted and opt-in. SSE responses are
   streamed and teed (never buffer a whole LLM stream); WebSocket messages and TCP tunnels
   are logged.
13. **Docker inside the sandbox** (`docker-compose.dind.yml`): a separate daemon in the
    `docker` service, which runs only with `runtime: sysbox-runc`. Never `privileged`, and no
    privileged fallback when Sysbox is missing (then the file isn't used at all). `internal`
    network only, no `ports`. Bind mounts: `/workspace` and the CA public cert, nothing else
    (no host Docker socket). API on TLS :2376 with client certs only; the TLS CA key stays in
    `docker-certs-ca` (this service only), the sandbox gets only `docker-certs-client`
    read-only. The sandbox itself still has no socket, no caps, nothing new.
14. **Colima VM** (`sandbox vm`): the VM mounts only `vm_mounts` in `bin/sandbox`: the
    workspace and `ca/`, `logs/`, `state/` writable, everything else read-only. Never `~`, an
    ancestor of it, or the checkout root (a VM escape could rewrite `bin/sandbox`, which the
    host runs). `autoActivate: false` (don't take over the user's Docker context),
    `portForwarder: none`, no SSH agent forwarding. A new bind mount in compose needs a
    matching `vm_mounts` entry, or it fails on Colima.

For enforcement changes, verify as described in [testing.md](testing.md).
