# Security Invariants

Applies to any change to `docker-compose.yml`, `sandbox/`, `proxy/`, `policy/`, or
`bin/sandbox`. Do not break these. Widening access is a regression unless the user
explicitly asked for it.

1. **Mounts:** never mount `~`, `~/.ssh`, `~/.aws`, `~/.config` as a whole, host `~/.claude`
   or `~/.codex`, or the Docker socket. Dotfiles are mounted read-only, as
   specific config dirs (or allowlisted entries, like yazi's, lazygit's and tmux-which-key's: never `vfs.toml` or
   lazygit's `state.yml`); nothing that names remote systems, host paths or holds credentials
   (`~/.gitconfig`, `vfs.toml`, `state.yml`). Filter at the bind mount, not in `sync-dotfiles`:
   the mount itself is readable by the agent. Only the CA *public*
   cert goes into the sandbox. `/workspace` is a project-scoped named volume by default,
   with the local driver and no bind options. Only explicit `SANDBOX_WORKSPACE=bind`
   may mount the validated host workspace directory. The agent must never select the mode.
2. **Network:** the sandbox service is on `internal` only. Don't add `egress`, `ports`,
   `network_mode: host`, or `extra_hosts` to it.
3. **Non-public IP block is always on**, in every mode, and the policy file can't override
   it. `server_connect` checks every resolved IP with `is_global` and pins the connection to
   the checked IP (DNS rebinding). (mitmproxy's `block_global` option is about which
   *clients* may connect, not destinations; it is unrelated to this check.)
4. **Fail closed:** `policy/mode` must say exactly `log` (one trailing newline allowed; no
   case folding or whitespace stripping) for log mode, and `policy/mode-until` must hold a
   future epoch second (at most 7 days ahead) or exactly `never`, checked against the clock
   on every request (`policy._expire`), so log mode ends without any write; missing, empty,
   unreadable, invalid UTF-8 or unknown means `strict`, and a failed read is never cached.
   The host reads the mode with the same parser (`policy.py --mode`). Temporary rules
   (`until=EPOCH`, `sandbox allow --for`) are checked against the proxy's clock in
   `Policy.rules_for` on every request and connection, never only at load; an `until` more
   than 7 days ahead is a parse error, an expired one is not (the file stays valid). A
   policy file with errors keeps the last good policy, and if none exists strict denies everything. Every
   addon hook fails closed on an exception (connection refused, flow killed, messages
   dropped). The addon is baked into the proxy image and loaded by `proxy/launch.py`
   (no `-s`, no live reload); if it fails to import, the proxy exits before listening, and
   the healthcheck passes only when a request to a non-public address is refused. Writes
   to `policy/` are atomic (tmp file + `mv`), because the proxy watches by (inode, mtime,
   ctime, size) through a directory bind mount.
5. **No domain fronting:** the verdict is computed on the Host header / `:authority`, which
   must equal the client SNI and the hostname the upstream connection was opened for
   (`_TARGET`). Don't match on `request.host`: after IP pinning it is an IP.
6. **Log mode is size-limited:** what strict mode would refuse is forwarded only within
   `uploads.UploadLimit` (per request / connection, and per rolling hour across all
   destinations; client->server bytes: HTTP body + URL + headers, WebSocket messages, raw
   TCP). Refused traffic doesn't count, except the DNS lookup: in log mode `server_connect`
   charges the name of a host strict mode doesn't know before resolving it (the query leaves
   even if the connection is then refused); strict mode never resolves such names. The
   rolling total lives in the proxy-only state directory and survives restarts. A failed
   reservation refuses the traffic. Strict-allowed traffic never counts. An invalid setting
   means the default, never "no limit". `http://sandbox-mode.invalid/` is answered by
   the proxy itself, before any policy check or upstream connection: `GET /` the mode,
   `POST /strict` ends log mode, and two reads (GET/HEAD, not logged as egress, no DNS or
   upstream connection): `/policy` renders the rules in force (`Policy.render`: active rules
   of groups that are on, never comments from the files) and `/check?method=&url=` gives the
   strict verdict for one request (`Policy.check_url`, input validated, bounded replies).
   Everything else there is a 403. **The sandbox can only tighten the mode**: nothing there may
   start or extend log mode. The proxy mounts the policy directory read-only and writes the "ended"
   marker only to `/state/mode-ended` (a copy of mode-until; `policy._ended` may only turn
   log into strict). If the write fails it holds in memory until mode-until is rewritten.
   **Strict mode:** https on port 443 only, no IP literals, raw TCP killed, deny by default.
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
   Volume-mode repo paths are validated and resolved inside the container as the agent;
   `check` also runs there, and remains advisory. Do not expose the volume on the host.
   Default refs exclude `refs/stash` and remotes (no `--all`).
   `out` moves only refs in the host clone (local branches: create or fast-forward, never
   one checked out in a worktree, never a checkout). `git-push` pushes from the host clone,
   asks first, never forces. A CLONE found from the current directory is located by walking
   up to `.git` by hand and still goes through `host_clone`. Shell completion never runs git.
   No host git against any repository directory the agent can write: no shared or "exchange"
   bare repo, no `git fetch ~/sandbox/...` (receive-pack runs its hooks, `-c` doesn't reach
   the other side; see security.md "Why bundles"). Branch names are agent-chosen: rev
   arguments and printed commands use full refnames (`refs/remotes/origin/B`, never
   `origin/B`: a local branch of that name wins), and `local_risk` keeps a branch out of
   `refs/heads/` if it would shadow a remote, `sandbox/`, a tag, `HEAD` or a commit id, or
   differs from another branch only in case (one file on macOS). `out` never moves or creates
   the default branch, imports only the branches asked for, and caps the bundle
   (`SANDBOX_BUNDLE_MAX_MB`). Text from the container (git and hook output, ref names, paths)
   reaches the terminal only through `sanitize`. Transfers are incremental, never by running
   git against the other side's repository: `out` sends the container only commit ids of the
   clone's remote-tracking refs and verifies the bundle in the clone; `in` uses what the
   sandbox repo reports (validated ids, refnames) only to leave things out. A ref whose
   commit is a prerequisite or reachable from one is silently dropped by `git bundle`, so
   such refs never go in the bundle (`out`: set from the listing, the commit already in the
   clone; `in`: those prerequisites are left out). `export` stays self-contained.
   `git-push` refuses agent branch names that are case twins of a remote branch or tags,
   and commits that contain a pinned credential (`pins.find_pinned`, no override) or a
   gitleaks finding (`--allow-leaks`). An incomplete scan, including a failed installed
   scanner, stops the push. gitleaks runs from an empty directory with
   `--ignore-gitleaks-allow`: the scanned content must not be able to configure its scanner.
   `out` refuses, and `up` warns, if host git imports a bundle that fsck must refuse
   (`git_fsck_ok`, cached per git binary and version).
   **Signing on push** (`sign_plan` / `sign_apply`; on with the clone's `commit.gpgsign`, or
   `--sign`): host git only, in the host clone, with the user's own signer. No key or signing
   agent enters the sandbox. Nothing is signed before the user confirms the push, so a refused
   or declined push costs no signature. The preview and the scans run on the planned copies.
   A signed copy must equal the reviewed commit except for parents, committer and the
   signature: tree, author line, other headers and message are compared byte for byte. A
   mismatch stops the push; it never falls back to pushing unsigned or changed content.
   Signatures the agent made are never verified: no gpg or ssh-keygen runs on agent data, and
   every commit not on the remote is signed anew. Only copies that carry a signature are
   reused, matched by their content without it, and only from the remote's tracking refs and
   `refs/sandbox-signed/*` (written only by `sign_apply`), never from `refs/remotes/sandbox/*`.
   With signing, `out` points the local branch at the planned copies and `git-push` moves it to
   the pushed signed tip. Beyond a fast-forward, `local_branch` may move B only *from* a commit
   whose content the target carries (the planned tip, or `sandbox/B`), never from anything
   else. The other guards are unchanged: never checked out, never the default branch,
   `local_risk`.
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
   `state/pins.json` holds only hashes (proxy-only mount, 0600). Real tokens are on disk only
   in `state/vault.json` (credential vault, invariant 16), never in the log, never in the
   sandbox. `state/`, `policy/` and `secrets/` must never be mounted into the sandbox.
10. **Model API guard** (`apiguard.py`): requests to provider hosts that make the provider
    fetch a request-chosen URL are denied like policy violations: `mcp_servers`, `mcp*` /
    `web_fetch*` tools, tools with `server_url` / `connector_id`, `url` content sources,
    http(s) `image_url` / `file_url`, Managed Agents endpoints. Model endpoints need an
    inspectable JSON body. Client WebSocket messages are checked too. Only the `input` of
    `*tool_use` blocks is skipped. On OpenAI hosts (`OPENAI_HOSTS`): `web_search*` tools need
    `external_web_access` exactly `false` (live search opens pages the conversation names), and a
    WebSocket upgrade (a GET, so the policy allows it) only on `OPENAI_WEBSOCKET_ENDPOINTS`.
    The policy allows OpenAI writes only on the model endpoints: elsewhere they make OpenAI act
    outside the proxy (ChatGPT browsing, GPT Actions, connectors, Codex cloud tasks).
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
    network only, no `ports`. Same workspace volume as the sandbox (or same explicit bind),
    plus the CA public cert, nothing else
    (no host Docker socket). API on TLS :2376 with client certs only; the TLS CA key stays in
    `docker-certs-ca` (this service only), the sandbox gets only `docker-certs-client`
    read-only. The sandbox itself still has no socket, no caps, nothing new.
14. **Colima VM** (`sandbox vm`): the VM mounts only `vm_mounts` in `bin/sandbox`: the
    `ca/`, `logs/`, `state/` writable (workspace only in explicit bind mode), everything
    else read-only. Never `~`, an
    ancestor of it, or the checkout root (a VM escape could rewrite `bin/sandbox`, which the
    host runs). `autoActivate: false` (don't take over the user's Docker context),
    `portForwarder: none`, no SSH agent forwarding. A new bind mount in compose needs a
    matching `vm_mounts` entry, or it fails on Colima. The mount checks (`sandbox vm`,
    `sandbox up`, selftest) ignore one VM mount: the read-only anchor Sysbox makes
    (`/var/lib/sysbox/ro-anchors/<id>/...`) for the `docker` service's
    `./ca/mitmproxy-ca-cert.pem` bind, and only if it is read-only and comes from the `ca/`
    share. Don't widen that to other anchors. A new read-only file bind into the `docker`
    service makes a new anchor, which `vm_actual_mounts` must allow by name.
15. **Hold-and-approve** (`approve.py`, audit.py `Hold`): a refusal may be *held* only while
    the host-written `policy/approve-window` is open (`sandbox approve`; one epoch second;
    missing, malformed, past or more than `WINDOW_MAX` ahead = closed; read on every check,
    never cached), only in strict mode, and only when a policy rule could lift it: a hostname
    on port 443 unknown to the policy (`server_connect`, before any DNS lookup), or a
    `Policy.check` refusal of an https request on 443 whose Host matches SNI and target.
    Never hold IP literals, other ports, plain http, raw TCP, private-address / DNS failures,
    pin failures, model API guard denials, domain-fronting mismatches, suspicious paths, the
    healthcheck, `sandbox-mode.invalid`, or anything in log mode. `Hold` runs before `Audit`
    and only waits: it never sets a verdict, and `Audit` then evaluates from scratch (address
    block, identity, pins, guard). Holds are capped (`MAX_HOLDS`, `MAX_HOLDS_PER_HOST`) and
    time-limited (`APPROVE_HOLD_SECONDS`, clamped 1..120, invalid = default); a failure in
    `Hold` fails closed like every hook. The proxy never writes the window or a rule
    (`policy/` is read-only there and absent from the sandbox), so the sandbox can't approve
    anything; rules come only from the host (`sandbox approve` / `denied --pick` use the
    `allow` path: validation, lock, atomic write). Agent-chosen text (hosts, paths) reaches
    the terminal only sanitized, and `osascript` gets it only as an argv item.

16. **Credential vault and secrets** (`vault.py`): with `CREDENTIAL_VAULT=1` every response
    of a `TOKEN_ENDPOINTS` POST (any status, any trust) is pinned as in invariant 9 and then
    rewritten so the client gets placeholders; real tokens go to `state/vault.json` (0600,
    atomic writes, corrupt = empty, entries unused for `TTL_DAYS` dropped). A response that
    can't be parsed and rewritten, or where a token would survive (e.g. inside another
    string), is replaced by a 502: a real token never reaches the client in vault mode. Token
    endpoint responses are never streamed (`responseheaders`). The vault is enabled by default. An explicit off setting or an
    invalid value (logged with a warning) stops new placeholders; existing ones are still
    swapped back. Host secrets live in `secrets/NAME` (0700 dir, 0600 files, written atomically
    by `sandbox secret`), mounted read-only into the proxy only (and read-only in `vm_mounts`).
    Substitution (`_substitute`, first thing in `request` after the mode endpoint) happens only
    on https:443 when Host == SNI == connection target (`_identity_mismatch(require_target=True)`:
    an unknown target means no substitution), only in credential headers (`credential_header`:
    Authorization, Cookie, key/token/auth-named headers; never Proxy-Authorization) and, on
    token endpoints, in the single unambiguous `LINEAGE_GRANTS` body field; never in other
    bodies, URLs or WebSocket messages (a provider could echo them). A vault placeholder is
    swapped only toward the provider family that issued it, a secret only toward its hosts
    (policy host syntax). Substitution never changes the verdict: `_evaluate` runs on the real
    values, and a request it doesn't allow (log mode's would-deny too) is sent with the
    placeholders put back. Substituted vault tokens still need their pin; only host secrets
    count as pinned. Log records carry `pins.short` hashes of real values or secret names,
    never values or placeholders, and headers a value was substituted into are redacted.

For enforcement changes, verify as described in [testing.md](testing.md).
