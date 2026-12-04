# Security and egress policy

## What is enforced

- By default `/workspace` is a project-scoped Docker named volume, not a host bind mount.
  On macOS it stays in the Docker VM. Opt-in `SANDBOX_WORKSPACE=bind` mounts only
  `$SANDBOX_DIR` (default `~/sandbox`) read-write at `/workspace`. The
  wrapper resolves it and refuses `/`, `~` or any ancestor of it, this checkout, and paths
  overlapping `~/.ssh`, `.aws`, `.config`, `.gnupg`, `.claude`, `.codex`, `.docker`, `.kube`,
  `Library`.
- nvim, tmux, tmux-which-key, lazygit and yazi config are mounted read-only and copied into
  the container's home on start (`sync-dotfiles` re-copies). Plugin data lives in the `nvim-data` volume.
  yazi gets only `yazi.toml keymap.toml theme.toml init.lua package.toml plugins/ flavors/`
  (not `vfs.toml`: it names remote hosts and SSH keys); lazygit gets only `config.yml` (not
  `state.yml`: it lists your host repo paths); tmux-which-key gets only `config.yaml` (the
  prefix-Space menu your tmux.conf links into the plugin). Your delta/diff git settings are
  baked into the image; `~/.gitconfig` itself is not copied. Office and video previews in
  yazi stay empty (libreoffice/ffmpeg aren't installed).
- The sandbox container has no network route except the proxy; DNS for external names
  doesn't resolve either. Ignoring `HTTP_PROXY` just fails.
- The proxy only connects to **globally routable IPs**: your Mac (`host.docker.internal`),
  LAN/RFC1918, loopback, link-local/metadata, CGNAT and the proxy itself are refused. The
  check runs on the resolved IP and the connection is pinned to it (defeats DNS rebinding).
  Refusals are logged as `"type":"blocked"`.
- Egress mode, `strict` (default) or `log`; see below.
- Bash history persists in the `shell-history` volume.
- The agents are told they run in a sandbox ([`sandbox/agent-instructions.md`](../sandbox/agent-instructions.md)):
  what is blocked, to commit on a branch and leave pushing to you, to report refused hosts
  instead of working around them. Claude Code gets it as the managed
  `/etc/claude-code/CLAUDE.md` (root-owned); Codex at the top of `~/.codex/AGENTS.md`, rewritten
  on every start (your own text below the block is kept). This is guidance only: the proxy and
  the container enforce the rules either way. Edit the file, then `sandbox rebuild`.
- Runs as non-root `agent`, zero effective capabilities, `no-new-privileges`, no sudo,
  no Docker socket, CPU/mem/pid limits. The root entrypoint uses a root-owned `PATH` only.
- The proxy is capped at 4 GB of memory and 2 CPUs. It buffers every body whole, because a
  streamed request would reach the server before the policy sees it, so an oversized transfer
  gets the proxy restarted rather than slowing your Mac.
- The proxy runs non-root on a read-only filesystem with its addon baked into the image. If
  the addon fails to load, the proxy exits instead of forwarding; its healthcheck passes only
  when a request to a private address is actually refused.
- No SSH keys or git credentials: commits work, push does not. Repos go in with
  `sandbox in` and commits come out with `sandbox out`, both as git bundles; host git
  never runs inside `~/sandbox` (see [development workflow](workflows.md)).
- If `/Library/Application Support/ClaudeCode/managed-settings.json` exists on the host
  (company policy), it is mounted into the sandbox so the same Claude Code policy applies.

### Why bundles, not a shared repository

A bare "exchange" repository that both sides use looks simpler, but host git would then run
in a directory the agent can write:

- `git push` into it runs `git receive-pack` there, as you. That runs the repository's own
  hooks (`pre-receive`, `update`, `post-receive`, `reference-transaction`, ...) and config.
- Host-side `git -c core.hooksPath=/dev/null` doesn't help: git doesn't pass `-c` options
  (or `GIT_CONFIG_*`) to the process it starts on the other side of a local-path push or
  fetch.
- Even with hooks off, config such as `core.alternateRefsCommand`,
  `receive.denyCurrentBranch=updateInstead` with filters or `core.fsmonitor`, and auto-gc can
  run commands. Read-only `config` and
  `hooks/` don't help either: `commondir`, alternates and includes point git elsewhere.
- Fetching from it is safer, because `upload-pack` avoids most of that, but git's own
  SECURITY section warns that its attack surface "is large" and recommends serving untrusted
  repositories as another user.
- Git's `safe.directory` check doesn't help: the agent runs with your UID, so its files are
  yours.

So the agent's git produces a bundle inside the container, as the agent user, and host git only
reads that stream into a clone you own, with fsck on: the same position as fetching from an
untrusted server. Nothing the agent writes is ever a repository that host git opens.
Transfers are incremental within that model: `out` tells the container which commits the
clone has (ids of its remote-tracking refs), and `in` asks the sandbox repo which ones it has.
Either way only commit ids cross, and what the agent answers can only make its own transfer
bigger or fail, never change what host git runs or where.

## Egress modes

```sh
sandbox mode                 # show
sandbox mode log             # switch live for 1 hour: no restart, sessions keep running
sandbox mode log 30m         # or 2h, 1d (at most 7d), forever (until `sandbox mode strict`)
sandbox mode strict
```

`policy/mode` must say exactly `log` (lowercase, optionally one trailing newline) for log
mode. Missing, empty, unreadable or anything else (`LOG`, ` log `) means strict, and `sandbox
mode` reads it with the proxy's own parser. Log mode also ends by itself: `policy/mode-until`
holds the time (`sandbox mode log` writes it; `SANDBOX_LOG_MODE_FOR` changes the default 1
hour), and the proxy compares it with its clock on every request, so egress goes back to
strict without anything having to run on your Mac. A missing, malformed or past time, or one
more than 7 days ahead, means strict. `sandbox mode` shows the time left. The proxy's clock
is the Docker VM's: `sandbox mode log` warns if it is more than 2 minutes off. Switching to strict
also applies to connections that are already open: WebSocket messages are re-checked and
dropped, raw TCP tunnels stop carrying data.

- **`log`**: any public host is allowed and everything is logged. Each request is also
  checked against the strict policy and tagged `"verdict":"would-deny"`, so log mode is a
  dry run. Before switching, run `sandbox policy-report` to see what strict mode would break.
  What strict mode would refuse is still size-limited, so log mode can't carry a bulk upload:
  at most 1 MiB per request or connection (body, URL and headers; WebSocket and raw TCP data
  per connection), and 16 MiB in total per rolling hour, across all hosts. Over either, the
  proxy answers 403 or cuts the connection, with the reason in the log. The proxy reserves
  bytes in `state/uploads.sqlite3` before forwarding, so restarting it preserves the budget;
  a storage error refuses traffic that needs a reservation.
  A host name strict mode doesn't know counts too, before the proxy looks it up: the lookup
  itself carries the name to that domain's DNS servers, even if the connection is then refused.
  `SANDBOX_LOG_UPLOAD_MAX_KB` / `SANDBOX_LOG_UPLOAD_HOUR_MB` change them (then `sandbox up
  proxy`). Traffic strict mode allows (model APIs with your pinned credentials, registries)
  never counts.

The agent can ask the proxy for the mode (`curl http://sandbox-mode.invalid/`: `strict`, or
`log, ends in N min`); its instructions tell it to end every reply with a warning while log
mode is on. That tells it nothing it couldn't find out by trying a host.

It can also read the policy before trying a host, so it doesn't probe or ask you for rules
that exist (both read-only, answered by the proxy without any lookup or upstream connection,
and not logged as egress):
- `curl http://sandbox-mode.invalid/policy`: the rules in force now, strict.policy and
  local.policy merged, one per line in the file syntax, grouped by file and group. Groups that
  are off and expired temporary rules are left out; temporary ones show the time left. No
  comment from the files is copied, so notes there stay yours (hosts and group names in
  `local.policy` are visible to the agent: don't name anything there you want kept from it).
- `curl -sG -d method=POST --data-urlencode url=https://host/path http://sandbox-mode.invalid/check`:
  one line, `allow <rule>` or `deny <reason>`, the strict verdict whatever the mode (like
  `sandbox policy-test`). Private addresses, pinned credentials and the model API guard are
  checked only on the real request.

The agent can also **end** log mode early (`curl -X POST http://sandbox-mode.invalid/strict`),
and is told to once the work that needed it is done. It can never start log mode:
- The proxy answers that address itself, and the only change it accepts there is "strict":
  any other method or path (except the reads above) gets a 403, logged as `blocked` (it shows in `sandbox denied`).
- The proxy can't write the mode at all: `policy/` is mounted read-only in it and isn't in
  the sandbox. "Ended" goes to `state/mode-ended` instead (the proxy-only state directory),
  as a copy of `policy/mode-until`. While the copy matches, log mode counts as over. It can
  only turn log into strict, never the reverse, and the next `sandbox mode log` writes a new
  end (and removes the file), so it starts a fresh log mode.
- `sandbox mode` then shows `strict (log mode ended from the sandbox)`.
- **`strict`**: only the **host + HTTP method + URL path** combinations in
  [`policy/strict.policy`](../policy/strict.policy) are allowed. Everything else gets a 403 with
  the reason, or is refused at connect time if the host isn't listed. Only HTTPS on port 443
  is allowed, raw TCP tunnels are cut off, and the Host header must match the TLS SNI and the
  connection target (no domain fronting).

The policy is read-only (GET/HEAD) everywhere except where a write is unavoidable:

| Group | Allows | Notably denied |
|---|---|---|
| anthropic | reads on the Claude hosts; writes only on the paths Claude Code uses (`/v1/messages`, telemetry, feature flags, OAuth token/revoke, saving the `/model` choice), docs, downloads | other write endpoints (files, batches, sharing, account changes), `storage.googleapis.com` |
| openai | reads on `api.openai.com` and `chatgpt.com/backend-api/**`; writes only on the model endpoints (`/v1/responses`, `/backend-api/codex/responses`, and `/compact` etc. below them); `auth.openai.com` login and refresh | other writes: Codex web search (`/backend-api/codex/alpha/search`), ChatGPT conversations (they can browse), GPT Actions, ChatGPT apps and connectors (`/backend-api/ps/mcp`), Codex cloud tasks and environments (`/backend-api/wham/...`), share links, files, Chat Completions, Codex telemetry; rest of chatgpt.com |
| github | browse, clone/fetch (`git-upload-pack`), LFS download, raw files, releases, `api.github.com` GET | push (`git-receive-pack`), API writes and GraphQL, gists, `uploads.github.com`, packages, ghcr.io |
| npm | installs, `npm audit` | publish, unpublish, login |
| python | pypi.org, files.pythonhosted.org, conda channels | `upload.pypi.org`, any POST |
| java | Maven Central | publishing |
| neovim | mason registry, open-vsx, Eclipse downloads (jdtls) (lazy.nvim uses github) | |
| rust | crates.io and rustup | publishing |
| go (**off**) | Go module proxy, checksum DB, toolchains, pkg.go.dev | off because a GET for `proxy.golang.org/evil.com/<data>/@v/list` makes Google fetch an attacker's origin; use vendored modules or `GOPROXY=direct` via github |
| docs | ~55 first-party documentation sites (languages, frameworks, databases, tools), GET only (for Claude's WebFetch) | user-content hosts like `*.readthedocs.io`, `*.github.io` |
| docs-cloud | AWS, GCP, Azure, Kubernetes, Helm, Terraform docs; Terraform/OpenTofu registries and HashiCorp releases; GET only | cloud APIs (`*.amazonaws.com` etc.) |
| dockerhub (**off**) | image pulls from inside: the sandbox's Docker daemon (Colima), crane, skopeo; hub.docker.com | push; off because anyone can own a namespace and read its pull reports; to enable, copy its rules into `policy/local.policy` ([Docker inside the sandbox](workflows.md#docker-inside-the-sandbox-testcontainers)) |
| connectors (**off**) | `mcp-proxy.anthropic.com`: your claude.ai connectors (Drive, Gmail, Slack, ...) | off because Anthropic's servers deliver connector writes outside this proxy; to use them, add `mcp-proxy.anthropic.com *` to `policy/local.policy` |
| *your own* (`policy/local.policy`) | your company's domains, anything added with `sandbox allow`; gitignored, never committed | hosts on private IPs (still blocked by the non-public-address rule) |

The proxy merges two files live (rules are a union): the shipped `policy/strict.policy` and
your own `policy/local.policy`, which is optional and gitignored. Put company or private hosts
in the local file, so they never end up in a commit. For example:

```
[company]
example.com              GET,HEAD
*.example.com            GET,HEAD
```

Editing either file: changes apply live. A file with errors is ignored, its last good
version stays active, and a `policy_error` record is logged. `[group] off` only switches off
groups in the same file: to drop a shipped group, edit `strict.policy`; to use a shipped group
that is off, copy its rules into `local.policy`.

```sh
sandbox policy-check                                          # validate, rules per group
sandbox policy-test POST https://github.com/o/r/git-receive-pack   # DENY + reason
sandbox policy-report [N]       # blocked / would-be-blocked, grouped, optionally last N log lines
sandbox policy-selftest         # policy engine + credential-pinning tests, in the proxy
```

When the agent hits a site that isn't listed (e.g. a WebFetch of a search result):

```sh
sandbox denied [N]                        # hosts refused / would be refused, newest first, with the cause
sandbox allow docs.example.com            # read-only (GET,HEAD), all paths; live
sandbox allow api.example.com GET '/v1/**'    # narrower: methods and path globs
sandbox allow --for 30m static.example.org GET,HEAD '/dist/**'   # temporary: ends by itself
sandbox unallow docs.example.com
```

`allow` appends to the `[local]` group of `policy/local.policy` (creating the file if
needed), validates the result, and rolls back if it doesn't parse. With `--for DURATION`
(30m, 2h, 1d; at most 7d) the rule carries `until=EPOCH`: the proxy checks it against its own
clock on every request and connection, so a one-off dependency fetch needs neither log mode
nor cleanup afterwards. An expired rule stays in the file but never matches; the next
`allow` / `unallow` drops it. `sandbox status` lists the temporary rules and the time left. A
rule more than 7 days ahead is a parse error. The proxy needs its image rebuilt
(`sandbox up proxy`) before it accepts `until=`; until then `allow --for` is refused
("Policy unchanged"). Allowing `*` methods prints a warning: that host can then
receive data. Destinations refused for being private (VPN/intranet) aren't listed, because
`allow` can't override the non-public-address block.

`denied` sorts each refusal by its cause and ends with next steps: for a host or path that
isn't in the policy, the `sandbox policy-test` command for the last request and the narrowest
`sandbox allow --for 30m` rule (writes are flagged); for a credential that isn't pinned,
`sandbox login`; for the model API guard and the fixed network rules (ports, IP literals, raw
TCP, domain fronting), a note that no `allow` changes them; and refused telemetry, which needs
nothing.
The agents are told the same: explain what failed and why the task needs it, and suggest a
rule only when the refusal points to a missing one.

### Approving a refused destination

Two ways to add the missing rule without reading the log yourself:

```sh
sandbox denied --pick [N]   # numbered refusals with the narrowest rule; pick, then 30m or permanent
sandbox approve             # while it runs: hold such requests until you answer (strict mode)
```

`denied --pick` lists the distinct refusals in the last N log lines (default 5000) that a
rule would fix, newest first, each with the narrowest rule `proxy/approve.py` proposes: an
unknown host gets `HOST GET,HEAD`; a method or path refused on a known host gets that method
and the path, or its first one or two segments plus `/**` when it is longer (`POST
/o/r/git-receive-pack` -> `github.com POST /o/r/**`). It never proposes `*` methods; edit
the rule yourself (`sandbox allow`) if you want more. Refusals no rule changes (IP literals,
other ports, private addresses and DNS failures, credential not pinned, model API guard,
domain fronting, upload limits) are listed apart, unnumbered. You type the numbers and a
duration (Enter: 30 min, `p`: permanent), and each rule goes through `sandbox allow`
(validated by the proxy's parser, written atomically to `policy/local.policy`). Hostnames and
paths come from the agent's requests: they are printed with control characters removed.

`sandbox approve` is a watcher you run in a spare terminal. While it runs, it keeps
`policy/approve-window` open (an epoch second, rewritten every 10 s to now + 30 s, removed
when it exits; the proxy treats a missing, malformed, past, or more than 120 s ahead value as
closed and reads it on every check). While the window is open and the mode is strict, the
proxy **holds** a request that only a missing rule refuses, instead of refusing it:

- What may be held: an upstream connection to a *hostname* on port 443 that isn't in the
  policy, and an https request on 443 that `Policy.check` refuses (host or method/path not
  listed). Never held: IP literals, other ports, plain http, raw TCP, private addresses and
  DNS failures (the name isn't even resolved while held), credentials that aren't pinned, the
  model API guard, a Host that doesn't match the SNI or connection target, suspicious paths,
  methods no rule can name, the healthcheck, `sandbox-mode.invalid`, and anything in log mode.
- The proxy logs a `held` record (host, port, method, path without the query, reason, a
  random id), then re-reads the policy every 0.5 s for up to `SANDBOX_APPROVE_HOLD_SECONDS`
  (default 30, 1-120; `sandbox up proxy` after changing it). If a rule now allows it, it logs
  `held-allowed` and the request continues; when the time is up, the window closes or the
  client goes away, it is refused exactly as before (the `blocked` / `http` record carries
  `"held": true` and the outcome).
- A hold only delays: afterwards the proxy evaluates the connection or request again from
  scratch (address check, identity, pinning, model API guard), so approving a rule never
  skips a check. At most 8 requests are held at once, 3 per host; beyond that they are
  refused right away (`"hold": "not held: ..."` in the record).
- The watcher tails the audit log for `held` records and shows each with the proposed rule:
  `y` allows it for 30 minutes, `p` permanently, `e` lets you type another rule (checked
  before it is written), `n` or Enter skips it. It rings the terminal bell, and on macOS also
  posts a notification (the request's text is passed to `osascript` only as an argument,
  never as script). Requests held while you answer wait their turn; one that is no longer
  held is still shown, since the rule helps the agent's retry.

The sandbox can't open the window or answer: `policy/` is not mounted in it at all, and the
proxy mounts it read-only, so only the host writes `approve-window` and `local.policy`. The
agent only sees a request that takes longer (up to the hold time) before it succeeds or gets
the usual refusal. Without `sandbox approve` running, nothing is held and refusals are
immediate, as before.

Claude's WebSearch runs on Anthropic's servers and works in strict mode; only opening the
results goes through this list. Codex's web search does not work in strict mode: Codex 0.173
sends it to `chatgpt.com/backend-api/codex/alpha/search`, whose `open` command makes OpenAI
fetch any URL the request names, so the endpoint is refused. The hosted `web_search` tool in
a model request is refused too unless it says `"external_web_access": false`.

If strict mode blocks a Codex request, run `sandbox denied` and review the endpoint before adding a rule.

## Credential pinning (your accounts only)

The policy can't tell accounts apart: a prompt-injected agent could send your code to
`api.anthropic.com/v1/messages` with an *attacker's* API key or OAuth token, and the
attacker reads it from their account. So requests to Anthropic and OpenAI hosts may carry
only credentials the proxy has pinned. Anything else gets a 403 in strict mode (tagged
`would-deny` in log mode). Requests without credentials pass.

```sh
sandbox login            # open a 5-minute login window (sandbox login 10 for 10 min)
                         # now, in the sandbox: log in, or start claude / codex once
sandbox login close      # close it as soon as you're done
sandbox pins             # pinned credentials (hash prefix, how, host, first/last use)
sandbox pins clear       # forget all pins (restarts the proxy); then log in again
```

- **Window:** every credential sent to these hosts while it's open is pinned, plus the
  tokens the login returns. Don't leave it open while an agent works.
- **Refresh:** outside the window, tokens are learned only from a plain refresh (or Codex's
  token exchange) made with a pinned token and nothing else. So your own logins renew
  themselves. A code exchange, a refresh with someone else's token, or a refresh request with
  any extra credential field returns tokens that are refused.
- **Stored:** only SHA-256 hashes, in `state/pins.json` (0600, mounted into the proxy only).
  Log records show the first 12 hex digits of the hash. Pins unused for 60 days expire.
  Tokens never go to the log; with the credential vault on (below), the real tokens are kept
  in `state/vault.json`, also proxy-only.

For a 403 "credential not pinned", see [first login and recovery](setup.md#first-login-and-recovery).

## Credential vault and secrets

Pinning stops the agent from using *someone else's* account. The vault stops it from holding
*yours*: a token the agent can read is a token a prompt injection can try to carry out (log
mode, a model reply, a commit). With the vault on, the sandbox only ever holds placeholders;
the proxy adds the real credential on the way out.

```sh
sandbox up proxy                              # apply the default vault setting
sandbox pins                                  # pins, then vault entries (hash, family, host, last use)

printf '%s' "$TOKEN" | sandbox secret set GH api.github.com   # or type it: read without echo
sandbox secret list                           # names, placeholders and hosts, never values
sandbox secret rm GH
```

**Vault (Claude Code and Codex logins), on by default.** When a token endpoint
(Claude's or Codex's OAuth token URL, the Console API-key endpoint) answers, the proxy pins the
tokens as before, stores them in `state/vault.json` (0600, proxy-only) and rewrites the JSON
so the client gets placeholders, every other field unchanged. A placeholder looks like the
token it stands for, so clients keep working: a JWT keeps its header and claims (expiry,
account id) and gets a random signature; an opaque token keeps its prefix (`sk-ant-oat01-`,
`sk-proj-`, ...) followed by `ptn` and at least 43 random characters. When a request carries a
placeholder in `Authorization`, a cookie or an API-key header, or as the `refresh_token` /
`subject_token` of a token refresh, the proxy swaps in the real value, but only:

- toward the provider that issued it (Anthropic: `anthropic.com`, `claude.ai`, `claude.com`;
  OpenAI: `openai.com`, `chatgpt.com`), anywhere else it stays a worthless placeholder;
- on https port 443 with Host, TLS SNI and connection target all agreeing (no fronting);
- when the strict policy allows the request: a request it refuses, including what log mode
  forwards as `would-deny`, goes out with the placeholder;
- never in request bodies other than that refresh field, nor in URLs or WebSocket messages
  (a provider could echo them back to the agent).

The swapped-in token still has to be pinned, so the login rules above are unchanged. A token
response the proxy can't parse and rewrite is refused with a 502, and token responses are never
streamed, so a real token can't slip through. Existing logins migrate on their next refresh:
the client sends its real refresh token (pinned), and gets placeholders back. Placeholders
unused for 60 days expire (log in again). Setting `SANDBOX_CREDENTIAL_VAULT=0` for each `sandbox up` stops new placeholders; the ones
already issued keep working. `sandbox pins clear` empties the vault too. Any value other than
`0`/`1` (or `on`/`off`, `true`/`false`) means off, with a `vault` warning record in the log.

**Secrets (any other host).** `sandbox secret set NAME HOST...` stores a credential in
`secrets/NAME` on your computer (0700 dir, 0600 file), mounted read-only into the proxy only.
The agent writes `portunus-secret-NAME` where the credential goes: a whole header value, after
`Bearer ` (or another scheme), as user or password of Basic auth, or in an API-key header. The
proxy substitutes it only on requests to the listed hosts (`*.example.com` means any
subdomain, as in the policy) that the policy allows, with the same Host/SNI/target check. A
secret doesn't open anything: to let the agent push with a GitHub token you still need to
`sandbox allow` the write. A host-provided secret counts as pinned on Anthropic/OpenAI hosts
(e.g. an API key for `api.anthropic.com`). Changes apply live; an unreadable or invalid file is
skipped (logged as `vault_error`).

The audit log never shows values or placeholders: records say `"substituted": [{"kind":
"vault", "sha256": "<12 hex>"}]` or `{"kind": "secret", "name": "GH"}`, and the header a value
went into is redacted. `FLOW_FILE` captures are unredacted and contain the real values.

## Model API guard

The model APIs accept data by design, and credential pinning keeps that data in your own
account. But some API features make Anthropic's or OpenAI's *servers* connect to a URL named
in the request. That connection happens outside this proxy, so an injected agent could put
your code into the URL or hand it to an MCP server it picked. Requests using these features
are refused (403 in strict mode, `would-deny` in log mode):

| Feature | Refused when the request contains |
|---|---|
| remote MCP | `mcp_servers`, `mcp_toolset` / `mcp` tools, tools with `server_url` or `connector_id` |
| server-side fetch | `web_fetch_*` tools |
| URL content | image/document blocks with a `url` source; `image_url` / `file_url` set to an http(s) URL |
| hosted agents | Anthropic Managed Agents endpoints (`/v1/agents`, `/v1/sessions`, ...) |
| live web access (OpenAI) | `web_search*` tools without `"external_web_access": false` (Codex `web_search = "live"`) |
| other WebSockets (OpenAI) | a WebSocket upgrade anywhere but the model endpoints (`/backend-api/codex/responses`, `/v1/responses`, `/v1/realtime`) |

Claude Code and Codex don't need any of these. Claude's web search, code execution, base64 images
and file uploads to your own account still work. The check also covers message batches and
Codex's WebSocket messages. A model request whose body isn't inspectable JSON is refused.

## Audit logs

`logs/http-audit.jsonl`: one line per request, metadata only by default: timestamp, method,
URL without its query string (the parameter names go in `query_keys`), status, headers, body
sizes, policy verdict. WebSocket messages and TCP tunnels get their own records.
Credential headers (`Authorization`, cookies, API keys, `*-token`...) are always redacted.

Body capture is opt-in: `AUDIT_BODIES=1 sandbox up` records the first 64 KB of each body
(SSE streams are teed so streaming still works) and keeps query strings. Token-like fields
(`access_token`, `refresh_token`, `code`, `client_secret`, `password`, `*_token`...) are
redacted in JSON, form bodies and query strings. Binary bodies are stored as base64 and are
not redacted.

```sh
jq -r .host logs/http-audit.jsonl | sort | uniq -c | sort -rn     # who did it talk to
jq 'select(.host=="api.anthropic.com") | .req_body.text' logs/http-audit.jsonl   # AUDIT_BODIES=1
```

Full-fidelity capture (large: hundreds of MB from one plugin install) is opt-in:
`FLOW_FILE=+/logs/flows.mitm sandbox up`, then browse with `sandbox web`. **This file is
unredacted**: it contains OAuth and API tokens. Delete it when done.

`logs/`, `ca/`, `state/` and `secrets/` are kept at 0700 and their files at 0600 (except the
public CA cert), and all four are gitignored. The proxy rotates the log at 100 MB and keeps 5 old files
(`http-audit.jsonl.1` is the newest). Change this with `AUDIT_ROTATE_MB` and `AUDIT_KEEP` in
`docker-compose.yml`. `sandbox logs`, `denied` and `policy-report` read only the current file.

## Caveats

1. **Host git is the escape hatch in bind mode or an old host workspace.** Don't run host git, or open host IDEs that run
   git/tasks automatically, inside `$SANDBOX_DIR`; use `sandbox in` and `sandbox out`. A shell
   prompt that shows git status runs git as soon as you `cd` there (a shell guard that makes
   git refuse to run there is in [workflows.md](workflows.md)). `sandbox check` is
   advisory: the agent can change the repo right after it runs. Review imported commits,
   including CI config, before pushing: pushing runs the branch's CI with your repository's
   secrets, and checking it out or building it runs its hooks, build scripts and editor or
   agent config on your Mac. `out` and `git-push` list such files, as a pointer, not a review.
2. Anything inside the sandbox is readable by the agent, including the Claude/Codex tokens in
   the volumes, unless the [credential vault](#credential-vault-and-secrets) is on: then they
   hold placeholders, and the real tokens stay in the proxy's `state/vault.json` (logins made
   before turning it on switch over at their next refresh). Even then the agent can use your
   logins through the proxy, just not take them elsewhere. Company and personal logins share
   one sandbox. If you need them separated, run
   a second copy of this checkout with its own `COMPOSE_PROJECT_NAME`, e.g.
   `COMPOSE_PROJECT_NAME=agent-portunus-personal sandbox up`
   (set it every time, e.g. in a shell alias; if using bind mode also use a separate `SANDBOX_DIR`). The project name keeps containers, volumes
   and image tags apart, and on Colima gives the copy its own VM (`sandbox vm start` with the
   same variables). `bin/sandbox` refuses to run when the project name already belongs to
   another checkout: its containers, or its login volumes after `sandbox down` (the owner
   checkout is recorded on the Docker daemon in a `<project>_checkout-owner` volume). Volumes
   created before that record existed have no owner; if they are this checkout's, claim them
   once with `SANDBOX_CLAIM=1 sandbox status`.
3. In `log` mode, exfiltration to public hosts is detectable after the fact, not prevented.
   In `strict` mode, the channels left are the ones that must accept data: the model APIs
   (`api.anthropic.com`, `chatgpt.com/backend-api`, `api.openai.com`), and connectors or
   Docker Hub pulls if you turn them on. Credential pinning keeps that data in *your* accounts, and the model API
   guard refuses the known features that make a provider fetch a URL. What remains: the guard
   is a list of known features, so a provider feature it doesn't know could still fetch a URL
   (on the model endpoints, the only writes the policy allows on these hosts); and
   anything your own account can do through these APIs, an injected agent can do too.
   GET-only hosts can still carry data in URLs, but only to sites whose request logs an
   attacker can't read; that is why user-content hosts are excluded.
4. Claude's WebSearch runs on Anthropic's servers, outside the proxy: the queries (which the
   agent writes) reach the search provider. Codex's web search is refused (see the policy table).
5. Tools that pin certificates or ignore proxy env vars will fail (visibly, as `tls_failed`
   records) rather than bypass the log.
6. Company device monitoring still sees this traffic: Docker Desktop's (and Colima's) traffic
   goes out through the Mac's network.
