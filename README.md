# agent-portunus

A guarded harbour for AI coding agents. Docker sandbox for running Claude Code and Codex with
access only to `~/sandbox`. Its only way out is an inspecting proxy with an allowlist, an
audit log, credential pinning and bundle-only git.

*Portunus was the Roman god of keys, doors and harbours: what came in or left port passed
him.*

```mermaid
flowchart LR
  subgraph host["Mac host"]
    ws["~/sandbox"]
    dot["~/.config/{nvim,tmux,lazygit,yazi}"]
    pol["policy/ and state/"]
    log[("logs/http-audit.jsonl")]
  end

  subgraph vm["Docker Desktop VM"]
    subgraph internal["internal network: no route outside"]
      sb["sandbox<br/>Ubuntu 24.04<br/>claude / codex"]
      px["proxy<br/>mitmproxy<br/>TLS inspection + policy"]
    end
  end

  inet(("internet"))

  ws -- "read-write, /workspace" --> sb
  dot -- "read-only" --> sb
  sb -- "HTTP(S) via proxy only" --> px
  pol -- "rules, mode, pins" --> px
  px -- "egress network,<br/>policy-checked" --> inet
  px -- "every request" --> log
```

## Usage

```sh
ln -s ~/git/agent-portunus/bin/sandbox ~/.local/bin/sandbox   # optional

sandbox up        # build + start (first run generates the proxy CA)
sandbox shell     # tmux session "main" in /workspace
sandbox logs      # live one-line-per-request summary   (sandbox logs -f = full JSON)
sandbox down      # stop; logins and nvim plugins persist in volumes
sandbox rebuild   # rebuild both images from scratch (same pinned versions)
```

Versions are pinned in `sandbox/Dockerfile` (Ubuntu digest, Node, Neovim + sha256, Claude Code,
Codex). To upgrade, bump the ARGs there (lookup commands are in the comments), then
`sandbox rebuild`. After editing `proxy/*.py`: `docker compose up -d --build proxy`.

First login (once; stored in Docker volumes, not in your host `~/.claude` / `~/.codex`):

```sh
claude                    # /login → company SSO; open the URL on the host, paste the code back
codex login --device-auth # personal projects
```

Inside the sandbox, the point is that you can let agents act more freely:
`claude --dangerously-skip-permissions`, `codex --sandbox danger-full-access`
(Codex's own Linux sandbox may not work inside Docker anyway).

## What is enforced

- Only `$SANDBOX_DIR` (default `~/sandbox`) is mounted read-write at `/workspace`. The
  wrapper resolves it and refuses `/`, `~` or any ancestor of it, this checkout, and paths
  overlapping `~/.ssh`, `.aws`, `.config`, `.gnupg`, `.claude`, `.codex`, `.docker`, `.kube`,
  `Library`.
- nvim, tmux, lazygit and yazi config are mounted read-only and copied into the container's
  home on start (`sync-dotfiles` re-copies). Plugin data lives in the `nvim-data` volume.
  yazi gets only `yazi.toml keymap.toml theme.toml init.lua package.toml plugins/ flavors/`
  (not `vfs.toml`: it names remote hosts and SSH keys). Your delta/diff git settings are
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
- Runs as non-root `agent`, zero effective capabilities, `no-new-privileges`, no sudo,
  no Docker socket, CPU/mem/pid limits. The root entrypoint uses a root-owned `PATH` only.
- The proxy is capped at 4 GB of memory and 2 CPUs. It buffers every body whole, because a
  streamed request would reach the server before the policy sees it, so an oversized transfer
  gets the proxy restarted rather than slowing your Mac.
- The proxy runs non-root on a read-only filesystem with its addon baked into the image. If
  the addon fails to load, the proxy exits instead of forwarding; its healthcheck passes only
  when a request to a private address is actually refused.
- No SSH keys or git credentials: commits work, push does not (see *Getting commits out*).
- If `/Library/Application Support/ClaudeCode/managed-settings.json` exists on the host
  (company policy), it is mounted into the sandbox so the same Claude Code policy applies.

## Egress modes

```sh
sandbox mode                 # show
sandbox mode log             # switch live: no restart, tmux/agent sessions keep running
sandbox mode strict
```

`policy/mode` must say exactly `log` for log mode. Missing, empty, unreadable or anything
else means strict, and `sandbox mode` reads it with the proxy's own parser. Switching to strict
also applies to connections that are already open: WebSocket messages are re-checked and
dropped, raw TCP tunnels stop carrying data.

- **`log`**: any public host is allowed and everything is logged. Each request is also
  checked against the strict policy and tagged `"verdict":"would-deny"`, so log mode is a
  dry run. Before switching, run `sandbox policy-report` to see what strict mode would break.
- **`strict`**: only the **host + HTTP method + URL path** combinations in
  [`policy/strict.policy`](policy/strict.policy) are allowed. Everything else gets a 403 with
  the reason, or is refused at connect time if the host isn't listed. Only HTTPS on port 443
  is allowed, raw TCP tunnels are cut off, and the Host header must match the TLS SNI and the
  connection target (no domain fronting).

The policy is read-only (GET/HEAD) everywhere except where a write is unavoidable:

| Group | Allows | Notably denied |
|---|---|---|
| anthropic | reads on the Claude hosts; writes only on the paths Claude Code uses (`/v1/messages`, telemetry, feature flags, OAuth token/revoke), docs, downloads | other write endpoints (files, batches, sharing, account changes), `storage.googleapis.com` |
| openai | `api.openai.com`, `auth.openai.com`, `chatgpt.com/backend-api/**` | rest of chatgpt.com |
| github | browse, clone/fetch (`git-upload-pack`), LFS download, raw files, releases, `api.github.com` GET | push (`git-receive-pack`), API writes and GraphQL, gists, `uploads.github.com`, packages, ghcr.io |
| npm | installs, `npm audit` | publish, unpublish, login |
| python | pypi.org, files.pythonhosted.org | `upload.pypi.org`, any POST |
| neovim | mason registry, open-vsx (lazy.nvim uses github) | |
| rust | crates.io and rustup | publishing |
| go (**off**) | Go module proxy, checksum DB, toolchains, pkg.go.dev | off because a GET for `proxy.golang.org/evil.com/<data>/@v/list` makes Google fetch an attacker's origin; use vendored modules or `GOPROXY=direct` via github |
| docs | ~55 first-party documentation sites (languages, frameworks, databases, tools), GET only (for Claude's WebFetch) | user-content hosts like `*.readthedocs.io`, `*.github.io` |
| docs-cloud | AWS, GCP, Azure, Kubernetes, Helm, Terraform docs, GET only | cloud APIs (`*.amazonaws.com` etc.) |
| dockerhub (**off**) | image pulls for daemonless tools (crane, skopeo), hub.docker.com | push; off because anyone can own a namespace and read its pull reports |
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
groups in the same file; to drop a shipped group, edit `strict.policy`.

```sh
sandbox policy-check                                          # validate, rules per group
sandbox policy-test POST https://github.com/o/r/git-receive-pack   # DENY + reason
sandbox policy-report [N]       # blocked / would-be-blocked, grouped, optionally last N log lines
sandbox policy-selftest         # unit tests of the policy engine
```

When the agent hits a site that isn't listed (e.g. a WebFetch of a search result):

```sh
sandbox denied [N]                        # hosts refused / would be refused, newest first
sandbox allow docs.example.com            # read-only (GET,HEAD), all paths; live
sandbox allow api.example.com GET '/v1/**'    # narrower: methods and path globs
sandbox unallow docs.example.com
```

`allow` appends to the `[local]` group of `policy/local.policy` (creating the file if
needed), validates the result, and rolls back if it doesn't parse. Allowing `*` methods prints a warning: that host can then
receive data. Destinations refused for being private (VPN/intranet) aren't listed, because
`allow` can't override the non-public-address block.

Web search itself (Claude WebSearch, Codex web search) runs on the providers' servers and
works in strict mode; only opening the results goes through this list.

Codex's runtime endpoints aren't documented by OpenAI. After logging in, use Codex in log
mode once and check `sandbox policy-report` for anything to add.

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
  Tokens are never written to disk or the log; log records show the first 12 hex digits of
  the hash. Pins unused for 60 days expire.
- **If Claude/Codex suddenly get 403 "credential not pinned":** you logged in outside a
  window (e.g. `/login`), or the pins were cleared. Run `sandbox login`, use the agent once,
  `sandbox login close`.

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

Claude Code and Codex don't need any of these. Web search, code execution, base64 images
and file uploads to your own account still work. The check also covers message batches and
Codex's WebSocket messages. A model request whose body isn't inspectable JSON is refused.

## Verifying the setup

```sh
sandbox selftest            # ~5 s, doesn't change the mode
sandbox selftest --modes    # also log mode + corrupt mode file; switches modes briefly
```

`selftest` checks the running stack end to end: containers built from the current code,
the sandbox on the internal network only with no route, DNS or direct connection out,
capabilities/mounts/limits, owner-only `logs/` and `ca/`, and then real requests from inside
the sandbox. Each refusal must appear in the audit log with the expected reason (not in the
policy, method, plain http, IP literal, port, domain fronting, non-public address). Run it
after any change to `docker-compose.yml`, `sandbox/`, `proxy/` or the policy, and after
Docker upgrades. `--modes` switches to strict, log and an invalid mode for a few seconds
each and restores the original mode (also on Ctrl-C); in the log phase any public host is
reachable and in the strict phase open WebSockets are cut, so don't run it mid-task.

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

`logs/` and `ca/` are kept at 0700 and their files at 0600 (except the public CA cert), and
both are gitignored. The proxy rotates the log at 100 MB and keeps 5 old files
(`http-audit.jsonl.1` is the newest). Change this with `AUDIT_ROTATE_MB` and `AUDIT_KEEP` in
`docker-compose.yml`. `sandbox logs`, `denied` and `policy-report` read only the current file.

## Development workflow

The sandbox is where code is edited, built, tested and committed. Anything that needs your
credentials (private clones, push, pull requests) happens on the host, in a clone you own
outside `~/sandbox`. Code moves between the two as git bundles, which are plain data files.

| Task | Where | Notes |
|---|---|---|
| edit, build, test, run claude / codex | sandbox (`sandbox shell`) | in `/workspace` = `~/sandbox` |
| `git commit`, branch, rebase, `lazygit` | sandbox | authored with your host `user.name` / `user.email` |
| clone / fetch a **public** GitHub repo | sandbox | HTTPS, read-only |
| clone / fetch a **private** repo | host, then bundle into the sandbox | the sandbox has no git credentials |
| `git push` | host clone, after `sandbox import` | push is blocked from the sandbox |
| `gh pr create`, reviews, CI status | host clone | `gh` isn't in the sandbox; `api.github.com` is read-only |
| `npm` / `pip` / `cargo` installs | sandbox | registries are allowed read-only |
| apt packages, other system tools | `sandbox/Dockerfile`, then `sandbox rebuild` | no root in the sandbox; Ubuntu mirrors aren't allowed |
| databases and other services | a container on the `internal` network | see [Databases and services](#databases-and-services) |

Never run git, `gh`, or an IDE that runs git or tasks on its own (VS Code, JetBrains) on the host
inside `~/sandbox`, and don't point host agents at it either: the agent controls those repos
and can plant hooks or config that would run on your Mac.

### Starting work on a repo

Public repo, entirely inside the sandbox:

```sh
git clone https://github.com/owner/repo.git /workspace/repo
```

Private repo: clone on the host with your credentials, then hand the sandbox a bundle.
Host git only *writes a file* into `~/sandbox`; it never runs inside it.

```sh
# host
git clone git@github.com:org/repo.git ~/git/repo
git -C ~/git/repo bundle create ~/sandbox/repo.bundle --all

# sandbox
git clone /workspace/repo.bundle /workspace/repo     # origin = the bundle file
```

To pull upstream changes into the sandbox later:

```sh
# host
git -C ~/git/repo pull --ff-only
git -C ~/git/repo bundle create ~/sandbox/repo.bundle --all

# sandbox
cd /workspace/repo && git fetch origin && git rebase origin/main
```

### Commit, push, open a pull request

```sh
# sandbox: commit on a branch
git switch -c feature && git commit -am "..."

# host: fetch the branch out as refs/remotes/sandbox/feature, review, push, open the PR
sandbox import repo ~/git/repo
git -C ~/git/repo log -p --no-ext-diff main..sandbox/feature   # read all of it, CI config too
git -C ~/git/repo push origin refs/remotes/sandbox/feature:refs/heads/feature
cd ~/git/repo && gh pr create --head feature --base main --fill
```

`sandbox import` prints the exact review and push commands for each branch (details in
[Getting commits out](#getting-commits-out)). Review comments are handled the same way:
fix and commit in the sandbox, `sandbox import` again, push from the host.

### Databases and services

What the sandbox can reach:

- **Yes:** other containers on this project's `internal` network, directly on any port (no
  proxy involved).
- **No:** a database on your Mac (`localhost` / `host.docker.internal`), containers of other
  compose projects, LAN / VPN hosts, cloud databases. The sandbox has no route out, and the
  proxy refuses non-public addresses in every mode and raw TCP in strict mode.
- **No Docker:** there is no Docker socket in the sandbox, so `docker run` and Testcontainers
  don't work.

So run the database as a service of this project, on `internal` only. Add it to
`docker-compose.yml`:

```yaml
services:
  postgres:
    image: postgres:17            # pin a digest like the other images
    environment:
      POSTGRES_PASSWORD: dev      # throwaway; the agent can read it anyway
    networks: [internal]          # only internal: no egress, no ports
    volumes:
      - pgdata:/var/lib/postgresql/data

volumes:
  pgdata:
```

Then run `sandbox up`. From the sandbox, connect to
`postgres://postgres:dev@postgres:5432/postgres`. The service name is the hostname.

Rules for such services:
- **Network:** `internal` only. Adding `egress` would give the agent a way out through the
  service, e.g. Postgres `COPY ... TO PROGRAM`.
- **No host bind mounts:** use named volumes, so the agent can't reach host files through the
  service.
- **No `ports:`:** published ports only let your Mac in, and that's not needed for the agent.
- **HTTP services** (Elasticsearch, MinIO, LocalStack...): HTTP clients send everything to
  the proxy because `HTTP_PROXY` is set, and the proxy refuses private addresses. Add the
  service name to `NO_PROXY` and `no_proxy`, in the sandbox `environment:` or per command:
  `NO_PROXY=localhost,127.0.0.1,minio curl http://minio:9000/`. Plain database protocols
  (Postgres, MySQL, Redis) don't use the proxy and need nothing.
- **Verify:** run `sandbox selftest` afterwards. It still checks that the sandbox is on the
  internal network only.

Data: dump on the host (`pg_dump`), put the file in `~/sandbox`, restore it from the sandbox.
Use test or anonymized data. Whatever is in the database can end up in the agent's context
and be sent to the model API.

Lighter options that need no compose change: SQLite, or database packages from npm / pip
that bundle their own server binary (e.g. `embedded-postgres`).

### Dev servers

The sandbox publishes no ports, so a dev server (`npm run dev` on :3000) is reachable only
from inside the sandbox (`curl localhost:3000`, tests, headless browsers installed there).
Opening it in a host browser would need a published port, which this setup deliberately
doesn't have.

## Getting commits out

Host git never runs inside `$SANDBOX_DIR`: an agent can plant hooks or config there
(`core.fsmonitor`, `remote.*.receivepack`, filters...) that would run on your Mac. Instead, the
commits leave the sandbox as a `git bundle`, which is pure data:

```sh
sandbox import myrepo ~/git/myrepo        # bundle the checked-out branch, fetch into a host clone
sandbox import myrepo ~/git/myrepo main feature   # specific branches
sandbox export myrepo [REF...]            # only write and verify the bundle (bundles/)
sandbox check myrepo                      # advisory scan for hooks/config
```

`import` runs `git bundle create` in the container, streams the bundle to `bundles/`,
verifies it, and fetches it into `refs/remotes/sandbox/*` of a clone you own outside
`$SANDBOX_DIR`. It runs fsck, with hooks, fsmonitor and remote transports disabled. It shows
the new commits and prints the `review:` and `push:` commands. It never pushes; you push from
the clone with its own remote and credentials.

## Recommended Docker Desktop settings

**File sharing.** By default Docker Desktop lets containers bind-mount anything under `/Users`,
`/Volumes`, `/private`, `/tmp` and `/var/folders`. That means a single wrong line in a compose
file (yours, or one an agent talked you into) could mount your whole home folder. Narrow it in
Settings → Resources → File sharing to what this project mounts:

- `~/sandbox` (or your `SANDBOX_DIR`)
- this checkout (`ca/`, `policy/`, `logs/`, `state/` and the build contexts)
- `~/.config/nvim`, `~/.config/tmux`, `~/.config/lazygit`, `~/.config/yazi`
- `/Library/Application Support/ClaudeCode`, only if your company installs managed settings

Remove `/Users`, plus `/Volumes` and `/private` unless other projects need them. Then
apply, restart Docker Desktop, and run `sandbox up`. A path missing from the list fails
loudly with `Mounts denied`, so you'll notice anything that needs adding.
`sandbox selftest` reports whether your home folder is still shared.

This limits what containers can *mount*. Docker doesn't document whether it also limits what
the Linux VM itself can read on your Mac, so don't count on it if a process escapes the
container into the VM. Kernel-level isolation (gVisor, Kata) isn't available on Docker
Desktop for Mac without Docker Business (Enhanced Container Isolation).

## Caveats

1. **Host git is the escape hatch.** Don't run host git, or open host IDEs that run
   git/tasks automatically, inside `$SANDBOX_DIR`; use `sandbox import`. `sandbox check` is
   advisory: the agent can change the repo right after it runs. Review imported commits,
   including CI config, before pushing.
2. Anything inside the sandbox is readable by the agent, including the Claude/Codex tokens in
   the volumes. Company and personal logins share one sandbox. If you need them separated, run
   a second copy of this checkout (separate volumes) with a different `SANDBOX_DIR`.
3. In `log` mode, exfiltration to public hosts is detectable after the fact, not prevented.
   In `strict` mode, the channels left are the ones that must accept data: the model APIs
   (`api.anthropic.com`, `chatgpt.com/backend-api`, `api.openai.com`), and connectors if you
   turn them back on. Credential pinning keeps that data in *your* accounts, and the model API
   guard refuses the known features that make a provider fetch a URL. What remains: the guard
   is a list of known features, so a provider feature it doesn't know could still fetch a URL;
   OpenAI hosts still allow writes on every path until Codex's endpoints are known; and
   anything your own account can do through these APIs, an injected agent can do too.
   GET-only hosts can still carry data in URLs, but only to sites whose request logs an
   attacker can't read; that is why user-content hosts are excluded.
4. Claude's WebSearch and Codex's web search run on the providers' servers, outside the proxy.
5. Tools that pin certificates or ignore proxy env vars will fail (visibly, as `tls_failed`
   records) rather than bypass the log.
6. Company device monitoring still sees this traffic: Docker Desktop's traffic goes out through
   the Mac's network.

## License

Apache License 2.0, see [LICENSE](LICENSE).
