# Development workflow

The sandbox is where code is edited, built, tested and committed. Anything that needs your
credentials (private clones, push, pull requests) happens on the host, in a clone you own
outside any agent-controlled host directory. Code moves between the two as git bundles, which are plain data files. The default `/workspace` is a Docker named volume.

| Task | Where | Notes |
|---|---|---|
| edit, build, test, run claude / codex | sandbox (`sandbox shell`) | in `/workspace` (VM-local by default) |
| `git commit`, branch, rebase, `lazygit` | sandbox | authored with your host `user.name` / `user.email` |
| clone / fetch a **public** GitHub repo | sandbox | HTTPS, read-only |
| clone / fetch a **private** repo | host, then `sandbox in` | the sandbox has no git credentials |
| `sandbox git-push` | host clone, after `sandbox out` | scans commits before publishing; signs them with your key if your clone signs commits |
| `gh pr create`, reviews, CI status | host clone | `gh` isn't in the sandbox; `api.github.com` is read-only |
| `npm` / `pip` / `cargo` installs | sandbox | registries are allowed read-only |
| apt packages, other system tools | `sandbox/Dockerfile`, then `sandbox rebuild` | no root in the sandbox; Ubuntu mirrors aren't allowed |
| databases and other services | a container on the `internal` network | see [Databases and services](#databases-and-services) |
| `docker`, Testcontainers | sandbox, Colima VM only | the sandbox's own Sysbox daemon; see [Docker inside the sandbox](#docker-inside-the-sandbox-testcontainers) |

In bind mode, or when dealing with an old host workspace, never run git, `gh`, or an IDE that runs git or tasks on its own (VS Code, JetBrains) on the host
inside `~/sandbox`, and don't point host agents at it either: the agent controls those repos
and can plant hooks or config that would run on your Mac. A shell prompt that shows git status
(oh-my-zsh, starship, ...) counts too: `cd ~/sandbox/repo` alone runs git there, and with it
the repo's `core.fsmonitor`. Look at agent files with a prompt that doesn't run git, or from
inside the sandbox.

Hiding the agent's `.git` from the Mac wouldn't fix this: the agent can create a `.git`
directory anywhere in the workspace. What works is making git refuse to run there. Add this
to `~/.zshrc`, after your prompt setup (bash: `~/.bashrc` and `shell-init bash`):

```sh
eval "$(sandbox shell-init)"     # git refuses to run anywhere under SANDBOX_DIR
```

Whenever the shell is in `SANDBOX_DIR` (also through a symlink), it points `GIT_DIR` nowhere,
so git, and every git-based prompt or tool started from that shell, fails with "not a git
repository" instead of reading the agent's config. `sandbox` itself ignores `GIT_DIR`, and
`sandbox status` says whether the guard is on in the current shell. It doesn't cover apps started elsewhere (IDEs, Finder
integrations). Also set `git config --global safe.bareRepository explicit`: then git never
uses a bare repository it finds by walking up from the current directory, which the agent
could otherwise plant anywhere.

Inside the sandbox you can run `claude --dangerously-skip-permissions` or
`codex --sandbox danger-full-access` if you want to rely on the container and proxy
for isolation. The agent can then act freely on the workspace and its stored credentials.

## Starting work on a repo

Public repo, entirely inside the sandbox:

```sh
git clone https://github.com/owner/repo.git /workspace/repo
```

Private repo: clone on the host with your credentials, then `sandbox in` it. Host git runs
only in your clone; the bundle is streamed into the container, and git inside the sandbox
clones from it. Later `sandbox in` runs send only the commits and refs the sandbox repo
doesn't have yet (with REFs named, everything asked for).

```sh
# host
git clone git@github.com:org/repo.git ~/git/repo
sandbox in ~/git/repo                 # -> /workspace/repo, current branch checked out
```

Use `sandbox work ~/git/repo` to import or refresh the clone and open its tmux window in one
command. Inside the clone, `sandbox work` finds it automatically.

To enter an already imported repository without refreshing it, run this from its host clone:

```sh
sandbox shell --repo                  # new tmux window in /workspace/repo (session "main")
```

`in` and `out` record the sandbox repo in the clone's git config (`sandbox.repo`), so
`shell --repo` finds it, under its `--as` name too, and you can't start the agent in the
wrong project by mistake. If the clone hasn't been imported, it prints the `sandbox in`
command instead.

What goes in: `HEAD`, local branches and tags. Not stashes (they can hold uncommitted work)
and not remote-tracking branches; to copy in only some, name them: `sandbox in ~/git/repo main
feature`. `--as NAME` picks another directory name under `/workspace`.

To pull upstream changes into the sandbox later, run `sandbox in` again. It only fetches: branches land
as `origin/*`, and the sandbox's working tree and local branches are untouched:

```sh
# host
git -C ~/git/repo pull --ff-only
sandbox in ~/git/repo

# sandbox
cd /workspace/repo && git rebase origin/main
```

## Commit, push, open a pull request

The whole loop, run from inside your host clone (no REPO or CLONE needed there: `in`
records the sandbox repo in the clone's git config as `sandbox.repo`):

```sh
# host
cd ~/git/repo
sandbox work                    # import or refresh, then enter /workspace/repo

# sandbox
git switch -c fu/DATA-123 && git commit -am "..."

# host
sandbox out --lazygit           # sandbox/fu/DATA-123 + local branch fu/DATA-123, then lazygit
```

In lazygit, review the branch **without checking it out**: in the branches panel, `Enter` on
`fu/DATA-123` lists its commits, `Enter` on a commit its files and diff; or select `main`,
press `W` and pick the branch for the full diff. Read all of it, CI config too: pushing may run
it. Quit lazygit, then use the host wrapper to scan and push the reviewed commits before
opening the pull request:

```sh
sandbox git-push fu/DATA-123       # shows the commits, asks, pushes to origin
gh pr create --head fu/DATA-123 --fill
```

**Review feedback:** commit the fix in the sandbox, then `sandbox out` again: the local
branch is fast-forwarded, and lazygit shows the new commits. This is why reviewing without a
checkout helps: `out` never moves a branch that is checked out (that would write the agent's
files into your working tree, through the clone's filters such as Git LFS). If you did check
it out, `out` prints the `git merge --ff-only` command to run after review.

**After the merge:** `git pull` on the host, then `sandbox in` to refresh `origin/*` in the
sandbox, and start the next branch there from `origin/main`.

### What out and git-push do

`out` runs `git bundle create` in the container, streams the bundle to `bundles/` (at most
`SANDBOX_BUNDLE_MAX_MB`, default 2048 MiB), verifies it, and fetches the branches you asked
for into `refs/remotes/sandbox/*` of a host clone you own outside the legacy or bind workspace; any other branch
in the bundle is ignored. The bundle holds only the commits the clone lacks: its
prerequisites are commits of the clone's remote-tracking refs, so a saved `out` bundle can
be fetched again only into that clone (or one that has them). A branch whose commit the clone
already has needs no bundle at all. `sandbox export` still writes a self-contained bundle.
It runs fsck, with hooks, fsmonitor and remote transports disabled.
It shows the new commits, then lists the changed files that can run code on your Mac or in
CI once the branch is checked out, built, opened or pushed: CI config, `.gitmodules`,
`.gitattributes`, `.lfsconfig`, `.envrc`, editor and coding-agent config (`.vscode/`,
`.claude/`, `CLAUDE.md`, ...), hook managers, build and package files, symlinks, submodules,
new executables. The list points you to them; it isn't a review. It prints the `review:` and
`push:` commands, with full ref names. It never pushes.

Commits made in the sandbox use the identity of the host clone the repo came from: `sandbox
in` copies `user.name` and `user.email` as git resolves them in that clone (your global
config, `includeIf` rules, the clone's own config) into the sandbox repo, so work and
personal repos commit under the right address. Repos cloned inside the sandbox use your
global identity. Before importing, `out` checks once per git
version that your git refuses a bundle with malformed objects, and stops if it doesn't
(`sandbox up` warns).

Each branch brought out also becomes a local branch of the same name: created if missing,
fast-forwarded if behind. Only refs move, never files: a branch checked out in any worktree is
left alone, and so is one that has diverged. Never moved or created either:

- the default branch (`main`, `master`, the remote's `HEAD`): `out` prints the
  `git fetch . refs/remotes/sandbox/main:refs/heads/main` to run after review;
- a branch whose name would shadow something: the agent picks the names, and git resolves a
  local branch `origin/main` before the remote's `origin/main`. So no local branch starting
  with a remote's name or `sandbox/`, named like a tag, `HEAD` or a commit id, or equal to
  another branch but for case (on macOS `KEEP` and `keep` are one file). They stay in
  `refs/remotes/sandbox/` only.

`sandbox git-push [-y] [-f] [--allow-leaks] [--sign|--no-sign] [CLONE] [BRANCH...]` pushes `sandbox/BRANCH` to the
branch's remote (else `origin`) as `BRANCH`, after showing the commits, the diffstat and the
files that can run code (as `out` does), and asking (`-y` skips the question). It scans
every commit being pushed, and the commit messages, for secrets: a plain copy of one of the
sandbox's own AI credentials (the hashes the proxy pinned) always stops the push; a gitleaks
finding (if gitleaks is installed: `brew install gitleaks`) stops it unless you add
`--allow-leaks`. An incomplete Git or pinned-credential scan stops the push. If installed,
gitleaks must also finish and produce a valid report, including when using `--allow-leaks`.
gitleaks runs with its default rules, ignoring `gitleaks:allow` comments and any
`.gitleaks.toml` or `.gitleaksignore` in the branch, since the agent wrote those too. Both
catch careless leaks, not an agent that encodes or splits a secret.

It refuses a branch name that differs from one of the remote's branches only in case (on
macOS and Windows both would be one file in everyone's clone), or that matches a tag, HEAD or
a commit id. It is a plain push from your clone, with your credentials and hooks; a
non-fast-forward is refused by the remote. With one `sandbox/*` branch, BRANCH is optional.
With signing on, it pushes signed copies of the commits (see [Signing](#signing)).

`sandbox out-pipeline [--all] [-y] [-f] [--allow-leaks] [--sign|--no-sign] [REPO] [CLONE] [BRANCH...]` does both
in one go: `out` with the same arguments, then `git-push` for each branch that came out. Every
check of both still runs, and each branch is still shown and asked about (unless `-y`). From
a script without a terminal it stops at the question, after `out`.

`-f` force-pushes, e.g. after the agent rebased or amended a branch you already pushed. It
uses `--force-with-lease`: refused if the remote branch moved since your last fetch (someone
else pushed; `git fetch`, review, retry), and it lists the remote commits it would replace
before asking. It never force-pushes the remote's default branch (`main`).

Arguments: CLONE may be left out when you are inside it (any subdirectory); REPO may be left
out once `in` or `out` has recorded it. From elsewhere: `sandbox out repo ~/git/repo`,
`sandbox git-push ~/git/repo fu/DATA-123`. For specific branches name REPO too:
`sandbox out repo main feature`. `sandbox out --all` brings out every branch that has commits
not on the clone's remotes yet (handy when the agent worked on several branches, e.g. in
worktrees); copies of `main` and leftover branches are skipped and listed. To verify and
save a self-contained bundle without importing it, use `sandbox export repo [REF...]`. `sandbox check repo` scans for hooks and config, but the agent
can change them after the scan.

#### Signing

The sandbox has no signing key, so the agent's commits come out unsigned. If your clone signs
its commits (`commit.gpgsign=true`, as git resolves it there, `includeIf` included),
`git-push` pushes signed copies of them. `--sign` turns this on for one run, `--no-sign`
turns it off. It only happens after you answer the question: a push you decline, or one the
scans refuse, signs nothing. The preview and the scans already run on the copies, so the
counts and the `-f` list of replaced commits match what is pushed.

Each commit not on the remote yet is copied with the same tree, author (name, email, date) and
message, byte for byte, then signed with your own setup (`gpg.format`, `user.signingkey`,
`gpg.program` / `gpg.ssh.program`). The parents point to the signed copies, and you become
the committer (`user.name` / `user.email`, the original committer date). A commit that can't
be copied unchanged (an `encoding` or `mergetag` header, a message that isn't valid UTF-8,
an odd author) stops the push; fix it in the sandbox or use `--no-sign`. A signature the
agent put on a commit is never checked or kept: that commit is signed anew. With a security
key, expect one touch per commit; a missed touch shows as "incorrect passphrase", and on a
terminal you are asked to try again.

The copies are deterministic, so they are reused. When the agent adds commits to the same
branch, `git-push` finds the copies already on the remote, signs only the new commits, and
pushes a fast-forward. If a push fails after signing, the signed copies wait in
`refs/sandbox-signed/BRANCH` and the next run reuses them; a successful push removes that ref.
Your local branch follows the signed history. With signing on (`out` takes `--sign` /
`--no-sign` too), `out` points the local branch at what `git-push` will sign: the signed
commits already on the remote, plus unsigned copies of the agent's new commits (same tree,
author and message, you as committer). It stays a fast-forward of the remote branch, and
lazygit shows only the new commits ahead of it. After the push, `git-push` moves it to the
signed commits, so it matches the remote. As always, a branch that is checked out or is the
default branch isn't moved; `out` / `git-push` print the command instead. The sandbox keeps
the agent's unsigned commits: after `sandbox in`, its `origin/BRANCH` is the signed history,
and the agent's own branch looks diverged from it there, which is expected. Commits that are
already on the remote are never rewritten.

### Shell completion (zsh)

`completions/_sandbox` completes commands, sandbox repos and imported branches. It never runs
git: it reads directory names and ref files. Add to `~/.zshrc` (before `compinit`):

```sh
fpath=(~/git/agent-sandbox/completions $fpath)   # your checkout
```

## When the agent needs a host strict mode refuses

Strict mode refuses hosts and endpoints that aren't in the policy. Three ways forward, from
the narrowest:

```sh
# host, after the refusal
sandbox denied --pick        # numbered refusals a rule would fix + the narrowest rule each;
                             # type e.g. "1 3", then Enter (30 min) or p (permanent)

# host, before or while the agent works (a spare terminal or tmux pane)
sandbox approve              # refused requests wait up to 30 s for your answer:
                             # y = allow 30 min, p = permanently, e = edit the rule, n = skip
```

With `sandbox approve` running, the agent's request is held instead of refused, you get a
bell (and a notification on macOS), and when you answer `y` the same request goes through,
so the agent never sees a failure. Only refusals a rule can fix are held (an unknown host on
443, or a method/path not in the policy); ports, IP literals, private addresses, pinning and
the model API guard are refused at once, as always. Stop it with Ctrl-C: nothing is held after
that. The rules land in `policy/local.policy` like `sandbox allow` ones; temporary ones end
by themselves. Details: [Approving a refused destination](security.md#approving-a-refused-destination).

The last resort is log mode for everything (`sandbox mode log 15m`, then `sandbox
policy-report`); prefer a rule.

## Databases and services

What the sandbox can reach:

- **Yes:** other containers on this project's `internal` network, directly on any port (no
  proxy involved).
- **No:** a database on your Mac (`localhost` / `host.docker.internal`), containers of other
  compose projects, LAN / VPN hosts, cloud databases. The sandbox has no route out, and the
  proxy refuses non-public addresses in every mode and raw TCP in strict mode.
- **No host Docker:** there is no Docker socket in the sandbox. With the Colima VM, the
  agent gets its own isolated daemon instead (see [Docker inside the
  sandbox](#docker-inside-the-sandbox-testcontainers)); on Docker Desktop, `docker run` and
  Testcontainers don't work.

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
- **No `ports:`:** published ports only let your Mac in (on Docker Desktop; on Colima they
  don't even reach it), and that's not needed for the agent.
- **HTTP services** (Elasticsearch, MinIO, LocalStack...): HTTP clients send everything to
  the proxy because `HTTP_PROXY` is set, and the proxy refuses private addresses. Add the
  service name to `NO_PROXY` and `no_proxy`, in the sandbox `environment:` or per command:
  `NO_PROXY=localhost,127.0.0.1,minio curl http://minio:9000/`. Plain database protocols
  (Postgres, MySQL, Redis) don't use the proxy and need nothing.
- **Verify:** run `sandbox selftest` afterwards. It still checks that the sandbox is on the
  internal network only.

Data: stream a dump from the host into the sandbox, where the file is written by the
container: `pg_dump ... | sandbox exec sh -c 'cat > /workspace/dump.sql'`, then restore it from
the sandbox. Don't write dumps into `~/sandbox` from the host (`pg_dump > ~/sandbox/...`): the
agent could have planted that file name as a symlink to one of your files.
Use test or anonymized data. Whatever is in the database can end up in the agent's context
and be sent to the model API.

Lighter options that need no compose change: SQLite, or database packages from npm / pip
that bundle their own server binary (e.g. `embedded-postgres`).

## Docker inside the sandbox (Testcontainers)

With the [Colima VM](setup.md#colima-vm-recommended-on-macos), `sandbox up` also starts a `docker`
service: a Docker daemon for the agent, run under [Sysbox](https://github.com/nestybox/sysbox)
instead of `--privileged`. In the sandbox, `docker`, `docker compose` and Testcontainers work
as usual (`DOCKER_HOST=tcp://docker:2376`, TLS client certs are set up).

- **Isolation:** Sysbox runs the daemon in a user namespace, so even a `--privileged`
  container the agent starts is unprivileged in the VM. The daemon sees `/workspace` (same
  path as in the sandbox, so `-v /workspace/...` works) and the proxy's public CA cert,
  nothing else from your Mac. Its
  containers are on its own networks behind `internal`: no way out, no published ports to
  your Mac.
- **Reaching containers:** published ports are on `docker`, e.g. `docker run -p 5432:5432 ...`
  then `postgres://...@docker:5432`. Testcontainers figures this out from `DOCKER_HOST`.
  `docker` is in `NO_PROXY`.
- **Image pulls go through the proxy** and its policy. The shipped `[dockerhub]` group is
  off: anyone can own a Docker Hub namespace and read its pull reports, so pulls (and the
  requested tags) can carry data out. Either pull in `log` mode, or turn on pull-only access
  by copying the group's rules from `policy/strict.policy` into `policy/local.policy` (a
  shipped `off` can't be switched on from there):

  ```
  [dockerhub-pull]
  registry-1.docker.io               GET,HEAD  /v2/**
  auth.docker.io                     GET       /token
  production.cloudfront.docker.com   GET,HEAD  /registry-v2/docker/registry/v2/blobs/**
  production.cloudflare.docker.com   GET,HEAD  /registry-v2/docker/registry/v2/blobs/**
  ```

  ghcr.io works the same way (same trade-off: anyone can own a namespace there):

  ```
  [ghcr-pull]
  ghcr.io                               GET,HEAD  /token  /v2/**
  pkg-containers.githubusercontent.com  GET,HEAD
  ```

  Pushes stay denied (GET/HEAD only). The proxy picks the change up live. Testcontainers also
  pulls `testcontainers/ryuk`. Pulled images are cached in the `docker-data` volume.
- **No internet inside those containers:** `docker build` steps that download things
  (`RUN apt-get ...`) fail. Prefer stock images (pulls work). For your own images, build them
  outside the sandbox **only from a Dockerfile you wrote or reviewed**, then stream them in:
  `docker save IMAGE | sandbox exec docker load` (not `docker save -o ~/sandbox/...`: the
  agent could have planted that path as a symlink to one of your files). Never build a
  Dockerfile the agent wrote or changed on the host: its `RUN` steps would get unfiltered
  internet, outside the proxy.
- `SANDBOX_DIND=0 sandbox up` starts without it (and removes a `docker` service left from an
  earlier start; `sandbox down` removes it too). Without Sysbox (Docker Desktop, Linux without
  Sysbox) the service isn't started at all; there is no privileged fallback.

## Dev servers

The sandbox publishes no ports, so a dev server (`npm run dev` on :3000) is reachable only
from inside the sandbox (`curl localhost:3000`, tests, headless browsers installed there).
Opening it in a host browser would need a published port, which this setup deliberately
doesn't have.
