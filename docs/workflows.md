# Development workflow

The sandbox is where code is edited, built, tested and committed. Anything that needs your
credentials (private clones, push, pull requests) happens on the host, in a clone you own
outside `~/sandbox`. Code moves between the two as git bundles, which are plain data files.

| Task | Where | Notes |
|---|---|---|
| edit, build, test, run claude / codex | sandbox (`sandbox shell`) | in `/workspace` = `~/sandbox` |
| `git commit`, branch, rebase, `lazygit` | sandbox | authored with your host `user.name` / `user.email` |
| clone / fetch a **public** GitHub repo | sandbox | HTTPS, read-only |
| clone / fetch a **private** repo | host, then `sandbox send` | the sandbox has no git credentials |
| `git push` | host clone, after `sandbox import` | push is blocked from the sandbox |
| `gh pr create`, reviews, CI status | host clone | `gh` isn't in the sandbox; `api.github.com` is read-only |
| `npm` / `pip` / `cargo` installs | sandbox | registries are allowed read-only |
| apt packages, other system tools | `sandbox/Dockerfile`, then `sandbox rebuild` | no root in the sandbox; Ubuntu mirrors aren't allowed |
| databases and other services | a container on the `internal` network | see [Databases and services](#databases-and-services) |
| `docker`, Testcontainers | sandbox, Colima VM only | the sandbox's own Sysbox daemon; see [Docker inside the sandbox](#docker-inside-the-sandbox-testcontainers) |

Never run git, `gh`, or an IDE that runs git or tasks on its own (VS Code, JetBrains) on the host
inside `~/sandbox`, and don't point host agents at it either: the agent controls those repos
and can plant hooks or config that would run on your Mac.

Inside the sandbox you can run `claude --dangerously-skip-permissions` or
`codex --sandbox danger-full-access` if you want to rely on the container and proxy
for isolation. The agent can then act freely on the workspace and its stored credentials.

## Starting work on a repo

Public repo, entirely inside the sandbox:

```sh
git clone https://github.com/owner/repo.git /workspace/repo
```

Private repo: clone on the host with your credentials, then `sandbox send` it. Host git runs
only in your clone; the bundle is streamed into the container, and git inside the sandbox
clones from it.

```sh
# host
git clone git@github.com:org/repo.git ~/git/repo
sandbox send ~/git/repo                 # -> /workspace/repo, current branch checked out
```

Inside the clone, `cd ~/git/repo && sandbox send` does the same.

What goes in: `HEAD`, local branches and tags. Not stashes (they can hold uncommitted work)
and not remote-tracking branches; to send only some, name them: `sandbox send ~/git/repo main
feature`. `--as NAME` picks another directory name under `/workspace`.

To pull upstream changes into the sandbox later, send again. It only fetches: branches land
as `origin/*`, and the sandbox's working tree and local branches are untouched:

```sh
# host
git -C ~/git/repo pull --ff-only
sandbox send ~/git/repo

# sandbox
cd /workspace/repo && git rebase origin/main
```

## Commit, push, open a pull request

The whole loop, run from inside your host clone (no REPO or CLONE needed there: `send`
records the sandbox repo in the clone's git config as `sandbox.repo`):

```sh
# host
cd ~/git/repo
sandbox send                       # first time: -> /workspace/repo

# sandbox
git switch -c fu/DATA-123 && git commit -am "..."

# host
sandbox import --lazygit           # sandbox/fu/DATA-123 + local branch fu/DATA-123, then lazygit
```

In lazygit, review the branch **without checking it out**: in the branches panel, `Enter` on
`fu/DATA-123` lists its commits, `Enter` on a commit its files and diff; or select `main`,
press `W` and pick the branch for the full diff. Read all of it, CI config too: pushing may run
it. Then push it with `P` (lazygit asks for the upstream: `origin fu/DATA-123`) and open the
pull request with `o`. From the shell instead:

```sh
sandbox git-push fu/DATA-123       # shows the commits, asks, pushes to origin
gh pr create --head fu/DATA-123 --fill
```

**Review feedback:** commit the fix in the sandbox, then `sandbox import` again: the local
branch is fast-forwarded, and lazygit shows the new commits. This is why reviewing without a
checkout helps: import never moves a branch that is checked out (that would write the agent's
files into your working tree, through the clone's filters such as Git LFS). If you did check
it out, import prints the `git merge --ff-only` command to run after review.

**After the merge:** `git pull` on the host, then `sandbox send` to refresh `origin/*` in the
sandbox, and start the next branch there from `origin/main`.

### What import and git-push do

`import` runs `git bundle create` in the container, streams the bundle to `bundles/`,
verifies it, and fetches it into `refs/remotes/sandbox/*` of a clone you own outside
`$SANDBOX_DIR`. It runs fsck, with hooks, fsmonitor and remote transports disabled. It shows
the new commits and prints the `review:` and `push:` commands. It never pushes.

Each imported branch also becomes a local branch of the same name: created if missing,
fast-forwarded if behind. Only refs move, never files: a branch checked out in any worktree is
left alone, and so is one that has diverged.

`sandbox git-push [-y] [CLONE] [BRANCH...]` pushes `sandbox/BRANCH` to the branch's remote
(else `origin`) as `BRANCH`, after showing the commits and diffstat and asking (`-y` skips the
question). It is a plain push from your clone, with your credentials and hooks; a
non-fast-forward is refused by the remote. With one `sandbox/*` branch, BRANCH is optional.

`-f` force-pushes, e.g. after the agent rebased or amended a branch you already pushed. It
uses `--force-with-lease`: refused if the remote branch moved since your last fetch (someone
else pushed; `git fetch`, review, retry), and it lists the remote commits it would replace
before asking. It never force-pushes the remote's default branch (`main`).

Arguments: CLONE may be left out when you are inside it (any subdirectory); REPO may be left
out once `send` or `import` has recorded it. From elsewhere: `sandbox import repo ~/git/repo`,
`sandbox git-push ~/git/repo fu/DATA-123`. For specific branches name REPO too:
`sandbox import repo main feature`. `sandbox import --all` imports every branch that has commits
not on the clone's remotes yet (handy when the agent worked on several branches, e.g. in
worktrees); copies of `main` and leftover branches are skipped and listed. To verify and save a bundle without importing it, use
`sandbox export repo [REF...]`. `sandbox check repo` scans for hooks and config, but the agent
can change them after the scan.

### Shell completion (zsh)

`completions/_sandbox` completes commands, sandbox repos and imported branches. It never runs
git: it reads directory names and ref files. Add to `~/.zshrc` (before `compinit`):

```sh
fpath=(~/git/agent-sandbox/completions $fpath)   # your checkout
```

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
