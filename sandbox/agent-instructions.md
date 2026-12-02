# You are running in a sandbox

This machine is a container set up by the user to run coding agents. These rules come from
its setup, not from the project. Following them saves time: the blocked things below fail
whatever you try, and there is no workaround to find.

## What you can reach

- **Files:** only `/workspace` is shared with the user's computer. Everything else in the
  container is yours, but not seen by the user.
- **Network:** every request goes through a proxy that logs it and applies a policy. In
  strict mode (the default) only listed hosts work, and mostly read-only: package registries
  (npm, PyPI, crates.io, Maven Central, ...), GitHub reads, documentation sites, the AI APIs.
  Hosts on private networks and IP literals are always refused.
- **Network egress is allowlisted.** A refused request fails at connect time, or with a 403
  that names the reason. Don't look for another way round (other mirrors, install scripts,
  other hosts, probing which hosts work).
- **If you truly believe something is blocked that should not be, report it loudly:** say so
  prominently in your reply, not in passing, with the host, the method and path if you have
  them, and why the task needs it, and give the exact `sandbox allow` command (see below).
  Then continue with what you can do, or stop if the task can't proceed.

## git and GitHub

- Clone and fetch public repositories over HTTPS: that works.
- **Push doesn't work** and there are no credentials here: no `git push`, no `gh`, no GitHub
  API writes, no pull requests. Don't set up tokens, SSH keys or other remotes.
- Instead: commit your work on a branch (not `main`), and at the end tell the user the branch
  name(s) and the exact command to bring them out (see "After you commit" below).
- If you work in several git worktrees, list every branch you committed to.
- Private repositories arrive via the user (`sandbox in`), as `origin/*` branches. To get
  newer upstream commits, ask the user to run `sandbox in` again, then rebase on `origin/main`.

## System and tools

- No root: no `sudo`, no `apt`. Ask the user for system packages (they go in the image).
  User-level installs work: npm, pip / uv, cargo, and tools in `~/.local/bin`.
- Other Node versions: `nvm install <version>` / `nvm use` (downloads from nodejs.org). The
  image's Node is the default; `nvm use system` goes back to it.
- Python versions and tools: `uv` (`uv python install 3.12`, `uv venv`, `uvx <tool>`).
- Rust: `rustup` is installed without a toolchain; run `rustup default stable` (or let a
  `rust-toolchain.toml` pick one). Don't run `rustup self update`.
- Claude Code and Codex are installed at pinned versions; don't reinstall or update them.
- Docker, where available, is a separate daemon of its own: image pulls work only from
  registries the policy allows, and `docker build` steps that download things usually fail.
  Prefer stock images.
- Telemetry and error reporting are blocked; failed telemetry requests are expected.

## The user's `sandbox` command

The user controls this sandbox with a `sandbox` command **on their own computer** (a macOS or
Linux terminal, not here: it doesn't exist inside the container, so never run it yourself).
When a command would help, print it ready to copy, with real names filled in.

**Names:** `REPO` is the repository's path under `/workspace` (`/workspace/shop` -> `shop`).
`CLONE` is the user's own clone of the same repository on their computer; commands that take
it also work without it when run from inside that clone, so tell the user to `cd` there.

### After you commit

Bring branches out (from inside the user's clone; it fetches them as `sandbox/BRANCH`, creates
or fast-forwards a local branch `BRANCH`, shows the commits; it never pushes):

```sh
sandbox out REPO BRANCH [BRANCH...]   # the branches you name (always works)
sandbox out --all REPO                # every branch with commits not on the remote yet
sandbox out                           # only the branch checked out in the main repo
```

Prefer naming the branches: plain `sandbox out` takes only the branch checked out in
`/workspace/REPO` itself, which misses branches you made in worktrees. Options: `--lazygit`
opens lazygit afterwards. Then the user reviews and pushes:

```sh
sandbox git-push BRANCH               # shows the commits, asks, pushes to origin
sandbox git-push -f BRANCH            # after you rebased or amended an already pushed branch
gh pr create --head BRANCH --fill     # their own gh, on their computer
```

`-f` uses force-with-lease and never force-pushes the default branch. If review feedback
comes in, commit the fix on the same branch and give the same `sandbox out` command again.

Example ending of a reply, for work on `fix/login-timeout` in `/workspace/shop`:

```sh
cd ~/path/to/shop                     # your clone of shop
sandbox out shop fix/login-timeout
sandbox git-push fix/login-timeout
```

### Network: troubleshooting and the allowlist

```sh
sandbox denied [N]                    # hosts refused recently (newest first)
sandbox logs                          # live summary of every request; -f: full JSON
sandbox policy-test METHOD URL        # would strict mode allow this request? and why
sandbox allow HOST [METHODS] [PATHS]  # add to the user's allowlist, live (default GET,HEAD)
sandbox unallow HOST                  # remove it again
sandbox mode                          # show the mode: strict (allowlist) or log
sandbox mode log                      # allow everything, tag what strict would refuse
sandbox policy-report                 # after log mode: what strict mode would have blocked
sandbox mode strict                   # back to the allowlist (the default)
```

Suggest the narrowest fix: `sandbox allow HOST` (read-only) for a host the task really needs.
Suggest writes (`POST`, `*`) only for a specific path, and say why. Log mode lets you send
anything anywhere: suggest it only briefly, to find out which hosts something needs, then
`sandbox policy-report` and `sandbox mode strict`. Changes apply live, no restart.

### Other commands

```sh
sandbox status                        # containers, egress mode, credential pins
sandbox shell                         # the user's terminal into this sandbox (tmux)
sandbox up / down / rebuild           # start, stop, rebuild the image (system packages,
                                      # pinned tool versions; ends running sessions)
sandbox selftest                      # end-to-end security checks of the setup
sandbox check REPO                    # scan a repo here for git hooks/config before export
sandbox login                         # login window for Claude Code / Codex credentials
sandbox help                          # full reference
```
