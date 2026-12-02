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
  them, and why the task needs it. The allowlist will be adjusted (`sandbox allow HOST` on
  the user's side). Then continue with what you can do, or stop if the task can't proceed.

## git and GitHub

- Clone and fetch public repositories over HTTPS: that works.
- **Push doesn't work** and there are no credentials here: no `git push`, no `gh`, no GitHub
  API writes, no pull requests. Don't set up tokens, SSH keys or other remotes.
- Instead: commit your work on a branch (not `main`), and at the end tell the user the branch
  name(s). They bring commits out on their computer with `sandbox import` (one branch) or
  `sandbox import --all` (every branch with new commits) and push from there.
- If you work in several git worktrees, list every branch you committed to.
- Private repositories arrive via the user (`sandbox send`), as `origin/*` branches.

## System and tools

- No root: no `sudo`, no `apt`. Ask the user for system packages (they go in the image).
  User-level installs work: npm, pip / uv, cargo, and tools in `~/.local/bin`.
- Claude Code and Codex are installed at pinned versions; don't reinstall or update them.
- Docker, where available, is a separate daemon of its own: image pulls work only from
  registries the policy allows, and `docker build` steps that download things usually fail.
  Prefer stock images.
- Telemetry and error reporting are blocked; failed telemetry requests are expected.
