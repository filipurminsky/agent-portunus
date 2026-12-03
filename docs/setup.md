# Setup and maintenance

## Colima VM (recommended on macOS)

`sandbox vm start` creates a dedicated [Colima](https://github.com/abiosoft/colima) VM (profile
`agent-portunus`, Apple Virtualization + virtiofs) for this stack, and from then on every
`sandbox` command uses it. Your other Docker work stays where it is: the VM doesn't switch your
global Docker context.

```sh
brew install colima
sandbox down                 # if the stack is running on Docker Desktop
sandbox vm start             # creates the VM, installs Sysbox (pinned, sha256-checked)
sandbox up                   # new daemon = new volumes: log in again, inside a `sandbox login` window
sandbox vm status            # what the VM mounts from your Mac
```

Why it is stricter than Docker Desktop:

- **The VM itself sees only what the stack mounts:** `~/sandbox` (or your `SANDBOX_DIR`) and
  this checkout's `ca/`, `logs/`, `state/` read-write; `policy/`, `proxy/` and your nvim, tmux,
  lazygit, yazi, tmux-which-key config dirs read-only; the managed-settings dir if present. Not your home
  folder, not the rest of this checkout (so an escape into the VM can't rewrite
  `bin/sandbox`). Docker Desktop's file sharing only limits what containers can mount. One
  gap: VM mounts are whole directories, so the VM sees all of `~/.config/yazi` (including
  `vfs.toml`), though containers still get only the allowlisted entries.
- **Docker inside the sandbox** without `--privileged`, through [Sysbox](workflows.md#docker-inside-the-sandbox-testcontainers). Docker Desktop
  doesn't offer Sysbox without Docker Business.
- No port forwarding from the VM to your Mac, no SSH agent forwarding, nothing added to
  `~/.ssh/config`.

Notes:
- The VM profile is named after the compose project (`COMPOSE_PROJECT_NAME`, default
  `agent-portunus`), so a second checkout with its own project name gets its own VM.
- `SANDBOX_VM_CPUS`, `SANDBOX_VM_MEMORY`, `SANDBOX_VM_DISK` (defaults 6, 16 GiB, 100 GiB) are
  applied by `sandbox vm start`.
- Changing `SANDBOX_DIR` means different mounts: `sandbox down; sandbox vm stop; sandbox vm
  start`. `vm start` and `selftest` compare the VM's actual mounts with what's needed.
- To use Docker Desktop again for one command: `DOCKER_CONTEXT=desktop-linux sandbox ...`; for
  good: `sandbox vm delete` (deletes the VM and its volumes).

## Recommended Docker Desktop settings

**File sharing.** By default Docker Desktop lets containers bind-mount anything under `/Users`,
`/Volumes`, `/private`, `/tmp` and `/var/folders`. That means a single wrong line in a compose
file (yours, or one an agent talked you into) could mount your whole home folder. Narrow it in
Settings → Resources → File sharing to what this project mounts:

- `~/sandbox` (or your `SANDBOX_DIR`)
- this checkout's `ca/`, `policy/`, `logs/`, `state/` and `proxy/` (build contexts are sent by
  the Docker client and need no sharing)
- `~/.config/nvim`, `~/.config/tmux`, `~/.config/lazygit`, `~/.config/yazi`,
  `~/.config/tmux-which-key` (if you use the tmux-which-key plugin)
- `/Library/Application Support/ClaudeCode`, only if your company installs managed settings

Remove `/Users`, plus `/Volumes` and `/private` unless other projects need them. Then
apply, restart Docker Desktop, and run `sandbox up`. A path missing from the list fails
loudly with `Mounts denied`, so you'll notice anything that needs adding.
`sandbox selftest` reports whether your home folder is still shared.

This limits what containers can *mount*. Docker doesn't document whether it also limits what
the Linux VM itself can read on your Mac, so don't count on it if a process escapes the
container into the VM. Kernel-level isolation (gVisor, Kata) isn't available on Docker
Desktop for Mac without Docker Business (Enhanced Container Isolation).

## First login and recovery

Logins persist in Docker volumes for the selected daemon. On the host, run
`sandbox login` to open a five-minute window. Inside the sandbox, use Claude's
`/login` or `codex login --device-auth`. Complete the browser step on the host.
Close the window with `sandbox login close` on the host before starting work.

If the proxy returns 403 "credential not pinned", open a new window, use the
agent once, then close the window. See [credential pinning](security.md#credential-pinning-your-accounts-only).

## Verifying the setup

```sh
sandbox selftest            # a few seconds, doesn't change the mode
sandbox selftest --modes    # also log mode, ended log mode, corrupt mode file; switches modes briefly
```

`selftest` checks the running stack end to end: containers built from the current code,
the sandbox on the internal network only with no route, DNS or direct connection out,
capabilities/mounts/limits, owner-only `logs/`, `ca/` and `state/`, on Colima the host paths
the VM mounts and the `docker` service's isolation (Sysbox, network, mounts, TLS), the repo
round trip (`in` with a throwaway repo, commit and plant git hooks / `core.fsmonitor` as the
agent, `check`, `out`, `git-push` to a throwaway bare remote, the refusal of clones inside the workspace, and that no planted hook
ran on the host; the repo, `/workspace/selftest-<id>`, is removed afterwards), and then
real requests from inside the sandbox. Each refusal must appear in the audit log with the expected reason (not in the
policy, method, plain http, IP literal, port, domain fronting, non-public address). Run it
after any change to `docker-compose*.yml`, `sandbox/`, `proxy/`, `bin/sandbox` or the policy,
and after Docker or Colima upgrades. `--modes` switches to strict, log and an invalid mode for a few seconds
each and restores the original mode (also on Ctrl-C); in the log phase any public host is
reachable and in the strict phase open WebSockets are cut, so don't run it mid-task.

## Rebuilds and upgrades

Versions are pinned: `sandbox/Dockerfile` (Ubuntu digest, Node, Neovim + sha256, nvm, uv and rustup + sha256, Claude Code,
Codex, the Docker CLI image digest), `proxy/Dockerfile` (mitmproxy digest),
`docker-compose.dind.yml` (Docker daemon image digest) and `bin/sandbox` (Sysbox version +
sha256). To upgrade, bump them (lookup commands are in the comments), then `sandbox rebuild`.
After editing `proxy/*.py`: `sandbox up proxy` (rebuilds and restarts only the proxy).
