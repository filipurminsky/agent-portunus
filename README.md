# agent-portunus

A Docker sandbox for running Claude Code and Codex. The agent works in `~/sandbox`.
Internet traffic passes through a proxy that enforces an allowlist, pins model
credentials, and logs requests. Git bundles carry commits between the sandbox and
your host clone.

*Portunus was the Roman god of keys, doors and harbours: what came in or left port passed
him.*

```mermaid
flowchart LR
  subgraph host["Mac host"]
    ws["~/sandbox"]
    dot["~/.config/{nvim,tmux,tmux-which-key,lazygit,yazi}"]
    pol["policy/ and state/"]
    log[("logs/http-audit.jsonl")]
  end

  subgraph vm["Linux VM: Colima or Docker Desktop"]
    subgraph internal["internal network: no route outside"]
      sb["sandbox<br/>Ubuntu 24.04<br/>claude / codex"]
      px["proxy<br/>mitmproxy<br/>TLS inspection + policy"]
      dk["docker (Colima only)<br/>Sysbox daemon for<br/>Testcontainers"]
    end
  end

  inet(("internet"))

  ws -- "read-write, /workspace" --> sb
  dot -- "read-only" --> sb
  sb -- "HTTP(S) via proxy only" --> px
  sb -.->|"Docker API (TLS)"| dk
  dk -.->|"image pulls"| px
  pol -- "rules, mode, pins" --> px
  px -- "egress network,<br/>policy-checked" --> inet
  px -- "every request" --> log
```

## Recommended setup on macOS

Use a dedicated Colima VM, keep egress in strict mode, and transfer commits with
`sandbox in` and `sandbox out`. The VM limits the host directories available
to the stack. Strict mode restricts outbound requests to the allowlist.

### Start and verify the sandbox

On the **host**, start in this checkout with Git, the Docker CLI and the Compose
plugin installed (`docker compose version` should work). If you already run this
stack on Docker Desktop, follow the [migration steps](docs/setup.md#colima-vm-recommended-on-macos).

```sh
brew install colima jq
export PATH="$PWD/bin:$PATH"
sandbox vm start
sandbox up
sandbox mode strict
sandbox selftest
```

### Log in once per Docker daemon

On the **host**, open a five-minute login window and enter the sandbox.

```sh
sandbox login
sandbox shell
```

In the **sandbox**, run `claude` and use `/login`, or run `codex login --device-auth`.
Complete the browser step on the host. Quit the CLI and type `exit` in the
sandbox shell to return to the host. Close the window before starting work.

```sh
sandbox login close
```

### Work on a repository

On the **host**, copy in a clone you own outside `~/sandbox`. Replace `~/git/repo`
with its path and use its directory name in the commands below.

```sh
sandbox in ~/git/repo
cd ~/git/repo && sandbox shell --repo   # tmux window in /workspace/repo
```

In the **sandbox**, start `claude` or `codex` and commit the changes you want to bring
back. Exit the CLI and shell. (Plain `sandbox shell` opens `/workspace`.)

On the **host**, bring the commits out and run the review command it prints.
Inspect the changes, including CI and build scripts, before merging or pushing.

```sh
cd ~/git/repo
sandbox out --lazygit        # sandbox/feature + local branch feature, then opens lazygit
sandbox out --all            # every sandbox branch with new commits (several branches)
sandbox git-push feature     # or push from lazygit; shows the commits, asks, pushes
sandbox out-pipeline         # out, then git-push in one go (still shows the commits, asks)
```

The full loop (review feedback, after the merge, shell completion) is in
[docs/workflows.md](docs/workflows.md#commit-push-open-a-pull-request).

Run `sandbox logs` on the host to see recent requests. Use `sandbox down` when
finished. Your workspace and logins persist across restarts.

## What the sandbox can access

- The agent can read and modify the entire mounted workspace and read its stored
  model credentials. Keep unrelated projects and accounts in separate instances.
- Approved model APIs can receive source code in strict mode. Switching to
  `log` mode permits requests to any public destination.
- Run host Git and IDEs that automatically execute Git or project tasks only in
  your host-owned clone. The agent controls the files and Git configuration inside
  `~/sandbox`. That includes shell prompts that show Git status (oh-my-zsh, starship,
  ...): there, `cd ~/sandbox/repo` alone runs Git in the agent's repo. Add
  `eval "$(sandbox shell-init)"` to `~/.zshrc` so Git refuses to run there (see
  [workflows](docs/workflows.md)).

## Guides

- [Setup and maintenance](docs/setup.md) covers Colima, Docker Desktop, login recovery, self-tests, and upgrades.
- [Development workflow](docs/workflows.md) covers branches and pull requests, databases, Testcontainers, and dev servers.
- [Security and egress policy](docs/security.md) covers isolation, allowlist changes, credential pinning, audit capture, and residual risks.

## License

Apache License 2.0, see [LICENSE](LICENSE).
