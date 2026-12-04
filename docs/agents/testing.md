# Testing and Verification

## Fast checks (no stack needed)

```sh
python3 proxy/test_policy.py          # policy engine + shipped-policy expectations (+ test_vault.py)
bash -n bin/sandbox                   # wrapper syntax
shellcheck -S warning bin/sandbox bin/selftest.sh sandbox/entrypoint.sh sandbox/sync-dotfiles sandbox/push-help sandbox/yazi-tmux-popup
python3 proxy/policy.py --check policy/strict.policy   # no Docker at all
# Through-the-hooks tests (pinning, hold-and-approve, vault) without Docker: a venv with the
# mitmproxy version from proxy/Dockerfile's FROM tag
uv venv /tmp/mitm-venv && VIRTUAL_ENV=/tmp/mitm-venv uv pip install mitmproxy==12.3.1
TEST_POLICY=policy/strict.policy /tmp/mitm-venv/bin/python -I -B -W ignore proxy/test_audit.py
# These two run the proxy's Python in a container: they need a Docker daemon (Colima: VM up)
bin/sandbox policy-check              # validate strict.policy + local.policy (rules per group, errors)
bin/sandbox policy-test POST https://github.com/o/r/git-receive-pack   # expect DENY
```

## With the stack running (`bin/sandbox up`)

`selftest` includes the repo round trip (`st_repos`: in / check / out / git-push, host_clone
refusals, planted hooks must never run on the host) and `st_repos_refs` (agent-chosen branch
names that shadow remote branches or differ only in case, the default branch, full-refname
previews, risky-file list, fsck refusals, bundle cap, incremental `in` / `out`, git-push name
refusals, sanitized container output). It runs the
real `bin/sandbox` as a child process; keep new `in` / `out` / `git-push` / `export` behavior
covered there.

```sh
bin/sandbox selftest                  # end-to-end invariant checks, current mode only
bin/sandbox selftest --modes          # + log mode, ended log mode, corrupt mode file (switches modes briefly)
bin/sandbox policy-selftest           # same tests inside the proxy container
bin/sandbox mode log
bin/sandbox exec curl -sI https://example.com            # log mode: works, logged
bin/sandbox mode strict
bin/sandbox exec curl -s https://example.com             # refused at connect
bin/sandbox exec curl -s -X POST https://api.github.com/gists   # 403 with reason
bin/sandbox exec curl -s https://host.docker.internal    # refused in every mode
bin/sandbox denied 200                # what was refused
```

## Colima VM and Docker inside the sandbox

```sh
bin/sandbox vm start                  # checks the VM's real mounts + that Sysbox is running
bin/sandbox vm status                 # host paths the VM mounts (read from inside the VM)
bin/sandbox selftest                  # adds Colima VM mount checks and docker (Sysbox) checks
bin/sandbox exec docker run --rm alpine wget -T 4 -qO- http://1.1.1.1   # must fail: no egress
```

Pulls need the registry allowed (log mode, or `sandbox allow` in `local.policy`). To test
changes without touching a running stack, copy the checkout and change `VM_PROFILE` in the
copy's `bin/sandbox`, so it gets its own VM. CI has no Sysbox: there the `docker` service
isn't started and its checks are skipped.

## Applying changes

- After changing anything in `proxy/`, rebuild the proxy image: `bin/sandbox up proxy` (a
  plain restart does not pick up code; the addon is baked into the image). Not a bare
  `docker compose`: it would miss the Colima context and the Sysbox overlay.
- After changing `sandbox/Dockerfile`, use `bin/sandbox rebuild`.

## Enforcement changes

`bin/sandbox selftest --modes` covers the three points below for the built-in cases. When you
add an invariant or enforcement path, add a check to `bin/selftest.sh` that asserts on the
audit-log record (reason text), not just the curl result, and confirm it fails when the
enforcement is removed. Verify all three:

1. A should-allow request succeeds in strict mode.
2. A should-deny request is blocked in strict mode.
3. In log mode, the same denied request is tagged `would-deny` instead of blocked.

## CI

`.github/workflows/ci.yml` runs the fast checks above, then builds the real stack on Linux and
runs `sandbox policy-selftest` and `sandbox selftest --modes`. Keep the two in sync: a new
check belongs in the selftest (or the unit tests), not only in the workflow. Actions are
pinned by commit SHA.
