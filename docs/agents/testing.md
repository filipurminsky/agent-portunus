# Testing and Verification

## Fast checks (no containers needed)

```sh
python3 proxy/test_policy.py          # policy engine + shipped-policy expectations
bash -n bin/sandbox                   # wrapper syntax
shellcheck -S warning bin/sandbox bin/selftest.sh sandbox/entrypoint.sh sandbox/sync-dotfiles
bin/sandbox policy-check              # validate strict.policy + local.policy (rules per group, errors)
bin/sandbox policy-test POST https://github.com/o/r/git-receive-pack   # expect DENY
```

## With the stack running (`bin/sandbox up`)

```sh
bin/sandbox selftest                  # end-to-end invariant checks, current mode only
bin/sandbox selftest --modes          # + log mode, corrupt mode file (switches modes briefly)
bin/sandbox policy-selftest           # same tests inside the proxy container
bin/sandbox mode log
bin/sandbox exec curl -sI https://example.com            # log mode: works, logged
bin/sandbox mode strict
bin/sandbox exec curl -s https://example.com             # refused at connect
bin/sandbox exec curl -s -X POST https://api.github.com/gists   # 403 with reason
bin/sandbox exec curl -s https://host.docker.internal    # refused in every mode
bin/sandbox denied 200                # what was refused
```

## Applying changes

- After changing anything in `proxy/`, rebuild the proxy image: `docker compose up -d --build
  proxy` (a plain restart does not pick up code; the addon is baked into the image).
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
