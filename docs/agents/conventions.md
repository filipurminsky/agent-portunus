# Code Conventions

## Python (`proxy/`)

- `policy.py` must not import mitmproxy, so it runs and tests on the host with plain
  `python3`. mitmproxy-specific code belongs in `audit.py`.
- Target the Python in the mitmproxy image (3.12+).

## Bash (`bin/sandbox`)

- Runs on macOS: keep it compatible with bash 3.2 (no `mapfile`, `${x,,}`, associative
  arrays) and BSD userland.
- May use `jq` and `column`.
- Check syntax with `bash -n bin/sandbox`.

## Pinned versions

- The mitmproxy image (tag + index digest) appears in `proxy/Dockerfile` (`FROM`) and
  `MITM_IMAGE` in `bin/sandbox`; keep them equal (`sandbox selftest` checks it).
- `sandbox/Dockerfile` pins the Ubuntu base digest, NodeSource key fingerprint and
  `NODE_VERSION`, Neovim version + per-arch sha256, `NVM_VERSION` + sha256, `LAZYGIT_VERSION` / `DELTA_VERSION` / `GLOW_VERSION` / `OUCH_VERSION` / `UV_VERSION` / `RUSTUP_VERSION` / `RIPGREP_VERSION` / `ZOXIDE_VERSION` / `YAZI_VERSION` + per-arch sha256, `CLAUDE_CODE_VERSION`, `CODEX_VERSION`,
  the `docker:*-cli` image digest. Bump them deliberately; lookup commands are in the
  Dockerfile comments.
- `docker-compose.dind.yml` pins the `docker:*-dind` image digest; `bin/sandbox` pins
  `SYSBOX_VERSION` + per-arch sha256 (installed in the Colima VM by its provision script).

## Docs

- Keep `README.md` and `sandbox help` in sync with any new command.
