# yazi, built from source at the same commit as the host's (Homebrew `yazi --HEAD`, see
# `brew info yazi`): the host's config and plugins use yazi's unreleased plugin API
# (File.stat, ...), which the v26.9.1 release binary lacks. Pinned: Rust image digest
# (>= the commit's rust-version), commit, sha256 of GitHub's source tarball; crates via
# Cargo.lock (--locked). To update: new commit SHA, then
#   curl -fsSL https://github.com/sxyazi/yazi/archive/<SHA>.tar.gz | shasum -a 256
#   docker buildx imagetools inspect rust:<VER>-bookworm   # the top-level "Digest"
FROM rust:1.99.1-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c AS yazi
ARG YAZI_COMMIT=40a91421893bfd1ae02ef7a55afd41f886558d8c
ARG YAZI_SRC_SHA256=f98e84d6d79523dfecdd0a2eebaad7f66b4f4332f12b57605311c9c98b11275d
RUN set -eu; \
    curl -fsSL -o /tmp/yazi.tar.gz "https://github.com/sxyazi/yazi/archive/${YAZI_COMMIT}.tar.gz"; \
    echo "${YAZI_SRC_SHA256}  /tmp/yazi.tar.gz" | sha256sum -c -; \
    mkdir /src; tar -xzf /tmp/yazi.tar.gz -C /src --strip-components=1; \
    cd /src; cargo build --release --locked -p yazi-fm -p yazi-cli; \
    install -m 755 target/release/yazi target/release/ya /usr/local/bin/; \
    yazi --version

# Base pinned by multi-arch index digest (ubuntu:24.04 as of 2026-11-27). To update:
#   docker buildx imagetools inspect ubuntu:24.04   # copy the top-level "Digest"
FROM ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b

ARG TARGETARCH
# Pinned build inputs. Upgrading is explicit: bump these (or pass --build-arg) and rebuild.
#   Node:   apt-cache madison nodejs (in the image), or the nodistro Packages index
#   Neovim: sha256 = the "digest" of each release asset on GitHub
#           (gh release view <tag> -R neovim/neovim --json assets)
#   CLIs:   npm view @anthropic-ai/claude-code version; npm view @openai/codex version
#   nvm:    gh release view -R nvm-sh/nvm; sha256 of the tag's source tarball:
#           curl -fsSL https://github.com/nvm-sh/nvm/archive/refs/tags/<TAG>.tar.gz | shasum -a 256
#   rustup: curl -fsSL https://static.rust-lang.org/rustup/release-stable.toml (version);
#           sha256 = https://static.rust-lang.org/rustup/archive/<VER>/<TARGET>/rustup-init.sha256
#   lazygit, delta, glow, ouch, uv, ripgrep, zoxide: sha256 = the "digest" of each release asset
#           (gh release view <tag> -R <repo> --json assets); versions match the host's where possible
ARG NODE_VERSION=22.23.5-1nodesource1
# NodeSource repo signing key ("NSolid <nsolid-gpg@nodesource.com>"), per nodesource/distributions
ARG NODESOURCE_FINGERPRINT=6F71F525282841EEDAF851B42F59B5F99B1BE0B4
ARG NVIM_VERSION=v0.12.6
ARG NVIM_SHA256_AMD64=474430d53e6264f6d6dd18db42d6dc9df3a1b56ca9e88a325bbf860e1a811d87
ARG NVIM_SHA256_ARM64=8f1f64a0bdb97247034038c3823c6cbad5bdf9ecd5751b85494b71c3ee04c815
ARG LAZYGIT_VERSION=0.66.3
ARG LAZYGIT_SHA256_AMD64=0a23f429a95f0d09db298b3c291536d818de066aa5a85c255806f0490ff6656b
ARG LAZYGIT_SHA256_ARM64=ac0b48237f3d0283813e7154ec063237e519532feb0470c0881a1793ee78fd42
ARG DELTA_VERSION=0.22.0
ARG DELTA_SHA256_AMD64=10d20fd7b7e0350e7996ff191a68bfd52093a2361c72b08f6fa10b31dd6782ce
ARG DELTA_SHA256_ARM64=9f462d3ffb74d188964f2f0c408619f1d63f60425f87f3dce83bab0db1c71313
ARG GLOW_VERSION=3.0.0
ARG GLOW_SHA256_AMD64=13e05e4b2acc18d2aee44291aefe6325b077ec321b631a0cfa780e8e3bc33f78
ARG GLOW_SHA256_ARM64=810c39f4691feb75e675a5f5f54b9fa091354e7599d9cf9c9fc9b97e47a99759
ARG OUCH_VERSION=0.8.3
ARG OUCH_SHA256_AMD64=f0664cbb3bf8c5c781637da2c8bb86b4561a8709f7e10ddb1188150e68e619a7
ARG OUCH_SHA256_ARM64=d3f856069f264a9f43128cd90491666a3344f1743f68a3f56ac8735072697a6f
ARG RIPGREP_VERSION=16.0.0
ARG RIPGREP_SHA256_AMD64=165451eaf35f977c0bd6cff1fb93e4fcce0ebd87e90a4b5e976507baf50f4a03
ARG RIPGREP_SHA256_ARM64=0b0bddcfaf42be1f3c56bf929d70defd1a2d96f2577aecbd7029a3734ddb4740
ARG ZOXIDE_VERSION=0.10.0
ARG ZOXIDE_SHA256_AMD64=2d93385b99f3e82cf2701609a1bffcad863fbeb75aa3fe7eb6be4d29be68b1ae
ARG ZOXIDE_SHA256_ARM64=f1f16c5d6298d63dee467eedea1cdcd8490e43e493bea43acd416dc9033ef641
ARG NVM_VERSION=v0.41.0
ARG NVM_SHA256=532560c9ecc6ef484279fcc1c600e9346537bc7913b891ffd0ec0caca5072694
ARG UV_VERSION=0.13.12
ARG UV_SHA256_AMD64=0bc2e0afabc7791518b20545e54bc5dec8c401b4063ce4b5060133a73210f8ee
ARG UV_SHA256_ARM64=33566e9a9736a658745e843cae59e9d749c46b370ec1a96394a1bbae4cfc64bc
ARG RUSTUP_VERSION=1.29.3
ARG RUSTUP_SHA256_AMD64=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55
ARG RUSTUP_SHA256_ARM64=9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282
ARG CLAUDE_CODE_VERSION=2.1.332
ARG CODEX_VERSION=0.172.0
ARG USER_UID=1000
ARG USER_GID=1000
ARG GIT_NAME="Sandbox Agent"
ARG GIT_EMAIL="agent@sandbox.local"

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 LC_ALL=C.UTF-8 TZ=UTC

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl gnupg git tmux fd-find fzf jq less \
      build-essential python3 python3-pip python3-venv unzip xz-utils \
      gosu procps file tree locales \
    && ln -s /usr/bin/fdfind /usr/local/bin/fd \
    && rm -rf /var/lib/apt/lists/*

# Node from NodeSource's apt repo: signing key checked against a pinned fingerprint,
# exact package version pinned (no curl | bash setup script).
RUN set -eu; \
    export GNUPGHOME="$(mktemp -d)"; \
    curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key -o /tmp/nodesource.key; \
    gpg --batch --show-keys --with-colons /tmp/nodesource.key > /tmp/nodesource.keyinfo; \
    [ "$(grep -c '^pub:' /tmp/nodesource.keyinfo)" = 1 ] || { echo "nodesource key: expected exactly one key" >&2; exit 1; }; \
    fpr="$(awk -F: '/^fpr:/ { print $10; exit }' /tmp/nodesource.keyinfo)"; \
    [ "$fpr" = "$NODESOURCE_FINGERPRINT" ] || { echo "nodesource key fingerprint mismatch: $fpr" >&2; exit 1; }; \
    install -d -m 755 /etc/apt/keyrings; \
    gpg --batch --dearmor < /tmp/nodesource.key > /etc/apt/keyrings/nodesource.gpg; \
    chmod 644 /etc/apt/keyrings/nodesource.gpg; \
    echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_${NODE_VERSION%%.*}.x nodistro main" \
      > /etc/apt/sources.list.d/nodesource.list; \
    apt-get update; \
    apt-get install -y --no-install-recommends "nodejs=${NODE_VERSION}"; \
    rm -rf /var/lib/apt/lists/* /tmp/nodesource.key /tmp/nodesource.keyinfo "$GNUPGHOME"

# Recent Neovim (apt's is too old for LazyVim), sha256-verified before extraction
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) A=x86_64; SUM="$NVIM_SHA256_AMD64" ;; \
      arm64) A=arm64;  SUM="$NVIM_SHA256_ARM64" ;; \
      *) echo "unsupported $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/nvim.tar.gz \
      "https://github.com/neovim/neovim/releases/download/${NVIM_VERSION}/nvim-linux-${A}.tar.gz"; \
    echo "${SUM}  /tmp/nvim.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/nvim.tar.gz -C /opt; \
    rm /tmp/nvim.tar.gz; \
    ln -s "/opt/nvim-linux-${A}/bin/nvim" /usr/local/bin/nvim

# Tools used by the lazygit / yazi configs (yazi previewers: mediainfo, ouch, pdftoppm;
# compress plugin: 7z; zoxide is a release binary below). Not included (too heavy):
# libreoffice, ffmpeg, imagemagick, so office/video previews stay empty.
RUN apt-get update && apt-get install -y --no-install-recommends \
      mediainfo 7zip poppler-utils \
    && rm -rf /var/lib/apt/lists/*

# lazygit, delta, glow, ouch, uv (+ uvx), ripgrep, zoxide: release binaries, sha256-verified
# before extraction.
# uv installs Pythons (`uv python install`) to ~/.local/share/uv and tools to ~/.local/bin.
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) R=x86_64; G=x86_64; i=1 ;; \
      arm64) R=aarch64; G=arm64; i=2 ;; \
      *) echo "unsupported $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    pick() { if [ "$i" = 1 ]; then echo "$1"; else echo "$2"; fi; }; \
    fetch() { \
      d="$(mktemp -d)"; \
      curl -fsSL -o "$d/pkg" "$1"; \
      echo "$2  $d/pkg" | sha256sum -c - >/dev/null; \
      mkdir "$d/x"; \
      case "$1" in *.zip) unzip -q "$d/pkg" -d "$d/x" ;; *) tar -xzf "$d/pkg" -C "$d/x" ;; esac; \
      shift 2; \
      for b in "$@"; do \
        f="$(find "$d/x" -type f -name "$b" | head -n 1)"; \
        [ -n "$f" ] || { echo "$b missing from archive" >&2; exit 1; }; \
        install -m 755 "$f" "/usr/local/bin/$b"; \
      done; \
      rm -rf "$d"; \
    }; \
    gh=https://github.com; \
    fetch "$gh/jesseduffield/lazygit/releases/download/v${LAZYGIT_VERSION}/lazygit_${LAZYGIT_VERSION}_linux_${G}.tar.gz" \
      "$(pick "$LAZYGIT_SHA256_AMD64" "$LAZYGIT_SHA256_ARM64")" lazygit; \
    fetch "$gh/dandavison/delta/releases/download/${DELTA_VERSION}/delta-${DELTA_VERSION}-${R}-unknown-linux-gnu.tar.gz" \
      "$(pick "$DELTA_SHA256_AMD64" "$DELTA_SHA256_ARM64")" delta; \
    fetch "$gh/charmbracelet/glow/releases/download/v${GLOW_VERSION}/glow_${GLOW_VERSION}_Linux_${G}.tar.gz" \
      "$(pick "$GLOW_SHA256_AMD64" "$GLOW_SHA256_ARM64")" glow; \
    fetch "$gh/ouch-org/ouch/releases/download/${OUCH_VERSION}/ouch-${R}-unknown-linux-gnu.tar.gz" \
      "$(pick "$OUCH_SHA256_AMD64" "$OUCH_SHA256_ARM64")" ouch; \
    fetch "$gh/astral-sh/uv/releases/download/${UV_VERSION}/uv-${R}-unknown-linux-gnu.tar.gz" \
      "$(pick "$UV_SHA256_AMD64" "$UV_SHA256_ARM64")" uv uvx; \
    fetch "$gh/BurntSushi/ripgrep/releases/download/${RIPGREP_VERSION}/ripgrep-${RIPGREP_VERSION}-${R}-unknown-linux-gnu.tar.gz" \
      "$(pick "$RIPGREP_SHA256_AMD64" "$RIPGREP_SHA256_ARM64")" rg; \
    fetch "$gh/ajeetdsouza/zoxide/releases/download/v${ZOXIDE_VERSION}/zoxide-${ZOXIDE_VERSION}-${R}-unknown-linux-musl.tar.gz" \
      "$(pick "$ZOXIDE_SHA256_AMD64" "$ZOXIDE_SHA256_ARM64")" zoxide; \
    for b in lazygit delta glow ouch uv uvx rg zoxide; do "$b" --version >/dev/null; done; \
    [ "$(uv --version | cut -d' ' -f2)" = "${UV_VERSION}" ]

COPY --from=yazi /usr/local/bin/yazi /usr/local/bin/ya /usr/local/bin/
RUN yazi --version && ya --version

# Docker CLI + compose/buildx plugins (static binaries) for the Sysbox Docker daemon of
# docker-compose.dind.yml. No daemon and no socket here; without that service it can't
# connect to anything. Image pinned by index digest; to update:
#   docker buildx imagetools inspect docker:<VERSION>-cli   # the top-level "Digest"
COPY --from=docker:29.10.0-cli@sha256:34507eb5069d8be82c95dd3b6987d4250fd5fee49b82e2509b7d7a7030740d6d \
     /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker:29.10.0-cli@sha256:34507eb5069d8be82c95dd3b6987d4250fd5fee49b82e2509b7d7a7030740d6d \
     /usr/local/libexec/docker/cli-plugins/ /usr/local/libexec/docker/cli-plugins/
RUN docker --version && docker compose version

# nvm, sha256-verified, root-owned so the pinned version is what runs. Node versions it
# installs go to the agent's ~/.nvm (NVM_DIR); the image's Node stays the default.
# Shell setup: nvm.bash (sourced from .bashrc).
RUN set -eu; \
    curl -fsSL -o /tmp/nvm.tar.gz "https://github.com/nvm-sh/nvm/archive/refs/tags/${NVM_VERSION}.tar.gz"; \
    echo "${NVM_SHA256}  /tmp/nvm.tar.gz" | sha256sum -c -; \
    mkdir -p /usr/local/share/nvm; \
    tar -xzf /tmp/nvm.tar.gz -C /usr/local/share/nvm --strip-components=1 --no-same-owner \
      --wildcards '*/nvm.sh' '*/nvm-exec' '*/bash_completion' '*/LICENSE.md'; \
    rm /tmp/nvm.tar.gz; \
    chmod -R go-w /usr/local/share/nvm; chmod 755 /usr/local/share/nvm/nvm-exec; \
    [ "$(bash -c '. /usr/local/share/nvm/nvm.sh --no-use && nvm --version')" = "${NVM_VERSION#v}" ]

# Non-root user (replace the stock "ubuntu" user)
RUN userdel -r ubuntu 2>/dev/null || true \
    && (getent group "${USER_GID}" >/dev/null || groupadd -g "${USER_GID}" agent) \
    && useradd -m -s /bin/bash -u "${USER_UID}" -g "${USER_GID}" agent \
    && chmod 755 /home/agent

USER agent
WORKDIR /home/agent
# Agent-writable bin dirs go AFTER the system dirs here, so a root process (e.g. a
# `docker exec` without -u) can't be hijacked by a shim named like a system command.
# entrypoint.sh resets PATH to system dirs only; agent shells prepend them via .bashrc.
# zoxide's database (`z` in bash and yazi) lives in the shell-history volume, so it survives
# rebuilds. An image ENV, not .bashrc: tmux popups (yazi) don't read .bashrc.
ENV NPM_CONFIG_PREFIX=/home/agent/.npm-global \
    _ZO_DATA_DIR=/home/agent/.history/zoxide \
    PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/home/agent/.npm-global/bin:/home/agent/.local/bin:/home/agent/.cargo/bin
# Exact CLI versions. Install scripts are skipped; only claude-code's own postinstall
# (copies the native binary from its platform package, no network) is run explicitly.
RUN mkdir -p .nvm .npm-global .claude .codex .config .local/share/nvim .local/state .cache .history \
    && npm install -g --ignore-scripts \
         "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" "@openai/codex@${CODEX_VERSION}" \
    && (cd .npm-global/lib/node_modules/@anthropic-ai/claude-code && node install.cjs) \
    && t="$(mktemp -d)" \
    && HOME="$t" TMPDIR="$t" CLAUDE_CONFIG_DIR="$t" CODEX_HOME="$t" \
       sh -c 'claude --version && codex --version' \
    && rm -rf "$t" \
    && npm cache clean --force \
    && ln -s /usr/local/share/nvm/nvm.sh /usr/local/share/nvm/nvm-exec .nvm/ \
    && git config --global user.name "${GIT_NAME}" \
    && git config --global user.email "${GIT_EMAIL}" \
    && git config --global init.defaultBranch main \
    && git config --global safe.directory '*' \
    && printf '%s\n' \
       'export PATH="$HOME/.npm-global/bin:$HOME/.local/bin:$HOME/.cargo/bin:$PATH"' \
       'export EDITOR=nvim VISUAL=nvim' \
       'export HISTFILE="$HOME/.history/bash_history" HISTSIZE=100000 HISTFILESIZE=100000' \
       'shopt -s histappend; PROMPT_COMMAND="history -a${PROMPT_COMMAND:+; $PROMPT_COMMAND}"' \
       "alias vim=nvim" \
       '. /etc/sandbox/nvm.bash' \
       'eval "$(zoxide init bash)"' \
       'PS1="\[\e[33m\][sandbox]\[\e[0m\] \w \$ "' >> .bashrc

# rustup (sha256-verified rustup-init) in ~/.cargo + ~/.rustup, no toolchain: the agent picks
# one (`rustup default stable`, rust-toolchain.toml), downloaded from static.rust-lang.org.
# Self-update off, so rustup stays at the pinned version.
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) T=x86_64-unknown-linux-gnu;  SUM="$RUSTUP_SHA256_AMD64" ;; \
      arm64) T=aarch64-unknown-linux-gnu; SUM="$RUSTUP_SHA256_ARM64" ;; \
      *) echo "unsupported $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    d="$(mktemp -d)"; \
    curl -fsSL -o "$d/rustup-init" "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/${T}/rustup-init"; \
    echo "${SUM}  $d/rustup-init" | sha256sum -c -; \
    chmod 755 "$d/rustup-init"; \
    "$d/rustup-init" -y --no-modify-path --default-toolchain none --profile default; \
    rm -rf "$d"; \
    rustup set auto-self-update disable; \
    [ "$(rustup --version 2>/dev/null | cut -d' ' -f2)" = "${RUSTUP_VERSION}" ]

# The host's diff settings that lazygit's config relies on (delta options from ~/.gitconfig;
# ~/.gitconfig itself is never copied: it can hold credentials and includes).
RUN git config --global core.pager delta \
    && git config --global interactive.diffFilter 'delta --color-only' \
    && git config --global delta.navigate true \
    && git config --global delta.line-numbers true \
    && git config --global delta.side-by-side true \
    && git config --global delta.syntax-theme 'Catppuccin Mocha' \
    && git config --global merge.conflictStyle zdiff3 \
    && git config --global diff.colorMoved default

USER root
ENV CLAUDE_CONFIG_DIR=/home/agent/.claude \
    CODEX_HOME=/home/agent/.codex \
    NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/mitmproxy.crt \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    CODEX_CA_CERTIFICATE=/etc/ssl/certs/ca-certificates.crt \
    EDITOR=nvim

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY sync-dotfiles /usr/local/bin/sync-dotfiles
COPY push-help /usr/local/bin/push-help
# The tmux config's prefix-y popup runs this wrapper (a copy of the host's ~/.local/bin one).
COPY yazi-tmux-popup /usr/local/bin/yazi-tmux-popup
# Instructions for the agents about the sandbox. Claude Code: managed CLAUDE.md, loaded in
# every session, root-owned. Codex has no system-wide file: sync-dotfiles puts the same text
# into $CODEX_HOME/AGENTS.md (agent-writable volume) on every start.
COPY agent-instructions.md /etc/claude-code/CLAUDE.md
COPY agent-instructions.md /etc/sandbox/AGENTS.md
COPY nvm.bash /etc/sandbox/nvm.bash
RUN chmod 755 /usr/local/bin/entrypoint.sh /usr/local/bin/sync-dotfiles /usr/local/bin/push-help \
    /usr/local/bin/yazi-tmux-popup \
    && chmod 644 /etc/claude-code/CLAUDE.md /etc/sandbox/AGENTS.md /etc/sandbox/nvm.bash

WORKDIR /workspace
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["sleep", "infinity"]
