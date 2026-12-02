# nvm for agent shells, sourced from ~/.bashrc. nvm itself is in the image (/usr/local/share/nvm,
# root-owned, pinned in the Dockerfile); the Node versions it installs go to $NVM_DIR.
# `nvm install` downloads from nodejs.org/dist, which the strict policy allows.
export NVM_DIR="$HOME/.nvm"
[ -s /usr/local/share/nvm/nvm.sh ] || return 0
. /usr/local/share/nvm/nvm.sh --no-use
. /usr/local/share/nvm/bash_completion

# nvm refuses to work while NPM_CONFIG_PREFIX is set. That prefix (~/.npm-global, where Claude
# Code and Codex live) belongs to the image's Node; with an nvm Node active, global installs go
# into that Node's own directory instead. So nvm runs without it, and it comes back whenever
# the image's Node is the active one again (`nvm deactivate`, `nvm use system`).
eval "_sandbox_nvm() $(declare -f nvm | tail -n +2)"
nvm() {
  local _sandbox_rc
  unset NPM_CONFIG_PREFIX
  _sandbox_nvm "$@"; _sandbox_rc=$?
  case "$(command -v node)" in
    "$NVM_DIR"/*) ;;
    *) export NPM_CONFIG_PREFIX="$HOME/.npm-global" ;;
  esac
  return $_sandbox_rc
}

# `nvm alias default <version>` applies to new shells.
if [ -s "$NVM_DIR/alias/default" ]; then nvm use --silent default >/dev/null; fi
