#!/bin/sh
# Runs as root only long enough to trust the proxy CA, then drops to "agent".
#
# Everything here runs as root on every container start, while the agent controls
# /home/agent (and its writable layer survives `docker restart`). So: system-only PATH,
# absolute paths for the privilege drop, and never follow agent-planted symlinks.
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
set -eu

AGENT_PATH=/home/agent/.npm-global/bin:/home/agent/.local/bin:/home/agent/.cargo/bin:$PATH
CA_SRC=/run/mitm-ca.pem
CA_DST=/usr/local/share/ca-certificates/mitmproxy.crt   # root-owned dir, 755

if [ -s "$CA_SRC" ]; then
  cp --remove-destination "$CA_SRC" "$CA_DST"
  chmod 644 "$CA_DST"
  update-ca-certificates >/dev/null 2>&1
else
  echo "entrypoint: WARNING proxy CA not found at $CA_SRC; HTTPS will fail" >&2
fi

# Named volumes: make sure the agent owns their roots. Skip any path that is (or goes
# through) a symlink, so a planted link can't turn this into chown-anything-as-root.
# Do not chown the host directory in opt-in bind mode.
workspace_volume=""
if [ "${SANDBOX_WORKSPACE:-volume}" = volume ]; then workspace_volume=/workspace; fi
for d in /home/agent/.claude /home/agent/.codex /home/agent/.local/share/nvim /home/agent/.history $workspace_volume; do
  if [ -L "$d" ] || [ ! -d "$d" ] || [ "$(readlink -f "$d")" != "$d" ]; then
    echo "entrypoint: WARNING $d is not a plain directory; not touching it" >&2
    continue
  fi
  [ "$(stat -c %U "$d")" = agent ] || chown -h agent: "$d"
done

/usr/sbin/gosu agent env PATH="$AGENT_PATH" /usr/local/bin/sync-dotfiles || true
touch /run/sandbox-ready
exec /usr/sbin/gosu agent env PATH="$AGENT_PATH" "$@"
