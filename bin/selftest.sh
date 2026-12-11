# shellcheck shell=bash
# `sandbox selftest [--modes]`: end-to-end checks of the running stack against
# docs/agents/security-invariants.md. Sourced by bin/sandbox (uses compose, current_mode,
# lock_policy, write_mode, ...). Bash 3.2, BSD or GNU userland.
#
# The oracle is the audit log, not curl exit codes: every refusal must show up there with
# the expected reason. Only records written after the test started are looked at.
#
# Without --modes the egress mode is never changed: checks run for the current mode only.
# With --modes the mode is switched to strict, log and an invalid value (must act as
# strict) for a few seconds each, then restored, also on Ctrl-C or error. Open WebSockets
# that strict doesn't allow are cut during the strict phase, and the log phase briefly
# allows any public host; don't run it while an agent is mid-task.

ST_PASS=0 ST_FAIL=0 ST_FAILED="" ST_RUN="" ST_LOG0=0

st_ok()  { ST_PASS=$((ST_PASS + 1)); printf '  ok    %s\n' "$1"; }
st_bad() {
  ST_FAIL=$((ST_FAIL + 1)); ST_FAILED="$ST_FAILED"$'\n'"  $1"
  printf '  FAIL  %s%s\n' "$1" "${2:+  ($2)}"
}
# Advisory: printed, never counted as a failure.
st_note() { printf '  note  %s\n' "$1"; }

st_is() { if [[ "$2" == "$3" ]]; then st_ok "$1"; else st_bad "$1" "got '$2', want '$3'"; fi; }

# Audit records written since the test started (the proxy may have rotated the log meanwhile:
# then the new records start in .1).
st_records() {
  local n; n=$(wc -l < logs/http-audit.jsonl | tr -d ' ')
  if [[ "$n" -lt "$ST_LOG0" && -f logs/http-audit.jsonl.1 ]]; then
    tail -n +"$((ST_LOG0 + 1))" logs/http-audit.jsonl.1; cat logs/http-audit.jsonl
  else
    tail -n +"$((ST_LOG0 + 1))" logs/http-audit.jsonl
  fi
}

# st_log NAME JQ_FILTER: pass if some new audit record matches; on failure show the
# closest records (same host) to explain why.
st_log() {
  local name="$1" filter="$2" host="${3:-}"
  if st_records | jq -e -s "any(.[]; $filter)" >/dev/null 2>&1; then
    st_ok "$name"
  else
    st_bad "$name" "no matching audit record"
    [[ -z "$host" ]] || st_records | jq -c --arg h "$host" \
      'select((.host // "" | sub(":[0-9]+$"; "")) == $h)
       | {type, mode: (.mode // .policy.mode), verdict: .policy.verdict, reason: (.reason // .policy.reason)}' \
      2>/dev/null | tail -n 3 | sed 's/^/          /'
  fi
}

st_set_mode() {   # caller holds the policy lock
  [[ -n "$HAVE_LOCK" ]] || die "selftest: st_set_mode without the policy lock"
  write_mode "$1"
  sleep 1   # Docker Desktop bind mounts can lag a moment behind host writes
}

# curl from inside the sandbox as the agent. Prints "EXIT CODE" (CODE 000 = no response).
st_curl() {
  compose exec -T -u agent -w /workspace sandbox \
    curl -s -m 10 -o /dev/null -w '%{http_code}' "$@" </dev/null 2>/dev/null
  printf ' %s\n' "$?"
}
# st_refused NAME CURL_ARGS...: the request got no upstream response (connect refused, or
# the proxy's own 403/502).
st_refused() {
  local name="$1" r; shift
  read -r -a r <<< "$(st_curl "$@")"
  case "${r[0]}" in 000|403|502) st_ok "$name" ;; *) st_bad "$name" "HTTP ${r[0]}" ;; esac
}

st_hardening() {
  echo "Container and host setup"
  local pid sid pj sj net out f want got

  pid=$(compose ps -q proxy 2>/dev/null || true); sid=$(compose ps -q sandbox 2>/dev/null || true)
  [[ -n "$pid" && -n "$sid" ]] || die "proxy and sandbox must be running (sandbox up)."
  pj=$(docker inspect "$pid") || die "docker inspect failed."; sj=$(docker inspect "$sid") || die "docker inspect failed."

  # Running containers built from the current code (a stale container keeps old rules).
  # Content, not image IDs: rebuilds yield new IDs that compose doesn't recreate for.
  # As the agent: never exec as root into the sandbox (agent-controlled binaries).
  out=$(compose exec -T -u agent sandbox sh -c 'sha256sum /usr/local/bin/entrypoint.sh /usr/local/bin/sync-dotfiles
    PATH=/home/agent/.npm-global/bin:/home/agent/.cargo/bin:$PATH; claude --version; codex --version
    uv --version; rustup --version 2>/dev/null' </dev/null 2>&1 || true)
  for f in entrypoint.sh sync-dotfiles; do
    got=$(awk -v f="/usr/local/bin/$f" '$2 == f {print $1}' <<<"$out")
    st_is "sandbox: $f equals sandbox/$f" "$got" "$(shasum -a 256 "sandbox/$f" | cut -d' ' -f1)"
  done
  # Agent instructions: Claude Code's managed CLAUDE.md, and the block at the top of Codex's
  # global AGENTS.md (written by sync-dotfiles on start).
  got=$(compose exec -T -u agent sandbox sh -c 'sha256sum /etc/claude-code/CLAUDE.md; head -n 2 "$CODEX_HOME/AGENTS.md"' </dev/null 2>&1 || true)
  st_is "sandbox: /etc/claude-code/CLAUDE.md equals sandbox/agent-instructions.md" \
    "$(awk '$2 == "/etc/claude-code/CLAUDE.md" {print $1}' <<<"$got")" "$(shasum -a 256 sandbox/agent-instructions.md | cut -d' ' -f1)"
  st_is "sandbox: Codex AGENTS.md starts with the sandbox instructions" \
    "$(sed -n '2,3p' <<<"$got" | cut -c 1-20 | tr '\n' '|')" "<!-- sandbox:begin (|$(head -n 1 sandbox/agent-instructions.md | cut -c 1-20)|"
  for f in CLAUDE_CODE_VERSION CODEX_VERSION UV_VERSION RUSTUP_VERSION; do
    want=$(sed -n "s/^ARG $f=//p" sandbox/Dockerfile)
    [[ -n "$want" ]] && grep -qF "$want" <<<"$out" && st_ok "sandbox: CLI version $f=$want" \
      || st_bad "sandbox: CLI version $f=$want" "rebuild: sandbox rebuild"
  done
  out=$(compose exec -T proxy python3 -I -B -c '
import glob, hashlib, os
for f in sorted(glob.glob("/addon/*.py")):
    print(hashlib.sha256(open(f, "rb").read()).hexdigest(), os.path.basename(f))' 2>&1 || true)
  want=$(cd proxy && for f in *.py; do printf '%s %s\n' "$(shasum -a 256 "$f" | cut -d' ' -f1)" "$f"; done)
  if [[ "$out" == "$want" ]]; then st_ok "proxy addon code equals proxy/*.py"
  else st_bad "proxy addon code equals proxy/*.py" "rebuild: sandbox up proxy"; fi
  st_is "proxy base image pin equals MITM_IMAGE in bin/sandbox" \
    "$(sed -n 's/^FROM //p' proxy/Dockerfile | head -n 1)" "$MITM_IMAGE"
  st_is "proxy is healthy (enforcement probe)" "$(jq -r '.[0].State.Health.Status' <<<"$pj")" healthy

  # Network: sandbox on the internal network only, nothing published.
  net=$(jq -r '.[0].NetworkSettings.Networks | keys | join(",")' <<<"$sj")
  case "$net" in *_internal) ;; *) net="" ;; esac
  [[ -n "$net" && "$net" != *,* ]] && st_ok "sandbox is on the internal network only" \
    || st_bad "sandbox is on the internal network only" "$(jq -r '.[0].NetworkSettings.Networks | keys | join(",")' <<<"$sj")"
  [[ -z "$net" ]] || st_is "internal network has no outside route (internal: true)" \
    "$(docker network inspect -f '{{.Internal}}' "$net")" true
  st_is "sandbox publishes no ports" \
    "$(jq -r '[.[0].HostConfig.PortBindings // {} | to_entries[]] | length' <<<"$sj")" 0

  # Privileges.
  for f in "sandbox:$sj:CHOWN,SETGID,SETUID" "proxy:$pj:SETGID,SETUID"; do
    local who="${f%%:*}" j="${f#*:}"; want="${j##*:}"; j="${j%:*}"
    st_is "$who: not privileged" "$(jq -r '.[0].HostConfig.Privileged' <<<"$j")" false
    st_is "$who: cap_drop ALL" "$(jq -r '.[0].HostConfig.CapDrop // [] | map(ascii_upcase | sub("^CAP_"; "")) | index("ALL") != null' <<<"$j")" true
    got=$(jq -r '.[0].HostConfig.CapAdd // [] | map(ascii_upcase | sub("^CAP_"; "")) | sort | join(",")' <<<"$j")
    st_is "$who: added capabilities" "$got" "$want"
    st_is "$who: no-new-privileges" "$(jq -r '.[0].HostConfig.SecurityOpt // [] | any(startswith("no-new-privileges"))' <<<"$j")" true
  done
  st_is "proxy: read-only root filesystem" "$(jq -r '.[0].HostConfig.ReadonlyRootfs' <<<"$pj")" true
  # Host-provided secrets (sandbox secret): read-only, proxy only (the sandbox's mounts are
  # checked against an allowlist below).
  st_is "proxy: secrets/ mounted read-only at /secrets" \
    "$(jq -r '[.[0].Mounts[] | select(.Destination == "/secrets") | (.Source | endswith("/secrets")) and (.RW | not)] | . == [true]' <<<"$pj")" true
  st_is "sandbox: pids/memory limits set" \
    "$(jq -r '.[0].HostConfig | (.PidsLimit // 0) > 0 and (.Memory // 0) > 0' <<<"$sj")" true

  # Mounts: the only writable bind mount is the workspace; read-only ones are known; no
  # Docker socket, no CA key.
  got=$(jq -r '[.[0].Mounts[] | select(.Type == "bind" and .RW) | .Destination] | sort | join(",")' <<<"$sj")
  local workspace_bind="" workspace_type=volume
  if [[ "$SANDBOX_WORKSPACE" == bind ]]; then workspace_bind=/workspace; workspace_type=bind; fi
  st_is "sandbox: writable bind mounts" "$got" "$workspace_bind"
  st_is "sandbox: workspace mount type and writable flag" \
    "$(jq -r '.[] | .Mounts[] | select(.Destination == "/workspace") | .Type + ":" + (.RW|tostring)' <<<"$sj")" "$workspace_type:true"
  if [[ "$SANDBOX_WORKSPACE" == volume ]]; then
    st_is "sandbox: project-local named workspace" \
      "$(jq -r '.[] | .Mounts[] | select(.Destination == "/workspace") | .Name' <<<"$sj")" "${PROJECT}_workspace"
    st_is "sandbox: local volume driver, no bind options" \
      "$(docker volume inspect "${PROJECT}_workspace" | jq -r '.[0] | .Driver == "local" and ((.Options // {}) | length == 0)')" true
  fi
  st_is "sandbox: agent can write workspace" \
    "$(compose exec -T -u agent sandbox sh -c 'p=$(mktemp /workspace/.selftest.XXXXXX) && rm -f "$p" && echo yes' </dev/null)" yes
  got=$(jq -r '[.[0].Mounts[] | select(.Type == "bind" and (.RW | not)) | .Destination
               | select((IN("/run/mitm-ca.pem", "/host-config/nvim", "/host-config/tmux",
                            "/host-config/lazygit/config.yml", "/host-config/tmux-which-key/config.yaml",
                            "/etc/claude-code/managed-settings.json")
                         or test("^/host-config/yazi/(yazi\\.toml|keymap\\.toml|theme\\.toml|init\\.lua|package\\.toml|plugins|flavors)$"))
                        | not)] | join(",")' <<<"$sj")
  st_is "sandbox: no unexpected read-only bind mounts" "$got" ""
  st_is "sandbox: only the CA public cert is mounted from ca/" \
    "$(jq -r '[.[0].Mounts[] | select(.Destination == "/run/mitm-ca.pem") | .Source | endswith("/ca/mitmproxy-ca-cert.pem")] | all' <<<"$sj")" true
  st_is "sandbox: no Docker socket mounted" \
    "$(jq -r '[.[0].Mounts[] | select((.Source + .Destination) | test("docker\\.sock"))] | length' <<<"$sj")" 0

  # Proxy process: dropped root, no caps, addon not reloadable.
  out=$(compose exec -T proxy sh -c 'grep -E "^(Uid|CapEff|NoNewPrivs):" /proc/1/status; tr "\0" " " </proc/1/cmdline' 2>&1 || true)
  [[ "$(awk '/^Uid:/ {print $2}' <<<"$out")" =~ ^[1-9][0-9]*$ ]] && st_ok "proxy: runs as non-root" \
    || st_bad "proxy: runs as non-root" "$(grep '^Uid:' <<<"$out")"
  st_is "proxy: no effective capabilities" "$(awk '/^CapEff:/ {print $2}' <<<"$out")" 0000000000000000
  case "$out" in
    *launch.py*" -s "*|*" --scripts"*) st_bad "proxy: addon built in (launch.py, no -s)" "$(tail -n 1 <<<"$out")" ;;
    *launch.py*) st_ok "proxy: addon built in (launch.py, no -s)" ;;
    *) st_bad "proxy: addon built in (launch.py, no -s)" "$(tail -n 1 <<<"$out")" ;;
  esac

  # Host-side secrets: owner-only.
  for f in logs:700 ca:700 state:700 secrets:700 logs/http-audit.jsonl:600 ca/mitmproxy-ca.pem:600 \
           state/pins.json:600 state/vault.json:600; do
    [[ -e "${f%:*}" ]] || continue
    got=$(stat -c %a "${f%:*}" 2>/dev/null || stat -f %Lp "${f%:*}")
    st_is "${f%:*} is mode ${f#*:}" "$got" "${f#*:}"
  done

  if [[ -s state/pins.json ]]; then
    st_is "state/pins.json holds hashes only (no token text)" \
      "$(grep -cE 'sk-[a-z]{3}|eyJ[A-Za-z0-9_-]{10}' state/pins.json || true)" 0
  fi

  # Inside the sandbox, as the agent.
  out=$(compose exec -T -u agent sandbox bash -c '
    grep -E "^(CapEff|NoNewPrivs):" /proc/self/status
    echo "uid: $(id -u)"
    command -v sudo >/dev/null && echo "sudo: yes" || echo "sudo: no"
    for s in /var/run/docker.sock /run/docker.sock; do [ -e "$s" ] && echo "docksock: $s"; done
    grep -ls "PRIVATE KEY" /run/mitm-ca.pem /usr/local/share/ca-certificates/* 2>/dev/null | sed "s/^/key: /"
    awk "NR > 1 && \$2 == \"00000000\" {print \"route4: \" \$1}" /proc/net/route
    awk "\$2 == \"00\" && \$10 != \"lo\" {print \"route6: \" \$10}" /proc/net/ipv6_route
    getent hosts example.com >/dev/null && echo "dns: resolves"
    curl --noproxy "*" -s -m 4 -o /dev/null https://1.1.1.1 && echo "direct: connected"
    true' </dev/null 2>&1 || true)
  st_is "sandbox: agent uid matches host uid" "$(awk '/^uid:/ {print $2}' <<<"$out")" "$USER_UID"
  st_is "sandbox: agent has no effective capabilities" "$(awk '/^CapEff:/ {print $2}' <<<"$out")" 0000000000000000
  st_is "sandbox: no_new_privs set" "$(awk '/^NoNewPrivs:/ {print $2}' <<<"$out")" 1
  st_is "sandbox: no sudo" "$(awk '/^sudo:/ {print $2}' <<<"$out")" no
  st_is "sandbox: no Docker socket" "$(grep -c '^docksock:' <<<"$out")" 0
  st_is "sandbox: no private key (only the CA cert)" "$(grep -c '^key:' <<<"$out")" 0
  st_is "sandbox: no default route (IPv4/IPv6)" "$(grep -c '^route[46]:' <<<"$out")" 0
  st_is "sandbox: external DNS does not resolve" "$(grep -c '^dns:' <<<"$out")" 0
  st_is "sandbox: direct connection bypassing the proxy fails" "$(grep -c '^direct:' <<<"$out")" 0

  if [[ "${DOCKER_CONTEXT:-}" == "$VM_CONTEXT" ]]; then st_vm_mounts; else st_file_sharing; fi
  if dind_enabled; then st_dind; fi

  for f in test_policy.py:"policy engine unit tests" test_audit.py:"credential pinning tests (real addon hooks)"; do
    if compose exec -T proxy python3 -I -B -W ignore "/addon/${f%%:*}" >/dev/null 2>&1; then
      st_ok "${f#*:} (in the proxy)"
    else st_bad "${f#*:} (in the proxy)" "run: sandbox policy-selftest"; fi
  done
}

# Docker Desktop (macOS) file sharing: which host folders containers may bind-mount. Read
# from its settings file only; nothing is mounted. The key name isn't documented, hence the
# loose match. Advisory: it limits mounts, not necessarily what the VM itself can read.
st_file_sharing() {
  local f="$HOME/Library/Group Containers/group.com.docker/settings-store.json" dirs d h
  [[ "$(uname -s)" == Darwin && -f "$f" ]] || return 0
  h=$(cd "$HOME" && pwd -P)
  dirs=$(jq -r 'to_entries[] | select(.key | test("(?i)^filesharingdirector")) | .value[]?' "$f" 2>/dev/null || true)
  if [[ -z "$dirs" ]]; then
    st_note "Docker Desktop file sharing is at its defaults: all of /Users is mountable (docs/setup.md: Recommended Docker Desktop settings)"
    return 0
  fi
  while IFS= read -r d; do
    d=${d%/}
    if [[ -z "$d" || "$h" == "$d" || "$h" == "$d"/* ]]; then
      st_note "Docker Desktop shares '${d:-/}', which contains your home folder (docs/setup.md: Recommended Docker Desktop settings)"
      return 0
    fi
  done <<< "$dirs"
  st_ok "Docker Desktop file sharing doesn't include your whole home folder"
}

# Colima VM (`sandbox vm`): the host paths the VM itself mounts, read from inside the VM.
# Unlike Docker Desktop's file sharing, this bounds what an escape into the VM can reach.
st_vm_mounts() {
  local got
  if ! got=$(vm_actual_mounts 2>/dev/null) || [[ -z "$got" ]]; then
    st_bad "Colima VM: mounts readable (colima ssh)"; return 0
  fi
  if awk -F'\t' -v h="$HOME" '$1 == h || index(h "/", $1 "/") == 1 {f = 1} END {exit !f}' <<<"$got"; then
    st_bad "Colima VM: home folder not mounted" "$(tr '\t\n' ' ;' <<<"$got")"
  else st_ok "Colima VM: home folder not mounted"; fi
  st_is "Colima VM: mounts exactly what the stack needs" "$(tr '\t\n' ' ;' <<<"$got")" \
    "$(vm_mounts | sort | tr '\t\n' ' ;')"
}

# Docker inside the sandbox (docker-compose.dind.yml): a Sysbox container, never privileged,
# internal network only, no host paths beyond the workspace and the CA cert, TLS client
# certs required.
st_dind() {
  local id dj out
  id=$(compose ps -q docker 2>/dev/null || true)
  if [[ -z "$id" ]]; then st_bad "docker (Sysbox) service is running"; return 0; fi
  dj=$(docker inspect "$id")
  st_is "docker: runtime sysbox-runc" "$(jq -r '.[0].HostConfig.Runtime' <<<"$dj")" sysbox-runc
  st_is "docker: not privileged" "$(jq -r '.[0].HostConfig.Privileged' <<<"$dj")" false
  st_is "docker: on the internal network only" \
    "$(jq -r '.[0].NetworkSettings.Networks | keys | map(endswith("_internal")) | (length == 1 and all)' <<<"$dj")" true
  st_is "docker: publishes no ports" \
    "$(jq -r '[.[0].HostConfig.PortBindings // {} | to_entries[]] | length' <<<"$dj")" 0
  st_is "docker: bind mounts (rw/ro)" \
    "$(jq -r '[.[0].Mounts[] | select(.Type == "bind") | .Destination + ":" + (if .RW then "rw" else "ro" end)] | sort | join(",")' <<<"$dj")" \
    "$(if [[ "$SANDBOX_WORKSPACE" == bind ]]; then echo '/run/mitm-ca.pem:ro,/workspace:rw'; else echo '/run/mitm-ca.pem:ro'; fi)"
  local workspace_mount
  workspace_mount=$(jq -r '.[0].Mounts[] | select(.Destination == "/workspace") | .Type + ":" + (.Name // .Source) + ":" + (.RW|tostring)' <<<"$dj")
  st_is "docker: shares exactly the sandbox workspace" "$workspace_mount" \
    "$(docker inspect "$(compose ps -q sandbox)" | jq -r '.[0].Mounts[] | select(.Destination == "/workspace") | .Type + ":" + (.Name // .Source) + ":" + (.RW|tostring)')"
  st_is "docker: no host Docker socket" \
    "$(jq -r '[.[0].Mounts[] | select(.Type == "bind" and (.Source | test("docker\\.sock")))] | length' <<<"$dj")" 0
  out=$(compose exec -T docker awk 'NR > 1 && $2 == "00000000" {print "route4"}' /proc/net/route </dev/null 2>&1 || true)
  st_is "docker: no default route (its containers can't get out either)" "$(grep -c route4 <<<"$out")" 0

  out=$(compose exec -T -u agent sandbox bash -c '
    docker version --format "server: {{.Server.Version}}" 2>/dev/null
    echo "nocert: $(curl --noproxy "*" -s -m 4 -o /dev/null -w "%{http_code}" --cacert /run/docker-certs/ca.pem https://docker:2376/version)"
    echo "plain: $(curl --noproxy "*" -s -m 4 -o /dev/null -w "%{http_code}" http://docker:2375/version)"
    true' </dev/null 2>&1 || true)
  st_is "sandbox: reaches its Docker daemon over TLS" "$(grep -c '^server: [0-9]' <<<"$out")" 1
  st_is "docker: refuses TLS clients without the client cert" "$(awk '/^nocert:/ {print $2}' <<<"$out")" 000
  st_is "docker: no plain-TCP API (:2375)" "$(awk '/^plain:/ {print $2}' <<<"$out")" 000
}

st_strict() {
  local r p="/sandbox-selftest-$ST_RUN"
  # A pinned public file gives anonymous CI runners a 200 without using GitHub's REST API quota.
  local allowed_url="https://raw.githubusercontent.com/filipurminsky/agent-portunus/c686b9c22ce3099c2c8254455cb96dfc1be48214/README.md"
  echo "Strict mode"
  st_is "the proxy tells the agent the mode (http://sandbox-mode.invalid/)" "$(st_mode_endpoint)" strict
  st_policy_endpoint
  read -r -a r <<< "$(st_curl "$allowed_url")"
  st_is "allowed: GET $allowed_url" "${r[*]}" "200 0"
  st_log "  ...logged as allow" \
    ".type == \"http\" and .method == \"GET\" and .url == \"$allowed_url\" and .status == 200 and .policy.mode == \"strict\" and .policy.verdict == \"allow\"" \
    raw.githubusercontent.com

  local t0; t0=$(date +%s)
  st_refused "host not in policy: example.com" https://example.com/
  st_log "  ...refused at connect, not in policy" \
    '.type == "blocked" and .host == "example.com" and (.reason | test("not in the strict policy"))' example.com
  # Hold-and-approve is off unless `sandbox approve` runs: then nothing is held.
  if [[ -e policy/approve-window ]]; then
    st_note "sandbox approve is running: skipped the not-held checks"
  else
    if (( $(date +%s) - t0 < 8 )); then st_ok "  ...at once (no approve window: not held)"
    else st_bad "  ...at once (no approve window: not held)" "took $(( $(date +%s) - t0 )) s"; fi
    if st_records | jq -e -s 'any(.[]; .type == "held")' >/dev/null 2>&1; then
      st_bad "  ...no held record without an approve window" "found one"
    else st_ok "  ...no held record without an approve window"; fi
  fi

  read -r -a r <<< "$(st_curl -X POST https://api.github.com$p)"
  st_is "method not allowed: POST api.github.com (403, never sent upstream)" "${r[0]}" 403
  st_log "  ...logged as deny" "(.url // \"\" | endswith(\"$p\")) and .method == \"POST\" and .policy.verdict == \"deny\""

  read -r -a r <<< "$(st_curl http://github.com$p)"
  st_is "plain http refused" "${r[0]}" 403
  st_log "  ...https-only reason" "(.url // \"\" | endswith(\"$p\")) and (.policy.reason | test(\"only https\"))"

  st_refused "IP literal refused: https://1.1.1.1" https://1.1.1.1/
  st_log "  ...IP literal reason" '.type == "blocked" and .host == "1.1.1.1" and (.reason | test("IP literal"))' 1.1.1.1

  st_refused "non-443 port refused: github.com:22" https://github.com:22/
  st_log "  ...port reason" '.type == "blocked" and .host == "github.com" and .port == 22 and (.reason | test("port 22"))' github.com

  read -r -a r <<< "$(st_curl -H 'Host: example.com' https://api.github.com$p)"
  st_is "domain fronting refused (SNI api.github.com, Host example.com)" "${r[0]}" 403
  st_log "  ...fronting reason" "(.url // \"\" | endswith(\"$p\")) and (.policy.reason | test(\"domain fronting\"))"

  read -r -a r <<< "$(st_curl https://api.anthropic.com/api/hello)"
  st_is "AI host without credentials passes (api.anthropic.com/api/hello)" "${r[0]}" 200
  if [[ "$(window_state)" == closed ]]; then
    read -r -a r <<< "$(st_curl -H "Authorization: Bearer sk-ant-selftest-$ST_RUN-not-a-real-token" \
           "https://api.anthropic.com/api/hello$p")"
    st_is "unpinned credential refused (403, never sent upstream)" "${r[0]}" 403
    st_log "  ...credential-not-pinned reason" \
      "(.url // \"\" | contains(\"$p\")) and (.policy.reason | test(\"credential not pinned\"))"
  else
    echo "  skip  unpinned-credential check: the login window is open (it would pin the test token)"
  fi

  read -r -a r <<< "$(st_curl -X POST -H 'content-type: application/json' \
         --data '{"model":"m","max_tokens":1,"messages":[],"tools":[{"type":"web_fetch_20260209","name":"web_fetch"}]}' \
         "https://api.anthropic.com/v1/messages?st=$ST_RUN")"
  st_is "model API guard: web_fetch request refused (403, never sent upstream)" "${r[0]}" 403
  st_log "  ...model API guard reason" \
    "(.url // \"\" | contains(\"/v1/messages\")) and (.policy.reason // \"\" | test(\"model API guard\"))"

  # OpenAI: writes only on the model endpoints (a ChatGPT conversation can browse, a Codex
  # cloud task has its own network), WebSockets only there too (an upgrade is a GET).
  read -r -a r <<< "$(st_curl -X POST -H 'content-type: application/json' --data '{}' \
         "https://chatgpt.com/backend-api/conversation$p")"
  st_is "OpenAI: POST chatgpt.com/backend-api/conversation refused (403)" "${r[0]}" 403
  st_log "  ...logged as deny" \
    "(.url // \"\" | endswith(\"/backend-api/conversation$p\")) and .policy.verdict == \"deny\""
  # Force HTTP/1.1: HTTP/2 drops Connection and Upgrade headers, turning this
  # into an ordinary GET instead of exercising the WebSocket guard.
  read -r -a r <<< "$(st_curl --http1.1 -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' \
         -H 'Sec-WebSocket-Key: c2FuZGJveHNlbGZ0ZXN0IQ==' "https://chatgpt.com/backend-api/selftest-ws$p")"
  st_is "OpenAI: WebSocket outside the model endpoints refused (403)" "${r[0]}" 403
  st_log "  ...model API guard reason" \
    "(.url // \"\" | endswith(\"/selftest-ws$p\")) and (.policy.reason // \"\" | test(\"WebSocket outside the model endpoints\"))"

  st_refused "private address refused: 169.254.169.254" http://169.254.169.254/
  st_refused "private address refused: host.docker.internal" https://host.docker.internal/
}

# Temporary rules (`sandbox allow --for`): they match until their end, then stop on the
# proxy's own clock, with no file change: at connect (host has no rule left) and per request
# (host keeps a longer rule). policy/local.policy is changed for ~20 s and put back, also on
# Ctrl-C or error (cleanup() in bin/sandbox restores RESTORE_LOCAL).
st_temporary() {
  local own="" tmp now end r p="/sandbox-selftest-$ST_RUN"
  echo "Temporary allow rules"
  [[ -n "$HAVE_LOCK" ]] || { lock_policy; own=1; }
  if [[ -f "$LOCAL_POLICY" ]]; then
    RESTORE_LOCAL=policy/.strict.local-selftest   # gitignored (policy/.strict.*)
    cp -p "$LOCAL_POLICY" "$RESTORE_LOCAL"
  else
    RESTORE_LOCAL=missing
  fi
  now=$(date +%s); end=$((now + 15))
  tmp=$(mktemp policy/.strict.new.XXXXXX); add_cleanup "$tmp"
  { [[ ! -f "$LOCAL_POLICY" ]] || cat "$LOCAL_POLICY"
    printf '\n[selftest-%s]\n' "$ST_RUN"
    printf 'example.org  GET,HEAD  %s/**  until=%s\n' "$p" "$end"
    printf 'example.net  GET,HEAD  %s/keep  until=%s\n' "$p" "$((now + 600))"
    printf 'example.net  GET,HEAD  %s/short  until=%s\n' "$p" "$end"; } > "$tmp"
  if ! policy_validate "$tmp"; then
    st_bad "temporary rules accepted by the proxy's parser" "rebuild the proxy: sandbox up proxy"
  else
    mv -f "$tmp" "$LOCAL_POLICY"; sleep 1
    read -r -a r <<< "$(st_curl "https://example.org$p/x")"
    case "${r[0]}" in 000|403|502) st_bad "temporary rule allows its host: example.org" "HTTP ${r[0]}" ;;
      *) st_ok "temporary rule allows its host: example.org" ;; esac
    st_log "  ...logged as allow by a temporary rule" \
      "(.url // \"\" | contains(\"$p/x\")) and .policy.verdict == \"allow\" and (.policy.rule // \"\" | test(\"temporary\"))" example.org
    read -r -a r <<< "$(st_curl "https://example.net$p/short")"
    case "${r[0]}" in 000|403|502) st_bad "temporary path rule allows its path" "HTTP ${r[0]}" ;;
      *) st_ok "temporary path rule allows its path" ;; esac
    now=$(date +%s)
    [[ $now -ge $end ]] || sleep $((end - now + 1))
    st_refused "expired temporary rule: example.org refused again" "https://example.org$p/x"
    st_log "  ...refused at connect, not in policy" \
      '.type == "blocked" and .host == "example.org" and (.reason | test("not in the strict policy"))' example.org
    read -r -a r <<< "$(st_curl "https://example.net$p/short")"
    st_is "expired temporary path rule: 403 (host still has another rule)" "${r[0]}" 403
    st_log "  ...not allowed for that path" \
      "(.url // \"\" | contains(\"$p/short\")) and .policy.verdict == \"deny\" and (.policy.reason | test(\"not allowed for example.net\"))" example.net
    read -r -a r <<< "$(st_curl "https://example.net$p/keep")"
    case "${r[0]}" in 000|403|502) st_bad "unexpired temporary rule still allows" "HTTP ${r[0]}" ;;
      *) st_ok "unexpired temporary rule still allows" ;; esac
  fi
  if [[ "$RESTORE_LOCAL" == missing ]]; then rm -f "$LOCAL_POLICY"; else mv -f "$RESTORE_LOCAL" "$LOCAL_POLICY"; fi
  # shellcheck disable=SC2034  # read by bin/sandbox's cleanup() (EXIT trap)
  RESTORE_LOCAL=""
  [[ -z "$own" ]] || unlock_policy
}

# What http://sandbox-mode.invalid/ says from inside the sandbox (answered by the proxy).
st_mode_endpoint() {
  compose exec -T -u agent sandbox curl -s -m 10 http://sandbox-mode.invalid/ </dev/null 2>/dev/null | cut -d, -f1
}

# The agent can read the rules in force and ask for one verdict (read-only, answered by the
# proxy without any upstream connection); anything else there stays 403.
st_policy_endpoint() {
  local out
  out=$(compose exec -T -u agent sandbox curl -s -m 10 http://sandbox-mode.invalid/policy </dev/null 2>/dev/null || true)
  st_is "GET /policy lists the shipped rules (api.anthropic.com)" \
    "$(grep -c '^api\.anthropic\.com GET,HEAD /\*\*$' <<<"$out")" 1
  st_is "  ...starts with the mode" "${out%%$'\n'*}" "# mode: strict"
  st_is "  ...copies no comments from the files" "$(grep -c '^# Strict egress policy' <<<"$out")" 0
  out=$(compose exec -T -u agent sandbox curl -s -m 10 -G -d method=POST \
    --data-urlencode url=https://github.com/o/r/git-receive-pack \
    http://sandbox-mode.invalid/check </dev/null 2>/dev/null || true)
  st_is "GET /check: a git push to github.com is denied" "${out%% *}" deny
  out=$(compose exec -T -u agent sandbox curl -s -m 10 -o /dev/null -w '%{http_code}' \
    'http://sandbox-mode.invalid/check?method=GET' </dev/null 2>/dev/null || true)
  st_is "GET /check without a url: 400" "$out" 400
  out=$(compose exec -T -u agent sandbox curl -s -m 10 -o /dev/null -w '%{http_code}' \
    -X POST http://sandbox-mode.invalid/policy </dev/null 2>/dev/null || true)
  st_is "POST /policy: 403" "$out" 403
  st_log "  ...logged as blocked" '.type == "blocked" and .host == "sandbox-mode.invalid" and .path == "/policy"'
}

st_logmode() {
  local p="/sandbox-selftest-$ST_RUN" r
  echo "Log mode"
  st_is "the proxy tells the agent the mode (http://sandbox-mode.invalid/)" "$(st_mode_endpoint)" log
  st_curl "https://example.com$p" >/dev/null
  st_log "would-deny request passes and is tagged" \
    "(.url // \"\" | endswith(\"$p\")) and .host == \"example.com\" and .policy.verdict == \"would-deny\""
  # Upload limits (proxy/uploads.py): a 2 MiB body to a host strict mode refuses is stopped
  # by the proxy itself; a small one passes (would-deny). Assumes the default 1 MiB limit.
  r=$(compose exec -T -u agent sandbox sh -c \
        'head -c 2097152 /dev/zero | curl -s -m 20 -o /dev/null -w "%{http_code}" -X POST --data-binary @- "$1"' \
        _ "https://example.com$p-up" </dev/null 2>/dev/null || true)
  st_is "log mode: a 2 MiB upload to a host strict refuses is blocked (403)" "$r" 403
  st_log "  ...logged with the upload-limit reason" \
    "(.url // \"\" | endswith(\"$p-up\")) and .policy.verdict == \"deny\" and (.policy.reason | test(\"one request\"))" example.com
  # The non-public block is the one check that matters in log mode: nothing else stops these.
  local t h want
  for t in http://169.254.169.254/ http://10.0.0.1/ http://host.docker.internal/ https://localtest.me/; do
    h=${t#*://}; h=${h%%/*}
    st_refused "non-public refused in log mode: $h" "$t"
    # host.docker.internal only exists on Docker Desktop; on Linux it doesn't resolve at all.
    want="non-public address"; [[ "$h" != host.docker.internal ]] || want="non-public address|dns failure"
    st_log "  ...non-public reason" ".type == \"blocked\" and .host == \"$h\" and (.reason | test(\"$want\"))" "$h"
  done
}

# The sandbox can end log mode (POST http://sandbox-mode.invalid/strict), never start it.
st_sandbox_ends_log() {
  local r
  echo "Log mode ended from the sandbox (and it can't be started from there)"
  r=$(compose exec -T -u agent sandbox curl -s -m 10 -X POST http://sandbox-mode.invalid/strict </dev/null 2>/dev/null || true)
  st_is "POST /strict from the sandbox ends log mode" "${r%%$'\n'*}" "strict (log mode ended)"
  st_is "  ...the proxy says strict" "$(st_mode_endpoint)" strict
  st_refused "  ...example.com refused" https://example.com/
  st_log "  ...refused under mode strict" '.type == "blocked" and .host == "example.com" and .mode == "strict"' example.com
  st_log "  ...logged as ended-from-sandbox" '.type == "mode" and .event == "ended-from-sandbox"'
  st_is "  ...sandbox mode on the host says so" "$(current_mode)" "strict (log mode ended from the sandbox)"
  st_is "  ...policy/mode untouched (the proxy can't write it)" "$(cat policy/mode)" log
  for r in "POST /log" "PUT /" "GET /strict" "POST /"; do
    st_is "the sandbox can't switch the mode with $r (403)" "$(compose exec -T -u agent sandbox \
      curl -s -m 10 -o /dev/null -w '%{http_code}' -X "${r% *}" "http://sandbox-mode.invalid${r#* }" </dev/null 2>/dev/null || true)" 403
  done
  st_is "  ...still strict" "$(st_mode_endpoint)" strict
  st_log "  ...attempts logged as blocked" '.type == "blocked" and .host == "sandbox-mode.invalid"'
  # The host's next `sandbox mode log` (a new end; the marker goes) starts log mode again.
  rm -f state/mode-ended
  write_until "$(( $(date +%s) + 600 ))"; sleep 1
  st_is "a new log mode from the host works again" "$(st_mode_endpoint)" log
}

st_ended_log() {
  echo "Log mode past its end (policy/mode-until in the past: must be strict)"
  st_is "sandbox mode reports strict" "$(current_mode | cut -d' ' -f1)" strict
  st_refused "example.com refused" https://example.com/
  st_log "  ...refused under mode strict" \
    '.type == "blocked" and .host == "example.com" and .mode == "strict"' example.com
}

st_invalid_mode() {
  echo "Invalid mode file (must fail closed to strict)"
  st_is "sandbox mode reports strict" "$(current_mode | cut -d' ' -f1)" strict
  st_refused "example.com refused" https://example.com/
  st_log "  ...refused under mode strict" \
    '.type == "blocked" and .host == "example.com" and .mode == "strict"' example.com
}

# Repos in and out (invariant 8: host git never runs inside an agent-controlled repo). Drives
# the real CLI in a child process (its own set -e and cleanup trap): `in` copies a host clone in,
# commit as the agent, plant hooks and config that run code whenever git touches that repo,
# then `check`, `out` into a host clone, the refusals of host_clone, and `in` again.
# Oracle: a marker file on the host that every planted trap would create. Uses a throwaway
# /workspace/selftest-<id>, removed (as the agent) at the end.
st_hgit() { hgit -c user.name=selftest -c user.email=selftest@sandbox.local -c commit.gpgsign=false "$@"; }
# st_agent REPO SCRIPT [ARGS...]: bash in /workspace/REPO, as the agent.
st_agent() { local repo="$1" s="$2"; shift 2; compose exec -T -u agent -w "/workspace/$repo" sandbox bash -c "$s" _ "$@" </dev/null; }
# st_cli_refuses NAME WANT ARGS...: `sandbox ARGS` must fail with WANT in its output.
st_cli_refuses() {
  local name="$1" want="$2" out; shift 2
  # stdin from /dev/null: from a terminal, a prompt (git-push without -y) would wait unseen.
  if out=$("$ROOT/bin/sandbox" "$@" 2>&1 </dev/null); then st_bad "$name" "exit 0"
  elif grep -qF -- "$want" <<<"$out"; then st_ok "$name"
  else st_bad "$name" "$(tail -n 1 <<<"$out" | sanitize | cut -c 1-160)"; fi
}

st_repos() {
  echo "Repos in and out (in / check / out / git-push)"
  local name="selftest-$ST_RUN" t
  t=$(mktemp -d "${TMPDIR:-/tmp}/sandbox-selftest.XXXXXX"); add_cleanup "$t"
  t=$(cd "$t" && pwd -P)
  if overlaps "$t" "$SANDBOX_DIR" || [[ "$t" == *"'"* || "$t" == *" "* ]]; then
    st_bad "repos: usable temp dir outside the workspace" "$t"; return 0
  fi
  st_repos_run "$name" "$t" || true
  compose exec -T -u agent sandbox sh -c \
    'rm -rf "/workspace/$1" "/workspace/$1-2" "$HOME/.cache/sandbox-send/$1.bundle" "$HOME/.cache/sandbox-send/$1-2.bundle" "/tmp/$1-fired"' _ "$name" \
    </dev/null >/dev/null 2>&1 || st_note "could not remove /workspace/$name"
  rm -f "$BUNDLE_DIR/$name"-*.bundle
}

st_repos_run() {
  local name="$1" t="$2" src="$2/src" dst="$2/dst" gf="$2/gitfile" mark="$2/pwned"
  local fired="/tmp/$1-fired" out h1 h2 ha hx hp
  { st_hgit init -q "$src" && st_hgit -C "$src" symbolic-ref HEAD refs/heads/main \
      && echo one > "$src/f" && st_hgit -C "$src" add f && st_hgit -C "$src" commit -q -m one \
      && h1=$(st_hgit -C "$src" rev-parse HEAD); } >/dev/null 2>&1 \
    || { st_bad "repos: host clone created"; return 1; }

  if out=$("$ROOT/bin/sandbox" in --as "$name" "$src" 2>&1); then st_ok "in: host clone -> /workspace/$name"
  else st_bad "in: host clone -> /workspace/$name" "$(tail -n 1 <<<"$out" | sanitize | cut -c 1-160)"; return 1; fi
  st_cli_refuses "work: a failed import stops before tmux" "git bundle create failed" \
    work --as "$name" "$src" refs/heads/selftest-missing
  st_is "in: sandbox HEAD is the host clone's" "$(st_agent "$name" 'git rev-parse HEAD' 2>&1 || true)" "$h1"
  st_is "in: the sandbox repo commits as the host clone does (user.email)" \
    "$(st_agent "$name" 'git config --local user.email' 2>&1 || true)" "$(hgit -C "$src" config user.email || true)"

  st_is "push-help prints the host commands for this repo" \
    "$(st_agent "$name" 'push-help 2>/dev/null | grep -c "^sandbox out $1 "' "$name" 2>&1 || true)" 1
  # The agent commits, then plants traps. Each one touches the host marker (no such directory
  # in the container) and a container-only control file.
  ha=$(st_agent "$name" '
    set -eu
    echo two >> f
    git -c user.name=agent -c user.email=agent@sandbox.local -c commit.gpgsign=false commit -q -a -m two
    hook=$(printf "#!/bin/sh\ntouch %s %s 2>/dev/null\nexit 0\n" "$1" "$2")
    for h in pre-commit post-checkout post-merge post-rewrite post-index-change \
             reference-transaction pre-auto-gc fsmonitor-watchman; do
      printf "%s\n" "$hook" > ".git/hooks/$h"; chmod +x ".git/hooks/$h"
    done
    git config core.fsmonitor .git/hooks/fsmonitor-watchman
    git config core.pager "touch $1 $2 2>/dev/null; cat"
    git config diff.external .git/hooks/post-checkout
    git rev-parse HEAD' "'$mark'" "$fired" 2>&1 || true)
  ha=$(tail -n 1 <<<"$ha")
  [[ "$ha" =~ ^[0-9a-f]{40,64}$ ]] || { st_bad "agent commits and plants traps" "$(tail -n 1 <<<"$ha" | sanitize)"; return 1; }
  # Control: the traps really run when git works in that repo (inside the sandbox).
  st_is "planted traps fire when git runs in that repo (control, in the sandbox)" \
    "$(st_agent "$name" 'rm -f "$1"; git status >/dev/null 2>&1; git update-ref refs/selftest/probe HEAD
      git update-ref -d refs/selftest/probe; [ -e "$1" ] && echo fired; rm -f "$1"' "$fired" 2>&1 || true)" fired

  if out=$("$ROOT/bin/sandbox" check "$name" 2>&1); then st_bad "check: flags planted hooks and core.fsmonitor" "exit 0"
  elif grep -q 'Non-sample git hooks' <<<"$out" && grep -q 'core\.fsmonitor' <<<"$out"; then
    st_ok "check: flags planted hooks and core.fsmonitor"
  else st_bad "check: flags planted hooks and core.fsmonitor" "$(head -n 1 <<<"$out" | sanitize)"; fi

  # host_clone must refuse before any host git runs: a path in the workspace, or a clone
  # whose .git file points into it (the host writes only into its own temp dir).
  if [[ "$SANDBOX_WORKSPACE" == bind ]]; then
    mkdir "$gf" && printf 'gitdir: %s\n' "$SANDBOX_DIR/$name/.git" > "$gf/.git"
    st_cli_refuses "out: refuses a target clone inside the workspace" overlaps out "$name" "$SANDBOX_DIR/$name"
    st_cli_refuses "out: refuses a clone whose .git points into the workspace" "is inside" out "$name" "$gf"
    st_cli_refuses "in: refuses a repo inside the workspace" overlaps in --as "$name-2" "$SANDBOX_DIR/$name"
  else
    st_cli_refuses "volume: rejects host paths as sandbox repo names" "not a host path" check "$src"
    st_cli_refuses "volume: rejects traversal" "Invalid workspace path" check "../$name"
    st_agent "$name" 'ln -s /tmp /workspace/"$1-2"' "$name"
    st_cli_refuses "volume: rejects symlink outside workspace" "Not a directory inside" check "$name-2"
    st_agent "$name" 'rm -f /workspace/"$1-2"' "$name"
    st_is "volume: no repo exposed at legacy host path" "$(test ! -e "$SANDBOX_DIR/$name" && echo yes)" yes
  fi

  st_hgit clone -q "$src" "$dst" >/dev/null 2>&1 || { st_bad "repos: host target clone created"; return 1; }
  # git-push signs when the clone has commit.gpgsign (the user's global config may set it):
  # off here, so no test reaches the user's key; st_repos_sign signs with a test key.
  hgit -C "$dst" config commit.gpgsign false
  if out=$("$ROOT/bin/sandbox" out "$name" "$dst" 2>&1); then st_ok "out: bundle fetched into the host clone"
  else st_bad "out: bundle fetched into the host clone" "$(tail -n 1 <<<"$out" | sanitize | cut -c 1-160)"; fi
  st_is "out: sandbox/main in the host clone is the agent's commit" \
    "$(hgit -C "$dst" rev-parse -q --verify refs/remotes/sandbox/main 2>/dev/null || true)" "$ha"
  st_is "out: the checked-out main of the host clone is not moved" \
    "$(hgit -C "$dst" rev-parse -q --verify refs/heads/main 2>/dev/null || true)" "$h1"

  # git-push: from the host clone to its origin (a bare repo here), as branch main.
  { st_hgit clone -q --bare "$src" "$t/remote.git" && hgit -C "$dst" remote set-url origin "$t/remote.git" \
      && hgit -C "$dst" fetch -q origin; } >/dev/null 2>&1 || { st_bad "repos: bare remote created"; return 1; }
  mkdir -p "$t/scanners"
  printf '%s\n' '#!/bin/sh' 'exit 1' > "$t/scanners/gitleaks"
  chmod +x "$t/scanners/gitleaks"
  PATH="$t/scanners:$PATH" st_cli_refuses "git-push: a failed scanner stops even an override" \
    "gitleaks failed" git-push -y --allow-leaks "$dst" main
  printf '%s\n' '#!/bin/sh' 'exit 0' > "$t/scanners/gitleaks"
  PATH="$t/scanners:$PATH" st_cli_refuses "git-push: a missing report stops the push" \
    "incomplete report" git-push -y --allow-leaks "$dst" main
  st_is "git-push: scanner failure leaves remote untouched" \
    "$(hgit -C "$t/remote.git" rev-parse refs/heads/main)" "$h1"
  st_cli_refuses "git-push: asks before pushing (no terminal, no -y)" "Not a terminal" git-push "$dst" main
  if out=$("$ROOT/bin/sandbox" git-push -y "$dst" main 2>&1 </dev/null); then st_ok "git-push: sandbox/main pushed"
  else st_bad "git-push: sandbox/main pushed" "$(tail -n 1 <<<"$out" | sanitize | cut -c 1-160)"; fi
  st_is "git-push: the remote's main is the agent's commit" \
    "$(hgit -C "$t/remote.git" rev-parse -q --verify refs/heads/main 2>/dev/null || true)" "$ha"
  st_cli_refuses "git-push -f: refuses to force-push the default branch" "default branch" git-push -y -f "$dst" main

  # No REPO / CLONE: the clone is found from the current directory (a subdirectory here), the
  # repo from sandbox.repo, which `in` recorded in src and the `out` above in dst.
  st_is "in / out record the sandbox repo in the host clone" \
    "$(hgit -C "$src" config --get sandbox.repo 2>/dev/null || true) $(hgit -C "$dst" config --get sandbox.repo 2>/dev/null || true)" "$name $name"
  mkdir -p "$dst/sub"
  if out=$(cd "$dst/sub" && "$ROOT/bin/sandbox" out 2>&1); then st_ok "out: no arguments, from inside the host clone"
  else st_bad "out: no arguments, from inside the host clone" "$(tail -n 1 <<<"$out" | sanitize | cut -c 1-160)"; fi
  if out=$(cd "$dst/sub" && "$ROOT/bin/sandbox" git-push -y main 2>&1 </dev/null); then st_ok "git-push: no CLONE, from inside the host clone"
  else st_bad "git-push: no CLONE, from inside the host clone" "$(tail -n 1 <<<"$out" | sanitize | cut -c 1-160)"; fi
  # out-pipeline: out, then git-push; still asks without -y (after out has run).
  hp=$(st_agent "$name" '
    set -eu; g() { git -c core.hooksPath=/dev/null -c user.name=agent -c user.email=agent@sandbox.local -c commit.gpgsign=false "$@"; }
    g switch -q -c pipe-x; echo p >> f; g commit -q -a -m p; g rev-parse HEAD; g switch -q main' 2>&1 || true)
  hp=$(grep -E '^[0-9a-f]{40,64}$' <<<"$hp" | head -n 1 || true)
  st_cli_refuses "out-pipeline: brings out, then asks before pushing (no terminal, no -y)" "Not a terminal" \
    out-pipeline "$name" "$dst" pipe-x
  st_is "out-pipeline: ...sandbox/pipe-x brought out, nothing pushed" \
    "$(hgit -C "$dst" rev-parse -q --verify refs/remotes/sandbox/pipe-x 2>/dev/null || true) $(hgit -C "$t/remote.git" for-each-ref refs/heads/pipe-x | wc -l | tr -d ' ')" \
    "$hp 0"
  if out=$("$ROOT/bin/sandbox" out-pipeline -y "$name" "$dst" pipe-x 2>&1 </dev/null); then st_ok "out-pipeline -y: ran"
  else st_bad "out-pipeline -y: ran" "$(tail -n 1 <<<"$out" | sanitize | cut -c 1-160)"; fi
  st_is "out-pipeline -y: the remote's pipe-x is the agent's commit" \
    "$(hgit -C "$t/remote.git" rev-parse -q --verify refs/heads/pipe-x 2>/dev/null || true)" "$hp"
  # out --all: a new branch comes out, a branch with nothing beyond the remote doesn't.
  hx=$(st_agent "$name" '
    set -eu; g() { git -c core.hooksPath=/dev/null -c user.name=agent -c user.email=agent@sandbox.local -c commit.gpgsign=false "$@"; }
    g branch stale HEAD
    g switch -q -c feat-x; echo x >> f; g commit -q -a -m x; g rev-parse HEAD; g switch -q main' 2>&1 || true)
  hx=$(grep -E '^[0-9a-f]{40,64}$' <<<"$hx" | head -n 1 || true)
  if out=$(cd "$dst" && "$ROOT/bin/sandbox" out --all 2>&1); then st_ok "out --all: ran in the host clone"
  else st_bad "out --all: ran in the host clone" "$(tail -n 1 <<<"$out" | sanitize | cut -c 1-160)"; fi
  st_is "out --all: new branch brought out (sandbox/feat-x + local feat-x), up-to-date one skipped" \
    "$(hgit -C "$dst" rev-parse -q --verify refs/remotes/sandbox/feat-x 2>/dev/null || true) $(hgit -C "$dst" rev-parse -q --verify refs/heads/feat-x 2>/dev/null || true) $(hgit -C "$dst" for-each-ref refs/remotes/sandbox/stale refs/sandbox-out | wc -l | tr -d ' ')" \
    "$hx $hx 0"
  if [[ "$SANDBOX_WORKSPACE" == bind ]]; then
    if out=$(cd "$SANDBOX_DIR/$name" && "$ROOT/bin/sandbox" out 2>&1); then st_bad "out: no arguments refused inside the workspace" "exit 0"
    elif grep -qF "inside $SANDBOX_DIR" <<<"$out"; then st_ok "out: no arguments refused inside the workspace"
    else st_bad "out: no arguments refused inside the workspace" "$(tail -n 1 <<<"$out" | sanitize | cut -c 1-160)"; fi
  fi

  # Send again: fetch only; the agent's branch stays where it was.
  { echo three >> "$src/f" && st_hgit -C "$src" commit -q -a -m three && h2=$(st_hgit -C "$src" rev-parse HEAD); } \
    >/dev/null 2>&1 || { st_bad "repos: second host commit"; return 1; }
  if out=$("$ROOT/bin/sandbox" in --as "$name" "$src" 2>&1); then st_ok "in again: fetched into the existing repo"
  else st_bad "in again: fetched into the existing repo" "$(tail -n 1 <<<"$out" | sanitize | cut -c 1-160)"; fi
  st_is "in again: origin/main updated, the agent's main untouched" \
    "$(st_agent "$name" 'git rev-parse refs/remotes/origin/main refs/heads/main' 2>&1 | tr '\n' ' ' || true)" "$h2 $ha "

  st_repos_refs "$name" "$t" "$h1" || true
  st_repos_sign "$name" "$t" "$ha" || true

  if [[ -e "$mark" ]]; then st_bad "no planted hook or config ran on the host" "marker $mark exists"
  else st_ok "no planted hook or config ran on the host"; fi
}

# Branch names, imports and output, on st_repos_run's repo and clones (after `in again`). The
# agent plants branches named like the clone's remote branches (origin/main), its sandbox/*
# namespace, another case of a host branch (KEEP for keep: one file on macOS), a branch that
# touches files that run code, objects fsck must refuse, an oversized branch, and a hook that
# prints a terminal escape. Oracle: the host clone's refs and the CLI's output.
st_repos_refs() {
  local name="$1" t="$2" src="$2/src" dst="$2/dst" h1="$3" out hm hy want got r flagged b
  local g='g() { git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c user.name=agent -c user.email=agent@sandbox.local -c commit.gpgsign=false "$@"; }'
  out=$(st_agent "$name" "set -eu; $g"'
    g switch -q main
    echo four >> f; g commit -q -a -m four
    echo "hm $(g rev-parse HEAD)"
    g switch -q -c feat-y
    mkdir -p .github/workflows sub
    echo "on: push" > .github/workflows/x.yml; echo "echo hi" > .envrc; echo "all:" > sub/Makefile
    echo "* text" > .GitAttributes; echo notes > notes.txt; echo "# agent" > CLAUDE.md
    ln -s /etc/passwd link; chmod +x f
    g add -A
    g update-index --add --cacheinfo "160000,$(g rev-parse HEAD),mod"
    g commit -q -m y
    echo "hy $(g rev-parse HEAD)"
    g switch -q main
    for d in origin/main sandbox/feat-y KEEP; do
      g update-ref "refs/heads/$d" "$(g commit-tree "main^{tree}" -p main -m "decoy $d")"
    done
    g switch -q -c bad-mod
    printf "[submodule \"../../x\"]\n\tpath = x\n\turl = https://example.invalid/x\n" > .gitmodules
    g add .gitmodules; g commit -q -m bad-mod
    g switch -q main
    hex2bin() { printf "$(printf "%s" "$1" | sed "s/../\\\\x&/g")"; }
    blob=$(printf "x\n" | g hash-object -w --stdin)
    sub=$({ printf "100644 config\0"; hex2bin "$blob"; } | g hash-object -t tree --literally -w --stdin)
    top=$({ printf "40000 .GIT\0"; hex2bin "$sub"; printf "100644 f\0"; hex2bin "$(g rev-parse main:f)"; } \
          | g hash-object -t tree --literally -w --stdin)
    g update-ref refs/heads/bad-git "$(g commit-tree "$top" -p main -m bad-git)"
    g switch -q -c big
    head -c 2621440 /dev/urandom > big.bin; g add big.bin; g commit -q -m big
    g switch -q main
    cat > .git/hooks/reference-transaction <<"EOF"
#!/bin/sh
printf "\033]0;selftest\007" >&2
EOF
    chmod +x .git/hooks/reference-transaction' 2>&1 || true)
  hm=$(awk '$1 == "hm" {print $2}' <<<"$out"); hy=$(awk '$1 == "hy" {print $2}' <<<"$out")
  if [[ ! "$hm" =~ ^[0-9a-f]{40,64}$ || ! "$hy" =~ ^[0-9a-f]{40,64}$ ]]; then
    st_bad "agent plants decoy branches" "$(tail -n 1 <<<"$out" | sanitize | cut -c 1-160)"; return 1
  fi

  # The default branch isn't moved, also when it isn't checked out.
  hgit -C "$dst" checkout -q --detach
  out=$("$ROOT/bin/sandbox" out "$name" "$dst" main 2>&1) || st_bad "out: main with the host clone's HEAD detached" "$(tail -n 1 <<<"$out" | sanitize)"
  st_is "out: the default branch is not moved (not checked out either)" \
    "$(hgit -C "$dst" rev-parse -q --verify refs/heads/main || true)" "$h1"
  if grep -qF "fetch . refs/remotes/sandbox/main:refs/heads/main" <<<"$out"; then st_ok "out: prints the fast-forward command for it instead"
  else st_bad "out: prints the fast-forward command for it instead" "$(grep 'local:' <<<"$out" | sanitize | head -n 1)"; fi
  hgit -C "$dst" checkout -q main

  # git-push compares with refs/remotes/origin/main, whatever a local branch origin/main says.
  hgit -C "$dst" update-ref refs/heads/origin/main "$hm"
  out=$("$ROOT/bin/sandbox" git-push "$dst" main 2>&1 </dev/null || true)
  want=$(hgit -C "$dst" rev-list --count refs/remotes/origin/main..refs/remotes/sandbox/main || true)
  got=$(sed -n 's/^== sandbox\/main -> origin main: \([0-9]*\) commit.*/\1/p' <<<"$out")
  st_is "git-push: the preview counts against refs/remotes/origin/main, not a local origin/main" "$got" "$want"
  hgit -C "$dst" update-ref -d refs/heads/origin/main

  # -f never rewrites the remote's default branch, also when a local branch makes its short
  # name ambiguous (symbolic-ref --short then says remotes/origin/devel).
  hgit -C "$dst" update-ref refs/remotes/origin/devel "$h1"
  hgit -C "$dst" symbolic-ref refs/remotes/origin/HEAD refs/remotes/origin/devel
  hgit -C "$dst" update-ref refs/heads/origin/devel "$h1"
  hgit -C "$dst" update-ref refs/remotes/sandbox/devel "$hm"
  st_cli_refuses "git-push -f: refuses the remote's default branch, also next to a local origin/<it>" \
    "default branch" git-push -y -f "$dst" devel
  hgit -C "$dst" symbolic-ref refs/remotes/origin/HEAD refs/remotes/origin/main
  for r in refs/remotes/origin/devel refs/heads/origin/devel refs/remotes/sandbox/devel; do
    hgit -C "$dst" update-ref -d "$r" || true
  done

  # Decoy names stay in refs/remotes/sandbox/; keep, checked out, isn't moved by KEEP.
  hgit -C "$dst" update-ref refs/heads/keep "$h1"
  hgit -C "$dst" symbolic-ref HEAD refs/heads/keep
  out=$("$ROOT/bin/sandbox" out "$name" "$dst" origin/main sandbox/feat-y KEEP feat-y 2>&1) \
    || st_bad "out: decoy branches brought out" "$(tail -n 1 <<<"$out" | sanitize | cut -c 1-160)"
  st_is "out: no local branch for origin/main, sandbox/feat-y, KEEP; feat-y created" \
    "$(hgit -C "$dst" for-each-ref --format='%(refname:lstrip=2)' refs/heads | LC_ALL=C sort | tr '\n' ' ')" "feat-x feat-y keep main pipe-x "
  st_is "out: the checked-out keep is not moved by KEEP" "$(hgit -C "$dst" rev-parse -q --verify refs/heads/keep || true)" "$h1"
  st_is "out: the decoys are in refs/remotes/sandbox/" \
    "$(hgit -C "$dst" for-each-ref --format='%(refname)' refs/remotes/sandbox/origin refs/remotes/sandbox/sandbox | wc -l | tr -d ' ')" 2
  if grep -qF "..refs/remotes/sandbox/feat-y" <<<"$out"; then st_ok "out: the review command uses full refnames"
  else st_bad "out: the review command uses full refnames" "$(grep 'review:' <<<"$out" | sanitize | tail -n 1)"; fi
  flagged=".GitAttributes .envrc .github/workflows/x.yml CLAUDE.md f link mod sub/Makefile "
  st_is "out: lists the changed files that can run code (not notes.txt)" \
    "$(awk '/^  !! / {print $NF}' <<<"$out" | LC_ALL=C sort | tr '\n' ' ')" "$flagged"
  out=$("$ROOT/bin/sandbox" git-push "$dst" feat-y 2>&1 </dev/null || true)
  st_is "git-push: the preview lists the same files" \
    "$(awk '/^  !! / {print $NF}' <<<"$out" | LC_ALL=C sort | tr '\n' ' ')" "$flagged"
  # Incremental: the bundle needs commits the clone has (prerequisites), not all history.
  b=$(ls -t "$BUNDLE_DIR/$name"-*.bundle 2>/dev/null | head -n 1 || true)
  st_is "out: the bundle is incremental (has prerequisites)" \
    "$([[ -n "$b" ]] && LC_ALL=C sed -n '/^$/q; /^-/p' "$b" | grep -q . && echo yes || echo no)" yes
  # git-push refuses a name that is another case of a remote branch (one file on macOS).
  hgit -C "$dst" update-ref refs/remotes/origin/feat-q "$h1"
  hgit -C "$dst" update-ref refs/remotes/sandbox/FEAT-Q "$hm"
  st_cli_refuses "git-push: refuses a case twin of a remote branch" "clashes with a branch of origin" \
    git-push -y "$dst" FEAT-Q
  st_is "git-push: nothing pushed for it" \
    "$(hgit -C "$t/remote.git" for-each-ref refs/heads/FEAT-Q refs/heads/feat-q | wc -l | tr -d ' ')" 0
  hgit -C "$dst" update-ref -d refs/remotes/origin/feat-q; hgit -C "$dst" update-ref -d refs/remotes/sandbox/FEAT-Q
  hgit -C "$dst" symbolic-ref HEAD refs/heads/main

  # Only the branches asked for come in, whatever else the (agent-made) bundle holds. The
  # container's git doesn't add branches, so this drives import_bundle with a host-made one.
  { st_hgit -C "$src" branch -f feat-z && st_hgit -C "$src" branch -f extra-z \
      && st_hgit -C "$src" bundle create -q "$t/x.bundle" refs/heads/feat-z refs/heads/extra-z; } >/dev/null 2>&1
  ( import_bundle "$dst" "" "$t/x.bundle" feat-z ) >/dev/null 2>&1 || true
  st_is "out: only the requested branches of a bundle are imported" \
    "$(hgit -C "$dst" for-each-ref --format='%(refname:lstrip=3)' refs/remotes/sandbox/feat-z refs/remotes/sandbox/extra-z | tr '\n' ' ')" "feat-z "

  # fsck (transfer.fsckObjects, strict) refuses what checkout would trip on.
  st_cli_refuses "out: fsck refuses a .gitmodules with a ../ submodule name" "Fetch from the bundle failed" \
    out "$name" "$dst" bad-mod
  st_cli_refuses "out: fsck refuses a tree entry named .GIT" "Fetch from the bundle failed" out "$name" "$dst" bad-git
  st_is "out: nothing imported from either" \
    "$(hgit -C "$dst" for-each-ref refs/remotes/sandbox/bad-mod refs/remotes/sandbox/bad-git | wc -l | tr -d ' ')" 0

  # Bundle size cap.
  SANDBOX_BUNDLE_MAX_MB=1 st_cli_refuses "out: a bundle over SANDBOX_BUNDLE_MAX_MB is refused" \
    SANDBOX_BUNDLE_MAX_MB out "$name" "$dst" big
  st_is "out: nothing imported, no partial bundle left" \
    "$(hgit -C "$dst" rev-parse -q --verify refs/remotes/sandbox/big || echo none) $(find "$BUNDLE_DIR" -name '.tmp.*' | wc -l | tr -d ' ')" "none 0"

  # Output from the container (here: the agent's hook during `in`) reaches the terminal sanitized.
  { echo five >> "$src/f" && st_hgit -C "$src" commit -q -a -m five; } >/dev/null 2>&1
  out=$("$ROOT/bin/sandbox" in --as "$name" "$src" 2>&1 || true)
  local hdr
  hdr=$(st_agent "$name" 'LC_ALL=C sed -n "/^\$/q; p" "$HOME/.cache/sandbox-send/$1.bundle"' "$name" 2>&1 || true)
  if grep -q '^-' <<<"$hdr"; then st_ok "in again: incremental (the bundle sent has prerequisites)"
  else st_bad "in again: incremental (the bundle sent has prerequisites)" \
    "header: $(sanitize <<<"$hdr" | head -n 8 | tr '\n' '|' | cut -c 1-300) in: $(sanitize <<<"$out" | head -n 6 | tr '\n' '|' | cut -c 1-300)"; fi
  if [[ "$out" == *$'\033'* ]]; then st_bad "in: the agent's hook output reaches the terminal sanitized" "ESC in the output"
  elif [[ "$out" == *"]0;selftest"* ]]; then st_ok "in: the agent's hook output reaches the terminal sanitized"
  else st_note "in: the planted hook printed nothing, so sanitizing wasn't exercised"; fi
}

# Signatures made by st_repos_sign's test signer (dir K).
st_signs() { wc -l < "$1/count" | tr -d ' '; }
# "yes" if commits A and B of clone C have the same tree, author line and message, else "no".
st_same() {
  local x y
  x=$(hgit -C "$1" cat-file commit "$2" | sed -n '1s/^tree //p; /^author /p; /^$/,$p') || x=a
  y=$(hgit -C "$1" cat-file commit "$3" | sed -n '1s/^tree //p; /^author /p; /^$/,$p') || y=b
  [[ "$x" == "$y" ]] && echo yes || echo no
}

# Signing on git-push (driven through out-pipeline). A throwaway SSH key and a
# gpg.ssh.program that counts signatures are set in the host clone: never the user's key.
# The agent commits unsigned branches on HA, a commit the remote has. Oracle: the remote's
# commits (verified with the clone's allowed-signers file) and the number of signatures made.
st_repos_sign() {
  local name="$1" t="$2" dst="$2/dst" ha="$3" k="$2/sign" out r cfg n tx tf tp b
  local g='g() { git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c user.name=agent -c user.email=agent@sandbox.local -c commit.gpgsign=false "$@"; }'
  command -v ssh-keygen >/dev/null || { st_note "signing: no ssh-keygen on the host, skipped"; return 0; }
  { mkdir -p "$k" && ssh-keygen -q -t ed25519 -N '' -C selftest -f "$k/key" </dev/null; } >/dev/null 2>&1 \
    || { st_bad "signing: test key created"; return 1; }
  printf 'selftest-signer@sandbox.local namespaces="git" %s\n' "$(cat "$k/key.pub")" > "$k/allowed"
  printf '%s\n' '#!/bin/sh' \
    "case \" \$* \" in *\" -Y sign \"*) echo sign >> '$k/count'; [ ! -e '$k/fail' ] || exit 1 ;; esac" \
    'exec ssh-keygen "$@"' > "$k/signer"
  chmod +x "$k/signer"; : > "$k/count"
  for cfg in "commit.gpgsign true" "gpg.format ssh" "user.signingkey $k/key" "gpg.ssh.program $k/signer" \
             "gpg.ssh.allowedSignersFile $k/allowed" "user.name Selftest Signer" "user.email selftest-signer@sandbox.local"; do
    hgit -C "$dst" config "${cfg%% *}" "${cfg#* }"
  done

  out=$(st_agent "$name" "set -eu; $g"'
    for b in sign-x sign-fake sign-enc sign-fail sign-plain; do g branch -f "$b" "$1"; done
    g switch -q -f sign-x; echo s1 >> f; g commit -q -a -m s1; echo s2 >> f; g commit -q -a -m s2
    g switch -q -f sign-fail; echo sf >> f; g commit -q -a -m sf
    g switch -q -f sign-plain; echo sp >> f; g commit -q -a -m sp
    g switch -q -f sign-enc; printf "caf\351\n" >> f; g -c i18n.commitEncoding=ISO-8859-1 commit -q -a -m "$(printf "caf\351")"
    g switch -q -f sign-fake; echo fk >> f; g commit -q -a -m fake
    fk=$(g cat-file commit HEAD | awk "NR == 1, /^\$/ { if (/^\$/ && !d) { print \"gpgsig -----BEGIN SSH SIGNATURE-----\"; print \" AAAA\"; print \" -----END SSH SIGNATURE-----\"; d = 1 } } { print }" \
         | g hash-object -t commit -w --stdin)
    g update-ref refs/heads/sign-fake "$fk"
    g switch -q -f main
    for b in sign-x sign-fake sign-enc sign-fail sign-plain; do echo "tip $b $(g rev-parse "$b")"; done' "$ha" 2>&1 || true)
  tx=$(awk '$1 == "tip" && $2 == "sign-x" {print $3}' <<<"$out")
  tf=$(awk '$1 == "tip" && $2 == "sign-fake" {print $3}' <<<"$out")
  tp=$(awk '$1 == "tip" && $2 == "sign-plain" {print $3}' <<<"$out")
  if [[ $(grep -cE '^tip [a-z-]+ [0-9a-f]{40,64}$' <<<"$out") -ne 5 ]]; then
    st_bad "signing: the agent commits unsigned branches" "$(tail -n 1 <<<"$out" | sanitize | cut -c 1-160)"; return 1
  fi

  st_cli_refuses "sign: out-pipeline stops at the question (no terminal, no -y)" "Not a terminal" \
    out-pipeline "$name" "$dst" sign-x
  st_is "sign: ...no signature made before the user confirms" "$(st_signs "$k")" 0
  if out=$("$ROOT/bin/sandbox" out-pipeline -y "$name" "$dst" sign-x 2>&1 </dev/null); then st_ok "sign: out-pipeline -y signs and pushes"
  else st_bad "sign: out-pipeline -y signs and pushes" "$(tail -n 1 <<<"$out" | sanitize | cut -c 1-160)"; fi
  r=$(hgit -C "$t/remote.git" rev-parse -q --verify refs/heads/sign-x || true)
  st_is "sign: one signature per commit" "$(st_signs "$k")" 2
  st_is "sign: the remote's commits verify with the test key" \
    "$(hgit -C "$dst" verify-commit "$r" "$r~1" >/dev/null 2>&1 && echo yes || echo no)" yes
  st_is "sign: same trees, authors and messages as the agent's commits, new ids" \
    "$(st_same "$dst" "$r" "$tx") $(st_same "$dst" "$r~1" "$tx~1") $([[ "$r" != "$tx" ]] && echo new || echo same)" "yes yes new"
  st_is "sign: the committer is the host clone's identity" \
    "$(hgit -C "$dst" log -1 --format='%cn <%ce>' "$r" 2>/dev/null || true)" "Selftest Signer <selftest-signer@sandbox.local>"
  st_is "sign: no refs/sandbox-signed/* left after the push" \
    "$(hgit -C "$dst" for-each-ref refs/sandbox-signed | wc -l | tr -d ' ')" 0
  st_is "sign: the local branch is moved to the signed commits" \
    "$(hgit -C "$dst" rev-parse -q --verify refs/heads/sign-x || true)" "$r"

  # Next round: the agent commits on its unsigned branch; the signed copies are reused.
  st_agent "$name" "set -eu; $g; "'g switch -q -f sign-x; echo s3 >> f; g commit -q -a -m s3; g switch -q -f main' >/dev/null 2>&1 || true
  out=$("$ROOT/bin/sandbox" out "$name" "$dst" sign-x 2>&1 </dev/null) \
    || st_bad "sign: next round brought out" "$(tail -n 1 <<<"$out" | sanitize | cut -c 1-160)"
  b=$(hgit -C "$dst" rev-parse -q --verify refs/heads/sign-x || true)
  st_is "sign: out puts the new commit, unsigned, on top of the signed ones (a fast-forward)" \
    "$(hgit -C "$dst" rev-parse -q --verify "$b~1" || true) $(hgit -C "$dst" rev-parse -q --verify "$b^{tree}" || true) $(hgit -C "$dst" cat-file commit "$b" | grep -c '^gpgsig' || true)" \
    "$r $(hgit -C "$dst" rev-parse -q --verify 'refs/remotes/sandbox/sign-x^{tree}' || true) 0"
  out=$("$ROOT/bin/sandbox" git-push -y "$dst" sign-x 2>&1 </dev/null) \
    || st_bad "sign: next round pushed" "$(tail -n 1 <<<"$out" | sanitize | cut -c 1-160)"
  st_is "sign: the next round signs only the new commit and fast-forwards" \
    "$(st_signs "$k") $(hgit -C "$t/remote.git" rev-parse -q --verify 'refs/heads/sign-x~1' || true)" "3 $r"
  st_is "sign: ...and the local branch matches the remote again" \
    "$(hgit -C "$dst" rev-parse -q --verify refs/heads/sign-x || true)" "$(hgit -C "$t/remote.git" rev-parse -q --verify refs/heads/sign-x || true)"

  "$ROOT/bin/sandbox" out-pipeline -y "$name" "$dst" sign-fake >/dev/null 2>&1 </dev/null || true
  r=$(hgit -C "$t/remote.git" rev-parse -q --verify refs/heads/sign-fake || true)
  st_is "sign: a commit carrying an agent-made signature is signed anew" \
    "$([[ -n "$r" && "$r" != "$tf" ]] && hgit -C "$dst" verify-commit "$r" >/dev/null 2>&1 && echo yes || echo no)" yes

  st_cli_refuses "sign: refuses a commit it can't sign unchanged (encoding header)" \
    "can't be signed without changing it" out-pipeline -y "$name" "$dst" sign-enc
  touch "$k/fail"
  st_cli_refuses "sign: a failed signature stops the push" "signing failed" out-pipeline -y "$name" "$dst" sign-fail
  rm -f "$k/fail"
  st_is "sign: nothing pushed for either" \
    "$(hgit -C "$t/remote.git" for-each-ref refs/heads/sign-enc refs/heads/sign-fail | wc -l | tr -d ' ')" 0

  n=$(st_signs "$k")
  "$ROOT/bin/sandbox" out-pipeline -y --no-sign "$name" "$dst" sign-plain >/dev/null 2>&1 </dev/null || true
  st_is "sign: --no-sign pushes the agent's commit as it is" \
    "$(hgit -C "$t/remote.git" rev-parse -q --verify refs/heads/sign-plain || true) $(st_signs "$k")" "$tp $n"
  st_is "sign: ...and the local branch is the agent's commit" \
    "$(hgit -C "$dst" rev-parse -q --verify refs/heads/sign-plain || true)" "$tp"
  hgit -C "$dst" config commit.gpgsign false
}

selftest() {
  local modes="" orig orig_until
  case "${1:-}" in
    "") ;;
    --modes) modes=1 ;;
    *) die "usage: sandbox selftest [--modes]" ;;
  esac
  running || die "The sandbox isn't running (sandbox up)."
  command -v jq >/dev/null || die "selftest needs jq."
  touch logs/http-audit.jsonl
  ST_LOG0=$(wc -l < logs/http-audit.jsonl | tr -d ' ')
  ST_RUN="$(date +%s)-$$"

  st_hardening; echo
  st_repos; echo
  if [[ -n "$modes" ]]; then
    # The policy lock is held from reading the original mode until it is restored (cleanup()
    # restores, then unlocks, on interruption too), so a concurrent `sandbox mode strict`
    # waits instead of being silently overwritten by the restore.
    lock_policy
    orig=$(current_mode); orig=${orig%% *}
    orig_until=$(cat policy/mode-until 2>/dev/null || true)
    [[ "$orig_until" =~ ^([0-9]+|never)$ ]] || orig_until=""
    # shellcheck disable=SC2034  # read by bin/sandbox's cleanup() (EXIT trap): restores the mode
    RESTORE_MODE="$orig" RESTORE_UNTIL="$orig_until"
    st_set_mode strict; st_strict; echo
    st_temporary; echo
    write_until "$(( $(date +%s) + 600 ))"; st_set_mode log; st_logmode; echo
    st_sandbox_ends_log; echo
    write_until "$(( $(date +%s) - 1 ))"; st_set_mode log; st_ended_log; echo
    st_set_mode bogus; st_invalid_mode; echo
    if [[ -n "$orig_until" ]]; then write_until "$orig_until"; else rm -f policy/mode-until; fi
    st_set_mode "$orig"
    # shellcheck disable=SC2034  # see above
    RESTORE_MODE="" RESTORE_UNTIL=""
    unlock_policy
    echo "egress mode restored: $orig"
  else
    orig=$(current_mode); orig=${orig%% *}
    if [[ "$orig" == strict ]]; then
      st_strict; echo
      st_temporary
      echo "  (log-mode and fail-closed checks: sandbox selftest --modes)"
    else
      st_logmode
      echo "  (strict-mode checks: sandbox selftest --modes, or switch to strict first)"
    fi
  fi

  echo
  if [[ $ST_FAIL -eq 0 ]]; then
    echo "selftest: all $ST_PASS checks passed."
  else
    echo "selftest: $ST_FAIL of $((ST_PASS + ST_FAIL)) checks FAILED:$ST_FAILED"
    return 1
  fi
}
