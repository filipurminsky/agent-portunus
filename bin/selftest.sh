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
  st_is "sandbox: pids/memory limits set" \
    "$(jq -r '.[0].HostConfig | (.PidsLimit // 0) > 0 and (.Memory // 0) > 0' <<<"$sj")" true

  # Mounts: the only writable bind mount is the workspace; read-only ones are known; no
  # Docker socket, no CA key.
  got=$(jq -r '[.[0].Mounts[] | select(.Type == "bind" and .RW) | .Destination] | sort | join(",")' <<<"$sj")
  st_is "sandbox: writable bind mounts" "$got" /workspace
  got=$(jq -r '[.[0].Mounts[] | select(.Type == "bind" and (.RW | not)) | .Destination
               | select((IN("/run/mitm-ca.pem", "/host-config/nvim", "/host-config/tmux",
                            "/host-config/lazygit/config.yml", "/etc/claude-code/managed-settings.json")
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
  for f in logs:700 ca:700 state:700 logs/http-audit.jsonl:600 ca/mitmproxy-ca.pem:600 state/pins.json:600; do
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
    "/run/mitm-ca.pem:ro,/workspace:rw"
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
  echo "Strict mode"
  read -r -a r <<< "$(st_curl https://api.github.com/zen)"
  st_is "allowed: GET https://api.github.com/zen" "${r[0]}" 200
  st_log "  ...logged as allow" '.type == "http" and .host == "api.github.com" and .policy.verdict == "allow"'

  st_refused "host not in policy: example.com" https://example.com/
  st_log "  ...refused at connect, not in policy" \
    '.type == "blocked" and .host == "example.com" and (.reason | test("not in the strict policy"))' example.com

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

  st_refused "private address refused: 169.254.169.254" http://169.254.169.254/
  st_refused "private address refused: host.docker.internal" https://host.docker.internal/
}

st_logmode() {
  local p="/sandbox-selftest-$ST_RUN"
  echo "Log mode"
  st_curl "https://example.com$p" >/dev/null
  st_log "would-deny request passes and is tagged" \
    "(.url // \"\" | endswith(\"$p\")) and .host == \"example.com\" and .policy.verdict == \"would-deny\""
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
  local fired="/tmp/$1-fired" out h1 h2 ha hx
  { st_hgit init -q "$src" && st_hgit -C "$src" symbolic-ref HEAD refs/heads/main \
      && echo one > "$src/f" && st_hgit -C "$src" add f && st_hgit -C "$src" commit -q -m one \
      && h1=$(st_hgit -C "$src" rev-parse HEAD); } >/dev/null 2>&1 \
    || { st_bad "repos: host clone created"; return 1; }

  if out=$("$ROOT/bin/sandbox" in --as "$name" "$src" 2>&1); then st_ok "in: host clone -> /workspace/$name"
  else st_bad "in: host clone -> /workspace/$name" "$(tail -n 1 <<<"$out" | sanitize | cut -c 1-160)"; return 1; fi
  st_is "in: sandbox HEAD is the host clone's" "$(st_agent "$name" 'git rev-parse HEAD' 2>&1 || true)" "$h1"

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
  mkdir "$gf" && printf 'gitdir: %s\n' "$SANDBOX_DIR/$name/.git" > "$gf/.git"
  st_cli_refuses "out: refuses a target clone inside the workspace" overlaps out "$name" "$SANDBOX_DIR/$name"
  st_cli_refuses "out: refuses a clone whose .git points into the workspace" "is inside" out "$name" "$gf"
  st_cli_refuses "in: refuses a repo inside the workspace" overlaps in --as "$name-2" "$SANDBOX_DIR/$name"

  st_hgit clone -q "$src" "$dst" >/dev/null 2>&1 || { st_bad "repos: host target clone created"; return 1; }
  if out=$("$ROOT/bin/sandbox" out "$name" "$dst" 2>&1); then st_ok "out: bundle fetched into the host clone"
  else st_bad "out: bundle fetched into the host clone" "$(tail -n 1 <<<"$out" | sanitize | cut -c 1-160)"; fi
  st_is "out: sandbox/main in the host clone is the agent's commit" \
    "$(hgit -C "$dst" rev-parse -q --verify refs/remotes/sandbox/main 2>/dev/null || true)" "$ha"
  st_is "out: the checked-out main of the host clone is not moved" \
    "$(hgit -C "$dst" rev-parse -q --verify refs/heads/main 2>/dev/null || true)" "$h1"

  # git-push: from the host clone to its origin (a bare repo here), as branch main.
  { st_hgit clone -q --bare "$src" "$t/remote.git" && hgit -C "$dst" remote set-url origin "$t/remote.git" \
      && hgit -C "$dst" fetch -q origin; } >/dev/null 2>&1 || { st_bad "repos: bare remote created"; return 1; }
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
  if out=$(cd "$SANDBOX_DIR/$name" && "$ROOT/bin/sandbox" out 2>&1); then st_bad "out: no arguments refused inside the workspace" "exit 0"
  elif grep -qF "inside $SANDBOX_DIR" <<<"$out"; then st_ok "out: no arguments refused inside the workspace"
  else st_bad "out: no arguments refused inside the workspace" "$(tail -n 1 <<<"$out" | sanitize | cut -c 1-160)"; fi

  # Send again: fetch only; the agent's branch stays where it was.
  { echo three >> "$src/f" && st_hgit -C "$src" commit -q -a -m three && h2=$(st_hgit -C "$src" rev-parse HEAD); } \
    >/dev/null 2>&1 || { st_bad "repos: second host commit"; return 1; }
  if out=$("$ROOT/bin/sandbox" in --as "$name" "$src" 2>&1); then st_ok "in again: fetched into the existing repo"
  else st_bad "in again: fetched into the existing repo" "$(tail -n 1 <<<"$out" | sanitize | cut -c 1-160)"; fi
  st_is "in again: origin/main updated, the agent's main untouched" \
    "$(st_agent "$name" 'git rev-parse refs/remotes/origin/main refs/heads/main' 2>&1 | tr '\n' ' ' || true)" "$h2 $ha "

  if [[ -e "$mark" ]]; then st_bad "no planted hook or config ran on the host" "marker $mark exists"
  else st_ok "no planted hook or config ran on the host"; fi
}

selftest() {
  local modes="" orig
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
    # shellcheck disable=SC2034  # read by bin/sandbox's cleanup() (EXIT trap): restores the mode
    RESTORE_MODE="$orig"
    st_set_mode strict; st_strict; echo
    st_set_mode log; st_logmode; echo
    st_set_mode bogus; st_invalid_mode; echo
    st_set_mode "$orig"
    # shellcheck disable=SC2034  # see above
    RESTORE_MODE=""
    unlock_policy
    echo "egress mode restored: $orig"
  else
    orig=$(current_mode); orig=${orig%% *}
    if [[ "$orig" == strict ]]; then
      st_strict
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
