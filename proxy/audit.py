"""mitmproxy addon: egress policy + one JSON line per HTTP exchange / WebSocket message / TCP tunnel.

Env:
  AUDIT_LOG       output file (default /logs/http-audit.jsonl), created/forced to mode 0600
  AUDIT_BODIES    "1" to record request/response/WebSocket body content (text or b64), with
                  credential values redacted; default "0": metadata only (body size and
                  truncated/streamed flags, no content), and query strings are dropped from
                  logged URLs (their key names go to "query_keys")
  AUDIT_MAX_BODY  bytes of each body to keep when AUDIT_BODIES=1 (default 65536)
  AUDIT_ROTATE_MB rotate the log when it exceeds this size (default 100; 0 = never)
  AUDIT_KEEP      rotated files kept: AUDIT_LOG.1 (newest) .. .N (default 5)
  POLICY_DIR      directory with "mode", "strict.policy", optional "local.policy" (merged),
                  "pin-window" (default /policy)
  PIN_STATE_DIR   writable, proxy-only directory for pins.json, vault.json (default /state)
  CREDENTIAL_VAULT  "1": token endpoint responses hand the client placeholders, the real
                  tokens stay in $PIN_STATE_DIR/vault.json (vault.py); default "1"
  SECRETS_DIR     read-only, proxy-only directory of host-written secrets (default /secrets)
  APPROVE_HOLD_SECONDS  how long a held request waits for approval (default 30, 1..120;
                  invalid = default). See approve.py and the Hold addon below.

Credential redaction (redact.py) always applies, whatever AUDIT_BODIES says: values of
keys like access_token, refresh_token, code, password, api_key, ... in query strings, JSON
and form bodies, and URL-valued headers (Location, Referer) become "<redacted len=N>".

Modes (read live from $POLICY_DIR/mode, written by `sandbox mode ...`; parsed by
policy.read_mode, the same parser behind `policy.py --mode`):
  log     any public host allowed; each request is annotated with the strict verdict
          ("would-deny") so log mode doubles as a dry run. Only an exact "log" means log,
          and only until the time in $POLICY_DIR/mode-until (or "never"); after that, or
          if that file is missing or invalid, strict, without any file changing.
  strict  only host + method + path combinations listed in strict.policy. Also the
          fallback when the mode file is missing, unreadable, not UTF-8, empty, or unknown.

Switching to strict also revokes what is already open: HTTP keep-alive / HTTP/2 requests
are re-checked one by one, WebSocket messages on a now-denied flow are dropped (both
directions), and raw TCP tunnels stop relaying data.

Always enforced: destinations must resolve to globally routable IPs only
(no loopback, RFC1918, link-local, CGNAT, host.docker.internal, ...).
The connection is pinned to the checked IP, so DNS rebinding can't swap it.

Model-API guard (apiguard.py): requests to those hosts that would make the provider fetch a
URL the request chooses (remote MCP, web_fetch, URL content sources, hosted agents) are denied
like any policy violation; WebSocket messages from the client are checked too.

Credential pinning (pins.py): requests to Anthropic/OpenAI hosts may carry only pinned
credentials (strict: denied, log: tagged would-deny). Pins are learned inside a login window
opened from the host (`sandbox login`) and from token refreshes made with pinned tokens.

Hold-and-approve (approve.py): while the host-written $POLICY_DIR/approve-window is open
(`sandbox approve` runs) and the mode is strict, a refusal that only a missing rule causes is
held (logged as "held") until the host adds a rule, the window closes, or the hold times out.
Then the normal evaluation runs from scratch, so a hold never skips a check.

Credential vault and secrets (vault.py): placeholders in credential headers (and the refresh
field of token requests) are swapped for real values on requests to a verified host they
belong to, and swapped back if the strict policy doesn't allow the request.

Fail closed: an unexpected exception in any hook kills the flow (or refuses the upstream
connection) instead of letting traffic through unchecked or unlogged.
"""
import asyncio
import base64
import functools
import inspect
import ipaddress
import json
import logging
import os
import secrets
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mitmproxy import http, tcp, tls  # noqa: E402
from mitmproxy.proxy import server_hooks  # noqa: E402

import apiguard  # noqa: E402
import approve  # noqa: E402
import pins as pinmod  # noqa: E402
import policy as pol  # noqa: E402
import redact  # noqa: E402
import uploads  # noqa: E402
import vault as vaultmod  # noqa: E402

LOG_PATH = os.environ.get("AUDIT_LOG", "/logs/http-audit.jsonl")
MAX_BODY = int(os.environ.get("AUDIT_MAX_BODY", "65536"))
BODIES = os.environ.get("AUDIT_BODIES", "0") == "1"
ROTATE_BYTES = int(float(os.environ.get("AUDIT_ROTATE_MB", "100")) * 1024 * 1024)
KEEP = max(1, int(os.environ.get("AUDIT_KEEP", "5")))
POLICY_DIR = os.environ.get("POLICY_DIR", "/policy")
STATE_DIR = os.environ.get("PIN_STATE_DIR", "/state")
SENSITIVE = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "openai-api-key", "anthropic-api-key",
}
# Headers whose value is a URL: query strings there get the same treatment as the URL.
URL_HEADERS = {"location", "content-location", "referer"}

log = logging.getLogger(__name__)


def _open_log(path: str):
    fd = os.open(path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
    try:
        os.fchmod(fd, 0o600)  # an existing file may have been created world-readable
    except OSError:
        pass
    return os.fdopen(fd, "a", buffering=1, encoding="utf-8")


_lock = threading.Lock()
_fh = _open_log(LOG_PATH)


def _ts(t: float | None = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t if t is not None else time.time())) + "Z"


def _rotate() -> None:
    """Shift AUDIT_LOG -> .1 -> .2 ... (.KEEP dropped) and reopen. Caller holds _lock."""
    global _fh
    _fh.close()
    try:
        for i in range(KEEP - 1, 0, -1):
            if os.path.exists(f"{LOG_PATH}.{i}"):
                os.replace(f"{LOG_PATH}.{i}", f"{LOG_PATH}.{i + 1}")
        os.replace(LOG_PATH, f"{LOG_PATH}.1")
    finally:
        _fh = _open_log(LOG_PATH)   # never left without a log file, even if a rename failed


def _write(rec: dict) -> None:
    line = json.dumps(rec, ensure_ascii=False, default=str)
    with _lock:
        _fh.write(line + "\n")
        if ROTATE_BYTES > 0 and _fh.tell() >= ROTATE_BYTES:
            try:
                _rotate()
            except OSError as e:
                _fh.write(json.dumps({"ts": _ts(), "type": "log_error",
                                      "error": f"rotation failed: {e}"}) + "\n")


def _policy_error(errors: list[str], path: str) -> None:
    _write({"ts": _ts(), "type": "policy_error", "file": path, "errors": errors,
            "note": "keeping last good version of this file (none yet: it adds no rules)"})


def _policy_file(name: str, optional: bool) -> pol.PolicyFile:
    path = os.path.join(POLICY_DIR, name)
    return pol.PolicyFile(path, on_error=lambda errors: _policy_error(errors, path),
                          optional=optional, source=name)


# state/mode-ended: where the sandbox's "end log mode" is kept (proxy-only mount; /policy
# stays read-only). See policy._ended.
MODE = pol.ModeFile(os.path.join(POLICY_DIR, "mode"), os.path.join(STATE_DIR, "mode-ended"))
# Shipped allowlist + the user's own (gitignored) additions; rules are a union.
POLICY = pol.PolicySet([_policy_file("strict.policy", False), _policy_file("local.policy", True)])


def _pins_error(msg: str) -> None:
    _write({"ts": _ts(), "type": "pin_error", "error": msg})


PINS = pinmod.PinStore(os.path.join(STATE_DIR, "pins.json"), on_error=_pins_error)
WINDOW = pinmod.LoginWindow(os.path.join(POLICY_DIR, "pin-window"))


def _vault_error(msg: str) -> None:
    _write({"ts": _ts(), "type": "vault_error", "error": msg})


# Credential vault (vault.py): off = no new placeholders, existing ones are still swapped back.
VAULT_ON, _VAULT_WARNING = vaultmod.parse_switch(os.environ.get("CREDENTIAL_VAULT"))
VAULT = vaultmod.Vault(os.path.join(STATE_DIR, "vault.json"), on_error=_vault_error)
SECRETS = vaultmod.SecretStore(os.environ.get("SECRETS_DIR", "/secrets"), on_error=_vault_error)
_write({"ts": _ts(), "type": "vault", "event": "config", "enabled": VAULT_ON, "entries": len(VAULT),
        **({"warning": _VAULT_WARNING} if _VAULT_WARNING else {})})
# Log mode: limits on what goes to destinations strict mode would refuse (uploads.py).
UPLOADS = uploads.UploadLimit.from_env(os.path.join(STATE_DIR, "uploads.sqlite3"))
# Hold-and-approve: the window only the host writes (`sandbox approve`), how long a hold
# lasts, and the cap on concurrent holds.
APPROVE = approve.ApproveWindow(os.path.join(POLICY_DIR, approve.WINDOW_NAME))
HOLD_SECONDS = approve.hold_seconds(os.environ.get("APPROVE_HOLD_SECONDS"))
HOLDS = approve.HoldSlots()
# http://sandbox-mode.invalid/ (through the proxy): the proxy itself answers with the egress
# mode, so the agent can say so when log mode is on (sandbox/agent-instructions.md). Nothing it
# couldn't find out by trying a host; .invalid never resolves, so no one else can answer.
# POST /strict ends log mode early. Nothing there can turn log mode on: that stays on the host.
# Read-only: GET /policy (the rules in force, no file comments) and GET /check?method=&url=
# (strict verdict for one request, from the policy alone), so the agent can look before it tries.
MODE_HOST = "sandbox-mode.invalid"


def _mode_endpoint(flow: http.HTTPFlow) -> None:
    req = flow.request
    path, _, query = req.path.partition("?")
    status = 200
    if req.method in ("GET", "HEAD") and path == "/":
        flow.metadata["audit_skip"] = True
        text = MODE.describe()
    elif req.method in ("GET", "HEAD") and path == "/policy":
        flow.metadata["audit_skip"] = True   # reads, not egress (like GET /)
        text = POLICY.get().render(mode=MODE.describe()).rstrip("\n")
    elif req.method in ("GET", "HEAD") and path == "/check":
        flow.metadata["audit_skip"] = True
        status, text = _check_endpoint(query)
    elif req.method == "POST" and path == "/strict":
        changed, err = MODE.end_log()
        text = "strict" + (" (log mode ended)" if changed and not err else "")
        if err:
            text += " (not saved, holds until the proxy restarts)"
            _write({"ts": _ts(), "type": "addon_error", "hook": "mode_endpoint", "error": err})
        if changed:
            _write({"ts": _ts(), "type": "mode", "event": "ended-from-sandbox", "mode": "strict"})
        else:
            flow.metadata["audit_skip"] = True
    else:
        status = 403
        text = ('blocked by sandbox: only "strict" can be set from the sandbox (POST /strict); log mode'
                ' is switched on the host. Read-only: GET / (mode), GET /policy (rules),'
                ' GET /check?method=METHOD&url=URL')
        _write({"ts": _ts(), "type": "blocked", "host": MODE_HOST, "method": req.method,
                "path": path[:120], "reason": "mode endpoint: only POST /strict is allowed",
                "mode": MODE.get()})
        flow.metadata["audit_skip"] = True
    flow.response = http.Response.make(
        status, f"{text}\n".encode(),
        {"content-type": "text/plain; charset=utf-8", "cache-control": "no-store",
         **({"x-sandbox-policy": "deny"} if status == 403 else {})})


CHECK_REPLY_MAX = 4096


def _check_endpoint(query: str) -> tuple[int, str]:
    """GET /check?method=M&url=U: the strict-mode verdict for one request, from the policy
    alone (policy.Policy.check_url: no DNS, no upstream connection). One line."""
    parsed = pol.parse_check_query(query)
    ok, reason = (None, "") if parsed is None else POLICY.get().check_url(*parsed)
    if ok is None:
        return 400, (f"bad request: {reason}; " if reason else "bad request; ") + pol.CHECK_USAGE
    text = (f"{'allow' if ok else 'deny'} {reason} (strict-mode verdict; mode now: {MODE.describe()};"
            " private addresses, pinned credentials and the model API guard are checked on the"
            " real request)")
    return 200, text[:CHECK_REPLY_MAX]


def _headers(h, also=()) -> dict:
    """also: more header names to redact (those a credential was substituted into)."""
    out: dict = {}
    for k, v in h.items(multi=True):
        kl = k.lower()
        if kl in SENSITIVE or redact.is_sensitive(kl) or kl in also:   # always: no off switch
            v = f"<redacted len={len(v)}>"
        elif kl in URL_HEADERS:
            v = redact.redact_url(v, keep_query=BODIES)[0]
        out.setdefault(k, []).append(v)
    return {k: v[0] if len(v) == 1 else v for k, v in out.items()}


def _url(rec: dict, url: str) -> None:
    """Sets rec["url"] (query dropped, or kept redacted with AUDIT_BODIES=1) and query_keys."""
    rec["url"], keys = redact.redact_url(url, keep_query=BODIES)
    if keys:
        rec["query_keys"] = keys


def _body(raw: bytes | None, ctype: str, size: int | None = None) -> dict:
    """Body record. size overrides len(raw) when raw is only a prefix (streamed bodies)."""
    total = len(raw or b"") if size is None else size
    if not total:
        return {"size": 0}
    rec = {"size": total, "truncated": total > MAX_BODY}
    if not BODIES or not raw:
        return rec
    data = raw[:MAX_BODY]
    textual = any(t in ctype for t in ("json", "text", "xml", "form", "event-stream", "javascript"))
    if textual:
        rec["text"] = redact.redact_body_text(data.decode("utf-8", errors="replace"), ctype)
    else:
        try:
            rec["text"] = redact.redact_text(data.decode("utf-8"))
        except UnicodeDecodeError:
            rec["b64"] = base64.b64encode(data).decode()  # binary: not redactable
    return rec


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _strip_port(authority: str) -> str:
    if authority.startswith("["):
        return authority[1:].split("]", 1)[0]
    return authority.rsplit(":", 1)[0] if authority.count(":") == 1 else authority


def _decoded(msg) -> bytes | None:
    try:
        return msg.get_content(strict=False)
    except Exception:
        return msg.raw_content


async def _resolve(host: str, port: int) -> list[str]:
    if _is_ip(host):
        return [host]
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(i[4][0] for i in infos))


# server connection id -> hostname it was opened for (before we pin the address to an IP)
_TARGET: dict[str, str] = {}
# WebSocket / TCP flow ids whose traffic is revoked: every further message is dropped,
# even if the mode goes back to log (a revoked tunnel stays revoked).
_REVOKED: set[str] = set()
# server connection ids that must not be opened (raw TCP refused before connecting)
_DENY_SERVER: set[str] = set()
# server connection id -> how its hold ended, for the "blocked" record (Hold addon)
_HELD_SERVER: dict[str, dict] = {}
# client connection ids that sent the container healthcheck probe (its refusal isn't logged)
_PROBE_CLIENT: set[str] = set()
HEALTHCHECK_UA = "sandbox-proxy-healthcheck"


def _is_probe(flow: http.HTTPFlow) -> bool:
    """The healthcheck's GET http://127.0.0.1:1/ from inside the proxy container. It is still
    blocked like any other request (that's what it checks); only its logging is skipped."""
    req = flow.request
    peer = flow.client_conn.peername[0] if flow.client_conn.peername else None
    return (peer in ("127.0.0.1", "::1", "::ffff:127.0.0.1")
            and req.headers.get("user-agent", "") == HEALTHCHECK_UA
            and req.host == "127.0.0.1" and req.port == 1)


def _host_port(flow) -> tuple[str, int | None]:
    host = flow.server_conn.sni or _TARGET.get(flow.server_conn.id) \
        or (flow.server_conn.address or ("?",))[0]
    return host, (flow.server_conn.address or (None, None))[1]


def _upload_size(req) -> int:
    """Client->server bytes of an HTTP request that can carry data: body, URL, headers."""
    return (len(req.raw_content or b"") + len(req.url)
            + sum(len(k) + len(v) for k, v in req.headers.fields))


def _revoke(flow, hook: str) -> None:
    """Stop a flow's traffic. Each step is independent so one failure can't skip the rest."""
    try:
        _REVOKED.add(flow.id)
    except Exception:
        pass
    try:
        if isinstance(flow, tcp.TCPFlow) and hook == "tcp_message" and flow.messages:
            flow.messages[-1].content = b""  # relayed as nothing
    except Exception:
        pass
    try:
        if isinstance(flow, http.HTTPFlow) and flow.websocket is not None \
                and hook == "websocket_message" and flow.websocket.messages:
            flow.websocket.messages[-1].drop()
    except Exception:
        pass
    try:
        if isinstance(flow, tcp.TCPFlow) and flow.server_conn.timestamp_start is None:
            _DENY_SERVER.add(flow.server_conn.id)
    except Exception:
        pass
    try:
        if flow.killable:
            flow.kill()  # stops HTTP; for WebSocket/TCP it only marks the flow, hence the above
    except Exception:
        pass


def _hook_failed(hook: str, obj, exc: BaseException) -> None:
    """Fail closed: refuse the connection / kill the flow, then try to log it."""
    try:
        if isinstance(obj, server_hooks.ServerConnectionHookData):
            obj.server.error = "blocked by sandbox policy: internal proxy error"
        elif hasattr(obj, "killable"):
            _revoke(obj, hook)
    finally:
        try:
            log.error("sandbox audit addon: %s failed: %s", hook, type(exc).__name__, exc_info=exc)
            _write({"ts": _ts(), "type": "addon_error", "hook": hook,
                    "error": f"{type(exc).__name__}: {str(exc)[:200]}",
                    "action": "flow killed / connection refused"})
        except Exception:
            pass


def _fail_closed(fn):
    """Wrap a hook so an unexpected exception denies instead of letting traffic pass."""
    if inspect.iscoroutinefunction(fn):
        @functools.wraps(fn)
        async def awrapper(self, obj):
            try:
                return await fn(self, obj)
            except Exception as e:
                _hook_failed(fn.__name__, obj, e)
        return awrapper

    @functools.wraps(fn)
    def wrapper(self, obj):
        try:
            return fn(self, obj)
        except Exception as e:
            _hook_failed(fn.__name__, obj, e)
    return wrapper


def _evaluate(flow: http.HTTPFlow) -> tuple[bool, str]:
    """Strict-policy verdict for one HTTP request (computed in every mode).

    The policy is checked against the Host header / :authority, which is what the server
    routes on. It must also match the client's TLS SNI and the hostname the upstream
    connection was opened to, so a request can't claim one allowed host while being
    delivered to another (domain fronting).
    """
    req = flow.request
    host = _req_host(flow)
    if req.scheme != "https" or req.port != 443:
        return False, f"only https on port 443 is allowed ({req.scheme}://{host}:{req.port})"
    bad = _identity_mismatch(flow, require_target=False)
    if bad:
        return False, bad
    ok, reason = POLICY.get().check(host, req.method, req.path)
    if ok and pinmod.is_pinned_host(host):
        trusted = flow.metadata.get("vault_trusted") or ()   # host-provided secrets (vault.py)
        for cred in pinmod.header_credentials(req.headers.items(multi=True)):
            if pinmod.digest(cred) not in trusted and not PINS.has(cred):
                return False, (f"credential not pinned (sha256 {pinmod.short(cred)}); "
                               "run `sandbox login` on the host to pin your own login")
        # A WebSocket handshake (request hook), or one already open (websocket_message
        # re-evaluates): broad on purpose, a variant spelling must not skip the check.
        ws = flow.websocket is not None or "websocket" in req.headers.get("upgrade", "").lower()
        g_ok, g_reason = apiguard.check_request(host, req.method, req.path, _decoded(req), websocket=ws)
        if not g_ok:
            return False, f"model API guard: {g_reason}"
    return ok, reason


def _identity_mismatch(flow: http.HTTPFlow, require_target: bool) -> str | None:
    """Why the Host header / :authority is not the host this flow really talks to, or None.

    Host must equal the client's TLS SNI (if any) and the hostname the upstream connection
    was opened to. require_target=True also demands that the upstream connection is known
    (it is by the time a response arrives); the request hook may run before it is opened.
    """
    host = _req_host(flow)
    sni = flow.client_conn.sni
    if sni and pol.norm_host(sni) != host:
        return f"Host {host!r} does not match TLS SNI {sni!r} (domain fronting)"
    target = _TARGET.get(flow.server_conn.id)
    if target and target != host:
        return f"Host {host!r} does not match connection target {target!r} (domain fronting)"
    if require_target and not target:
        return "upstream connection target unknown"
    return None


def _req_host(flow: http.HTTPFlow) -> str:
    req = flow.request
    return pol.norm_host(_strip_port(req.host_header or req.host))


def _pin(cred: str, how: str, flow: http.HTTPFlow, host: str) -> None:
    if PINS.add(cred, how, host):
        _write({"ts": _ts(), "type": "pin", "how": how, "host": host,
                "path": flow.request.path.split("?", 1)[0][:120], "sha256": pinmod.short(cred),
                "pins": len(PINS)})


def _pin_learn_request(flow: http.HTTPFlow, host: str) -> None:
    """Window: pin what the request carries. Either way, record whether the request may
    teach the pin store the tokens its response returns (flow.metadata["pin_trust"])."""
    req = flow.request
    hdr = pinmod.header_credentials(req.headers.items(multi=True))
    body = pinmod.request_credentials(req.path.partition("?")[2], _decoded(req))
    if WINDOW.is_open():
        for c in hdr + (body or []):
            _pin(c, "window", flow, host)
        flow.metadata["pin_trust"] = "window"
        return
    # Lineage: only an unambiguous refresh / token exchange made with a pinned credential.
    if pinmod.lineage_ok(host, req.method, req.path, hdr, _decoded(req), PINS.has):
        flow.metadata["pin_trust"] = "lineage"


async def _hold(stage: str, host: str, port: int, method: str | None, path: str | None,
                reason: str, refused, gone) -> dict:
    """Hold a refusal while the approve window is open: log a "held" record, then re-check
    every HOLD_POLL s until refused() is False (the host added a rule), the window closes,
    the mode is no longer strict, the client is gone(), or HOLD_SECONDS pass. Decides
    nothing: the caller's normal evaluation runs afterwards. Returns what to add to the final
    record."""
    why = HOLDS.acquire(host)
    if why:
        return {"held": False, "hold": why}
    hid, start, t0 = secrets.token_hex(6), time.time(), time.monotonic()
    try:
        _write({"ts": _ts(start), "type": "held", "id": hid, "stage": stage, "host": host,
                "port": port, "method": method, "path": path, "reason": reason,
                "start": int(start), "until": int(start + HOLD_SECONDS), "mode": "strict"})
        while True:
            await asyncio.sleep(approve.HOLD_POLL)
            if MODE.get() != "strict":
                result = "mode changed"
            elif not refused():
                result = "allowed"
            elif gone():
                result = "client gone"
            elif not APPROVE.is_open():
                result = "window closed"
            elif time.monotonic() - t0 >= HOLD_SECONDS:
                result = "timeout"
            else:
                continue
            break
    finally:
        HOLDS.release(host)
    waited = round((time.monotonic() - t0) * 1000)
    if result == "allowed":
        _write({"ts": _ts(), "type": "held-allowed", "id": hid, "host": host, "port": port,
                "method": method, "path": path, "waited_ms": waited})
    return {"held": True, "hold_id": hid, "hold_result": result}


def _connect_hold(data: server_hooks.ServerConnectionHookData):
    """The hold for an upstream connection, or None: strict, hostname on 443, not in the
    policy (no IP literal, other port, raw TCP; nothing is resolved while held)."""
    if data.server.address is None or data.server.id in _DENY_SERVER or not APPROVE.is_open():
        return None
    host, port = data.server.address
    if not approve.connect_holdable(MODE.get(), host, port, POLICY.get().host_known(host)):
        return None
    h = pol.norm_host(host)
    return _hold("connect", h, port, None, None, f"host {h} is not in the strict policy",
                 lambda: not POLICY.get().host_known(h),
                 lambda: data.client.timestamp_end is not None)


def _request_hold(flow: http.HTTPFlow):
    """The hold for one request, or None: strict, https on 443, Host = SNI = target, and
    refused only by Policy.check (host or method/path not in the policy)."""
    req = flow.request
    if _is_probe(flow) or not APPROVE.is_open():
        return None
    host = _req_host(flow)
    if host == MODE_HOST:
        return None
    verdict = POLICY.get().check(host, req.method, req.path)
    if not approve.request_holdable(MODE.get(), req.scheme, req.port, host, req.method,
                                    bool(_identity_mismatch(flow, require_target=False)), verdict):
        return None
    return _hold("request", host, req.port, req.method, req.path.split("?", 1)[0][:200], verdict[1],
                 lambda: not POLICY.get().check(host, req.method, req.path)[0],
                 lambda: flow.client_conn.timestamp_end is not None or flow.error is not None)


class Hold:
    """Runs before Audit (see `addons`): it may only delay a refusal, never decide one.
    Audit's hooks then evaluate the connection / request from scratch."""

    @_fail_closed
    async def server_connect(self, data: server_hooks.ServerConnectionHookData) -> None:
        hold = _connect_hold(data)
        if hold is not None:
            _HELD_SERVER[data.server.id] = await hold

    @_fail_closed
    def server_disconnected(self, data: server_hooks.ServerConnectionHookData) -> None:
        _HELD_SERVER.pop(data.server.id, None)

    @_fail_closed
    async def request(self, flow: http.HTTPFlow) -> None:
        hold = _request_hold(flow)
        if hold is not None:
            flow.metadata["hold"] = await hold


def _substitute(flow: http.HTTPFlow, host: str):
    """Swap vault placeholders and portunus-secret-NAME for real values (vault.py), only on
    https:443 to a verified host: Host == SNI == connection target, checked here, before any
    substitution. Returns a function that undoes it, or None if nothing was substituted."""
    req = flow.request
    if req.scheme != "https" or req.port != 443 or _identity_mismatch(flow, require_target=True):
        return None
    fam = vaultmod.family(host)

    def resolve(tok: str):
        if fam and vaultmod.is_placeholder_shaped(tok):
            real = VAULT.lookup(tok, fam)
            if real is not None:
                return real, {"kind": "vault", "sha256": pinmod.short(real)}
        s = SECRETS.lookup(tok, host)
        return (s[1], {"kind": "secret", "name": s[0]}) if s else None

    subs, trusted, names, fields = [], set(), set(), []
    for k, v in req.headers.fields:
        name = k.decode("latin-1")
        r = vaultmod.substitute_header(name, v.decode("utf-8", "surrogateescape"), resolve)
        if r is None:
            fields.append((k, v))
            continue
        fields.append((k, r[0].encode("utf-8", "surrogateescape")))
        subs += r[1]
        names.add(name.lower())
        if all(info["kind"] == "secret" for info, _ in r[1]):
            trusted.update(pinmod.digest(c) for c in r[2])   # the user's own: no pin needed
    body = None
    if pinmod.is_token_endpoint(host, req.method, req.path):
        try:
            rb = vaultmod.substitute_lineage_body(req.get_content(strict=True), resolve)
        except ValueError:
            rb = None                     # undecodable: left as is
        if rb is not None:
            body, bsubs = rb
            subs += bsubs
    if not subs:
        return None
    old_headers, old_raw = req.headers.copy(), req.raw_content
    req.headers.fields = tuple(fields)
    if body is not None:
        req.content = body                # re-encodes, updates content-length
    infos = list({json.dumps(i, sort_keys=True): i for i, _ in subs}.values())
    # Lists, not sets: metadata is serialized with the flow (FLOW_FILE).
    flow.metadata.update(vault_trusted=sorted(trusted), vault_headers=sorted(names), substituted=infos)

    def undo() -> None:
        req.headers = old_headers
        req.raw_content = old_raw
        flow.metadata.update(vault_trusted=[], vault_headers=[],
                             substituted=[{**i, "undone": "not allowed by the strict policy"}
                                          for i in infos])
    return undo


def _vault_response(flow: http.HTTPFlow, host: str) -> None:
    """Vault mode: the client gets placeholders for the tokens a token endpoint returns
    (pinned before this, as before). Anything that can't be rewritten is refused (502)."""
    fam = vaultmod.family(host)
    path = flow.request.path.split("?", 1)[0][:120]
    issued: list[tuple[str, bool]] = []

    def issue(real: str) -> str:
        ph, new = VAULT.issue(real, fam, host)
        issued.append((real, new))
        return ph

    try:
        if fam is None or flow.response.stream:
            raise vaultmod.RewriteError("not a provider host" if fam is None else "streamed")
        new, reals = vaultmod.rewrite_token_response(flow.response.get_content(strict=True), issue)
    except ValueError as e:               # RewriteError, or an invalid content-encoding
        reason = f"credential vault: token response refused ({str(e)[:120]})"
        _write({"ts": _ts(), "type": "blocked", "host": host, "path": path, "reason": reason})
        flow.response = http.Response.make(
            502, f"blocked by sandbox: {reason}\n".encode(),
            {"content-type": "text/plain; charset=utf-8", "x-sandbox-policy": "deny"})
        return
    if reals:
        flow.response.content = new      # re-encodes, updates content-length
    for real, new_entry in issued:
        _write({"ts": _ts(), "type": "vault", "event": "issued" if new_entry else "reissued",
                "host": host, "path": path, "family": fam, "sha256": pinmod.short(real),
                "pinned": pinmod.digest(real) in PINS.pins, "entries": len(VAULT)})


class Audit:
    @_fail_closed
    async def server_connect(self, data: server_hooks.ServerConnectionHookData) -> None:
        """Gatekeeper for every upstream connection (HTTP, HTTPS, raw TCP via CONNECT)."""
        if data.server.address is None:
            return
        host, port = data.server.address
        mode = MODE.get()
        reason = None
        if data.server.id in _DENY_SERVER:
            reason = "raw TCP is not allowed in strict mode"
        elif mode == "strict":
            if _is_ip(host):
                reason = "IP literal destinations are not allowed in strict mode"
            elif port != 443:
                reason = f"port {port} is not allowed in strict mode"
            elif not POLICY.get().host_known(host):
                reason = f"host {pol.norm_host(host)} is not in the strict policy"
        elif not _is_ip(host) and not POLICY.get().host_known(host):
            # Log mode: the lookup below already carries the name to its DNS servers (an
            # attacker's, for <data>.evil.example), before any request is counted and even
            # when the connection is then refused (private address, no address). So the
            # name counts against the upload limits like the bytes it is.
            up_ok, up_reason = UPLOADS.allow(None, len(host.encode("utf-8", "replace")))
            if not up_ok:
                reason = f"dns lookup refused: {up_reason}"
        if reason is None:
            try:
                ips = await _resolve(host, port)
            except OSError as e:
                ips, reason = [], f"dns failure: {e}"
            bad = [ip for ip in ips if not ipaddress.ip_address(ip).is_global]
            if bad:
                reason = f"non-public address {', '.join(bad)}"
            elif not ips and reason is None:
                reason = "dns returned no addresses"
            elif ips:
                # Pin to the IP we checked; SNI and Host header keep the hostname.
                if data.server.sni is None and not _is_ip(host):
                    data.server.sni = host
                _TARGET[data.server.id] = pol.norm_host(host)
                data.server.address = (ips[0], port)
        if reason:
            data.server.error = f"blocked by sandbox policy: {reason}"
            if data.client.id in _PROBE_CLIENT and (host, port) == ("127.0.0.1", 1):
                return  # healthcheck probe: refused as usual, just not logged
            _write({"ts": _ts(), "type": "blocked", "host": host, "port": port,
                    "reason": reason, "mode": mode, **_HELD_SERVER.pop(data.server.id, {})})

    @_fail_closed
    def server_disconnected(self, data: server_hooks.ServerConnectionHookData) -> None:
        _TARGET.pop(data.server.id, None)
        _DENY_SERVER.discard(data.server.id)

    @_fail_closed
    def client_disconnected(self, client) -> None:
        _PROBE_CLIENT.discard(client.id)

    @_fail_closed
    def requestheaders(self, flow: http.HTTPFlow) -> None:
        # Defense in depth for launch.py's stream_large_bodies refusal: a streamed request
        # would reach the server before request() checks it.
        if flow.request.stream:
            _write({"ts": _ts(), "type": "blocked", "host": flow.request.pretty_host,
                    "reason": "streamed request bodies are not allowed (can't be checked)"})
            flow.kill()

    @_fail_closed
    def request(self, flow: http.HTTPFlow) -> None:
        # Runs for every request, including each one on a reused keep-alive / HTTP/2
        # connection, so tightening the mode or policy applies to open connections too.
        if _is_probe(flow):
            flow.metadata["audit_skip"] = True
            _PROBE_CLIENT.add(flow.client_conn.id)
        mode = MODE.get()
        host = _req_host(flow)
        if host == MODE_HOST:
            _mode_endpoint(flow)
            return
        # Placeholders -> real values first (vault.py), so pinning and the API guard see the
        # real ones; undone below if the strict policy doesn't allow the request.
        undo = _substitute(flow, host)
        # Learning needs a verified provider identity in every mode: in log mode a fronted
        # request is still forwarded (would-deny), to a server the agent picked.
        if pinmod.is_pinned_host(host) and flow.request.scheme == "https" \
                and flow.request.port == 443 and not _identity_mismatch(flow, require_target=False):
            _pin_learn_request(flow, host)
        ok, reason = _evaluate(flow)
        if not ok and undo:
            undo()
        if ok:
            flow.metadata["policy"] = {"mode": mode, "verdict": "allow", "rule": reason}
        elif mode == "strict":
            flow.metadata["policy"] = {"mode": mode, "verdict": "deny", "reason": reason}
            flow.response = http.Response.make(
                403, f"blocked by sandbox strict policy: {reason}\n".encode(),
                {"content-type": "text/plain; charset=utf-8", "x-sandbox-policy": "deny"},
            )
        else:
            # Log mode forwards it, within the upload limits (uploads.py).
            up_ok, up_reason = UPLOADS.allow(None, _upload_size(flow.request))
            if up_ok:
                flow.metadata["policy"] = {"mode": mode, "verdict": "would-deny", "reason": reason}
            else:
                flow.metadata["policy"] = {"mode": mode, "verdict": "deny", "reason": up_reason}
                flow.response = http.Response.make(
                    403, f"blocked by sandbox: {up_reason}\n".encode(),
                    {"content-type": "text/plain; charset=utf-8", "x-sandbox-policy": "deny"},
                )

    @_fail_closed
    def responseheaders(self, flow: http.HTTPFlow) -> None:
        # Stream SSE (LLM token streams) through while teeing a copy for the log,
        # so clients still get incremental output. Only the size is kept unless
        # AUDIT_BODIES=1.
        ctype = flow.response.headers.get("content-type", "")
        # Token endpoint responses are never streamed: pinning and the vault rewrite need
        # the whole body before the client gets any of it.
        if "text/event-stream" in ctype and not pinmod.is_token_endpoint(
                _req_host(flow), flow.request.method, flow.request.path):
            buf = bytearray()
            flow.metadata["audit_stream"] = buf
            flow.metadata["audit_stream_total"] = 0
            keep = MAX_BODY if BODIES else 0

            def tee(chunk: bytes) -> bytes:
                if len(buf) < keep:
                    buf.extend(chunk[: keep - len(buf)])
                flow.metadata["audit_stream_total"] += len(chunk)
                return chunk

            flow.response.stream = tee

    @_fail_closed
    def response(self, flow: http.HTTPFlow) -> None:
        # Runs before the response is relayed, so a refreshed token is pinned before the
        # client can use it. Only token endpoints teach the store (see pins.py).
        how = flow.metadata.get("pin_trust")
        if how and not _identity_mismatch(flow, require_target=True) and 200 <= flow.response.status_code < 300 \
                and pinmod.is_token_endpoint(_req_host(flow), flow.request.method, flow.request.path):
            for tok in pinmod.token_values(_decoded(flow.response)):
                _pin(tok, how, flow, _req_host(flow))
        # Whatever the trust: a real token never reaches the client in vault mode (untrusted
        # ones are vaulted unpinned, so their placeholders are refused like the tokens were).
        # Not the proxy's own refusal (the request never left).
        if VAULT_ON and (flow.metadata.get("policy") or {}).get("verdict") != "deny" \
                and pinmod.is_token_endpoint(_req_host(flow), flow.request.method, flow.request.path):
            _vault_response(flow, _req_host(flow))
        self._log(flow)

    @_fail_closed
    def error(self, flow: http.HTTPFlow) -> None:
        self._log(flow)

    def _log(self, flow: http.HTTPFlow) -> None:
        if flow.metadata.get("audit_skip"):
            return
        req, resp = flow.request, flow.response
        rec = {
            "ts": _ts(req.timestamp_start),
            "type": "http",
            "client": flow.client_conn.peername[0] if flow.client_conn.peername else None,
            "method": req.method,
        }
        _url(rec, req.pretty_url)
        rec.update({
            "host": req.pretty_host,
            "http_version": req.http_version,
            "policy": flow.metadata.get("policy"),
            "req_headers": _headers(req.headers, flow.metadata.get("vault_headers") or ()),
            "req_body": _body(_decoded(req), req.headers.get("content-type", "")),
        })
        if resp is not None:
            ctype = resp.headers.get("content-type", "")
            rec["status"] = resp.status_code
            rec["resp_headers"] = _headers(resp.headers)
            stream = flow.metadata.get("audit_stream")
            if stream is not None:
                b = _body(bytes(stream), ctype, size=flow.metadata.get("audit_stream_total", 0))
                b["streamed"] = True
                rec["resp_body"] = b
            else:
                rec["resp_body"] = _body(_decoded(resp), ctype)
            if resp.timestamp_end:
                rec["duration_ms"] = round((resp.timestamp_end - req.timestamp_start) * 1000)
        if flow.metadata.get("substituted"):
            rec["substituted"] = flow.metadata["substituted"]   # names / hash prefixes only
        if flow.error:
            rec["error"] = str(flow.error)
        rec.update(flow.metadata.get("hold") or {})
        _write(rec)

    @_fail_closed
    def websocket_message(self, flow: http.HTTPFlow) -> None:
        msg = flow.websocket.messages[-1]
        mode = MODE.get()
        if flow.id in _REVOKED:
            msg.drop()
            policy = {"mode": mode, "verdict": "deny", "reason": "WebSocket revoked earlier"}
        else:
            # Re-check the upgrade request against the current mode and policy, so
            # `sandbox mode strict` (or a policy edit) cuts long-lived sockets too.
            ok, reason = _evaluate(flow)
            if ok:
                policy = {"mode": mode, "verdict": "allow", "rule": reason}
            elif mode == "strict":
                _revoke(flow, "websocket_message")
                policy = {"mode": mode, "verdict": "deny", "reason": reason}
            else:
                policy = {"mode": mode, "verdict": "would-deny", "reason": reason}
        # Client messages to model APIs carry request parameters too (Codex response.create).
        if msg.from_client and policy.get("verdict") == "allow" \
                and pinmod.is_pinned_host(_req_host(flow)):
            g_ok, g_reason = apiguard.check_message(msg.content or b"", _req_host(flow))
            if not g_ok:
                if mode == "strict":
                    msg.drop()
                    policy = {"mode": mode, "verdict": "deny", "reason": f"model API guard: {g_reason}"}
                else:
                    policy = {"mode": mode, "verdict": "would-deny", "reason": f"model API guard: {g_reason}"}
        # Log mode: what the client sends on a socket strict mode would refuse counts against
        # the upload limits, the whole connection together.
        if msg.from_client and policy.get("verdict") == "would-deny":
            up_ok, up_reason = UPLOADS.allow(flow.id, len(msg.content or b""))
            if not up_ok:
                _revoke(flow, "websocket_message")
                policy = {"mode": mode, "verdict": "deny", "reason": up_reason}
        rec = {"ts": _ts(msg.timestamp), "type": "websocket"}
        _url(rec, flow.request.pretty_url)
        rec.update({
            "host": flow.request.pretty_host,
            "direction": "client->server" if msg.from_client else "server->client",
            "policy": policy,
            "body": _body(msg.content or b"", "text" if msg.is_text else ""),
        })
        if msg.dropped:
            rec["dropped"] = True
        _write(rec)

    @_fail_closed
    def websocket_end(self, flow: http.HTTPFlow) -> None:
        _REVOKED.discard(flow.id)
        UPLOADS.end(flow.id)

    # Raw TCP (non-HTTP traffic tunnelled through CONNECT).
    @_fail_closed
    def tcp_start(self, flow: tcp.TCPFlow) -> None:
        mode = MODE.get()
        host, port = _host_port(flow)
        rec = {"ts": _ts(), "type": "tcp", "event": "start", "host": host, "port": port, "mode": mode}
        if mode == "strict":
            rec["policy"] = {"mode": mode, "verdict": "deny", "reason": "raw TCP is not allowed in strict mode"}
            _revoke(flow, "tcp_start")
        else:
            rec["policy"] = {"mode": mode, "verdict": "would-deny", "reason": "raw TCP is not allowed in strict mode"}
        _write(rec)

    @_fail_closed
    def tcp_message(self, flow: tcp.TCPFlow) -> None:
        # mitmproxy doesn't stop relaying TCP when a flow is killed, so a revoked tunnel
        # has every message emptied instead. Logged once per tunnel, not per message.
        if flow.id in _REVOKED:
            flow.messages[-1].content = b""
            return
        mode = MODE.get()
        if mode == "strict":
            _revoke(flow, "tcp_message")
            host, port = _host_port(flow)
            _write({"ts": _ts(), "type": "tcp", "event": "revoked", "host": host, "port": port,
                    "mode": mode, "policy": {"mode": mode, "verdict": "deny",
                                             "reason": "raw TCP is not allowed in strict mode"}})
            return
        # Log mode: raw TCP is always something strict mode refuses, so the client's data
        # counts against the upload limits, the whole tunnel together.
        msg = flow.messages[-1] if flow.messages else None
        if msg is not None and msg.from_client:
            up_ok, up_reason = UPLOADS.allow(flow.id, len(msg.content))
            if not up_ok:
                _revoke(flow, "tcp_message")
                host, port = _host_port(flow)
                _write({"ts": _ts(), "type": "tcp", "event": "revoked", "host": host, "port": port,
                        "mode": mode, "policy": {"mode": mode, "verdict": "deny", "reason": up_reason}})

    @_fail_closed
    def tcp_end(self, flow: tcp.TCPFlow) -> None:
        _REVOKED.discard(flow.id)
        UPLOADS.end(flow.id)
        # Sizes of what was actually relayed (revoked messages are emptied).
        up = sum(len(m.content) for m in flow.messages if m.from_client)
        down = sum(len(m.content) for m in flow.messages if not m.from_client)
        host, port = _host_port(flow)
        _write({"ts": _ts(), "type": "tcp", "event": "end", "host": host, "port": port,
                "bytes_up": up, "bytes_down": down,
                "error": str(flow.error) if flow.error else None})

    @_fail_closed
    def tcp_error(self, flow: tcp.TCPFlow) -> None:
        # Fires instead of tcp_end when the upstream connection couldn't be opened.
        self.tcp_end.__wrapped__(self, flow)

    @_fail_closed
    def tls_failed_client(self, data: tls.TlsData) -> None:
        # Usually a client that pins certificates or doesn't trust the sandbox CA.
        _write({"ts": _ts(), "type": "tls_failed", "sni": data.context.client.sni,
                "error": data.conn.error})


addons = [Hold(), Audit()]   # order matters: Hold only delays, Audit decides
