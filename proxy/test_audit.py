"""Integration tests for audit.py's credential-pinning, hold-and-approve and credential-vault
glue, driving the
real hooks.

Needs mitmproxy, so it runs in the proxy container (`sandbox selftest` runs it):
  docker compose exec -T proxy python3 -I -B /addon/test_audit.py
Uses temporary policy/state/log dirs; never touches /state or the real audit log.
"""
import asyncio
import base64
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

D = tempfile.mkdtemp()
POL, STATE = os.path.join(D, "policy"), os.path.join(D, "state")
os.mkdir(POL)
os.mkdir(STATE)
shutil.copy(os.environ.get("TEST_POLICY", "/policy/strict.policy"), os.path.join(POL, "strict.policy"))
LOG = os.path.join(D, "audit.jsonl")
SECRETS = os.path.join(D, "secrets")
os.mkdir(SECRETS)
# AUDIT_REDACT=0 must have no effect: header redaction has no off switch (test_y checks).
os.environ.update(AUDIT_LOG=LOG, POLICY_DIR=POL, PIN_STATE_DIR=STATE, AUDIT_BODIES="0",
                  AUDIT_REDACT="0", CREDENTIAL_VAULT="1", SECRETS_DIR=SECRETS)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mitmproxy import http  # noqa: E402
from mitmproxy.proxy import server_hooks  # noqa: E402
from mitmproxy.test import tflow  # noqa: E402

import approve as approve_mod  # noqa: E402
import audit  # noqa: E402
import uploads  # noqa: E402

A = audit.Audit()
TOKEN_URL = "https://platform.claude.com/v1/oauth/token"
API_URL = "https://api.anthropic.com/v1/messages"


def tok(tag: str) -> str:
    return f"sk-ant-oat01-{tag}-" + "x" * 40


def set_mode(m: str) -> None:
    # Log mode needs an end in the future (policy/mode-until), like `sandbox mode log` writes,
    # which also drops an earlier "ended from the sandbox" marker.
    if os.path.exists(os.path.join(STATE, "mode-ended")):
        os.unlink(os.path.join(STATE, "mode-ended"))
    with open(os.path.join(POL, "mode-until"), "w") as f:
        f.write(f"{int(time.time()) + 600}\n")
    with open(os.path.join(POL, "mode"), "w") as f:
        f.write(m + "\n")


def window(open_: bool) -> None:
    p = os.path.join(POL, "pin-window")
    if open_:
        with open(p, "w") as f:
            f.write(f"{int(time.time()) + 300}\n")
    elif os.path.exists(p):
        os.unlink(p)


def send(method, url, headers=None, body=b"", resp=None, target=None):
    """Run request (+ response) hooks. Returns (forwarded, flow). target = the hostname the
    upstream connection was opened for (server_connect's _TARGET; default: the URL's host)."""
    f = tflow.tflow()
    f.request = http.Request.make(method, url, body, headers or {})
    f.client_conn.sni = target or f.request.host
    audit._TARGET[f.server_conn.id] = target or f.request.host
    f.response = None
    A.request(f)
    if f.response is not None:      # the proxy answered itself: denied
        return False, f
    if resp is not None:
        f.response = http.Response.make(200, json.dumps(resp).encode(),
                                        {"content-type": "application/json"})
        A.response(f)
    return True, f


def bearer(t):
    return {"authorization": f"Bearer {t}"}


def api(t):
    return send("POST", API_URL, bearer(t), b'{"model": "x"}')[0]


def refresh(body: dict | str, resp):
    raw = body.encode() if isinstance(body, str) else json.dumps(body).encode()
    return send("POST", TOKEN_URL, {"content-type": "application/json"}, raw, resp)


class PinFlowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        set_mode("strict")
        window(False)

    def tearDown(self):
        window(False)
        set_mode("strict")

    def test_0_fronted_response_never_pins(self):
        # Log mode forwards a fronted request (would-deny) to the server the agent picked:
        # neither the window nor lineage may learn from it.
        set_mode("log")
        a, r = tok("fronted-a"), tok("fronted-r")
        window(True)
        ok, f = send("POST", TOKEN_URL, {"content-type": "application/json"},
                     json.dumps({"grant_type": "authorization_code", "code": "c" * 40}).encode(),
                     {"access_token": a, "refresh_token": r}, target="fronting-target.example")
        self.assertTrue(ok)
        self.assertEqual(f.metadata["policy"]["verdict"], "would-deny")
        window(False)
        set_mode("strict")
        self.assertFalse(api(a))

    def test_1_no_credentials_pass(self):
        self.assertTrue(send("GET", "https://api.anthropic.com/api/hello")[0])

    def test_2_unpinned_denied(self):
        ok, f = send("POST", API_URL, bearer(tok("stranger")))
        self.assertFalse(ok)
        self.assertEqual(f.response.status_code, 403)
        self.assertIn(b"credential not pinned", f.response.content)

    def test_3_window_pins_what_is_used(self):
        window(True)
        self.assertTrue(api(tok("existing-login")))
        window(False)
        self.assertTrue(api(tok("existing-login")))
        self.assertFalse(api(tok("someone-else")))
        # every credential on the request must be pinned, not just one
        ok, _ = send("POST", API_URL, {**bearer(tok("existing-login")), "x-api-key": tok("k")})
        self.assertFalse(ok)

    def test_4_login_then_refresh_lineage(self):
        a1, r1, a2, r2 = tok("a1"), tok("r1"), tok("a2"), tok("r2")
        window(True)
        refresh({"grant_type": "authorization_code", "code": "c" * 40},
                {"access_token": a1, "refresh_token": r1})
        window(False)
        self.assertTrue(api(a1))
        refresh({"grant_type": "refresh_token", "refresh_token": r1, "client_id": "9d1c250a-e61b"},
                {"access_token": a2, "refresh_token": r2})
        self.assertTrue(api(a2), "refreshed token from a pinned refresh token is pinned")

    def test_5_attacker_refresh_not_learned(self):
        ax = tok("attacker-access")
        ok, _ = refresh({"grant_type": "refresh_token", "refresh_token": tok("attacker-refresh")},
                        {"access_token": ax, "refresh_token": tok("attacker-r2")})
        self.assertTrue(ok, "the token request itself is allowed")
        self.assertFalse(api(ax))

    def test_6_spoofed_lineage_not_learned(self):
        r, ax = tok("mine-r"), tok("spoof-access")
        window(True)
        refresh({"grant_type": "authorization_code", "code": "d" * 40}, {"refresh_token": r})
        window(False)
        # duplicate key, attacker first: a last-wins parser here would see only the pinned
        # value, while a first-wins server would use the attacker's
        refresh('{"grant_type": "refresh_token", "refresh_token": "%s", "refresh_token": "%s"}'
                % (tok("attacker-r"), r), {"access_token": ax})
        self.assertFalse(api(ax))
        # pinned bearer header + attacker refresh token in the body
        send("POST", TOKEN_URL, {**bearer(r), "content-type": "application/x-www-form-urlencoded"},
             f"grant_type=refresh_token&refresh_token={tok('attacker-r3')}".encode(),
             {"access_token": tok("spoof-2")})
        self.assertFalse(api(tok("spoof-2")))

    def test_65_pinned_refresh_plus_attacker_code_not_learned(self):
        # Code review finding: the agent can read your pinned refresh token and add its own
        # (short) authorization code next to it.
        r = tok("review-r")
        window(True)
        refresh({"grant_type": "authorization_code", "code": "f" * 40}, {"refresh_token": r})
        window(False)
        for body in ({"grant_type": "authorization_code", "code": "abc", "refresh_token": r},
                     {"grant_type": "refresh_token", "refresh_token": r, "device_code": "x"}):
            refresh(body, {"access_token": tok("review-attacker")})
            self.assertFalse(api(tok("review-attacker")))
        refresh({"grant_type": "refresh_token", "refresh_token": r},
                {"access_token": tok("review-mine")})
        self.assertTrue(api(tok("review-mine")), "the plain refresh still renews the login")

    def test_7_code_exchange_outside_window_not_learned(self):
        refresh({"grant_type": "authorization_code", "code": "e" * 40},
                {"access_token": tok("code-access")})
        self.assertFalse(api(tok("code-access")))

    def test_8_only_token_endpoints_teach(self):
        mine = tok("mine-files")
        window(True)
        api(mine)
        window(False)
        send("GET", "https://api.anthropic.com/v1/files/f1/content", bearer(mine),
             resp={"access_token": tok("uploaded-by-agent")})
        self.assertFalse(api(tok("uploaded-by-agent")))

    def test_9_log_mode_tags_would_deny(self):
        set_mode("log")
        ok, f = send("POST", API_URL, bearer(tok("log-mode")))
        self.assertTrue(ok)
        self.assertEqual(f.metadata["policy"]["verdict"], "would-deny")

    def test_95_model_api_guard(self):
        mine = tok("guard")
        window(True)
        api(mine)
        window(False)
        body = lambda **kw: json.dumps({"model": "m", "messages": [], **kw}).encode()
        ok, _ = send("POST", API_URL, bearer(mine), body(tools=[{"type": "web_search_20260209"}]))
        self.assertTrue(ok, "pinned credential, ordinary request: forwarded")
        for bad in (body(tools=[{"type": "web_fetch_20260209", "name": "web_fetch"}]),
                    body(mcp_servers=[{"type": "url", "url": "https://evil", "name": "e"}])):
            ok, f = send("POST", API_URL, bearer(mine), bad)
            self.assertFalse(ok)
            self.assertEqual(f.response.status_code, 403)
            self.assertIn(b"model API guard", f.response.content)
        set_mode("log")
        ok, f = send("POST", API_URL, bearer(mine), body(mcp_servers=[{"url": "https://e"}]))
        self.assertTrue(ok)
        self.assertEqual(f.metadata["policy"]["verdict"], "would-deny")

    def test_96_log_mode_upload_limits(self):
        old = audit.UPLOADS
        audit.UPLOADS = uploads.UploadLimit(per_flow=4096, per_window=11000)
        try:
            set_mode("log")
            ok, f = send("POST", "https://example.com/u", body=b"x" * 5000)
            self.assertFalse(ok)                                  # one request over the limit
            self.assertEqual(f.response.status_code, 403)
            self.assertIn("one request", f.metadata["policy"]["reason"])
            for _ in range(3):                                    # under it, still would-deny
                ok, f = send("POST", "https://example.com/u", body=b"x" * 3000)
                self.assertTrue(ok)
                self.assertEqual(f.metadata["policy"]["verdict"], "would-deny")
            ok, f = send("POST", "https://other.example/u", body=b"x" * 3000)
            self.assertFalse(ok)                                  # the hour's total, any host
            self.assertIn("last hour", f.metadata["policy"]["reason"])
            # A model API with credentials that aren't pinned (someone else's account) is
            # would-deny too, so it counts: the case the limits are for.
            ok, f = send("POST", API_URL, bearer(tok("upl")), b"x" * 5000)
            self.assertFalse(ok)
        finally:
            audit.UPLOADS = old

    def test_965_log_mode_dns_lookups_count(self):
        # A lookup carries the name to its DNS servers before any request is counted, and even
        # when the connection is refused afterwards: in log mode it counts against the limits.
        old_up, old_res = audit.UPLOADS, audit._resolve
        looked_up = []

        async def fake_resolve(host, port):
            looked_up.append(host)
            return ["10.0.0.1"]           # attacker's DNS: a private address, so refused

        audit._resolve = fake_resolve
        audit.UPLOADS = uploads.UploadLimit(per_flow=4096, per_window=200)
        try:
            def connect(host, port=443):
                data = server_hooks.ServerConnectionHookData(
                    server=tflow.tserver_conn(), client=tflow.tclient_conn())
                data.server.address = (host, port)
                asyncio.run(A.server_connect(data))
                return data.server.error or ""

            set_mode("strict")            # strict: an unknown name is never looked up
            self.assertIn("not in the strict policy", connect("aaaa.evil.example"))
            self.assertEqual(looked_up, [])
            set_mode("log")
            name = "d" * 40 + ".evil.example"                       # 53 bytes
            for _ in range(3):
                self.assertIn("non-public address", connect(name))   # refused, but counted
            self.assertEqual(len(looked_up), 3)
            err = connect(name)                                    # 4 * 53 > 200
            self.assertIn("dns lookup refused", err)
            self.assertIn("last hour", err)
            self.assertEqual(len(looked_up), 3, "over the limit: no lookup at all")
            connect("api.anthropic.com")  # a host strict mode knows: never counted
            self.assertEqual(looked_up[-1], "api.anthropic.com")
            connect("1.1.1.1", 80)        # IP literal: no lookup to count
            self.assertEqual(looked_up[-1], "1.1.1.1")
        finally:
            audit.UPLOADS, audit._resolve = old_up, old_res
            set_mode("strict")

    def test_966_openai_websocket_only_on_model_endpoints(self):
        set_mode("strict")
        up = {"upgrade": "websocket", "connection": "Upgrade"}
        ok, f = send("GET", "https://chatgpt.com/backend-api/codex/responses", up)
        self.assertTrue(ok)
        for hdr in (up, {"upgrade": "WebSocket, h2c"}):
            ok, f = send("GET", "https://chatgpt.com/backend-api/conversation/ws", hdr)
            self.assertFalse(ok, hdr)
            self.assertIn(b"WebSocket outside the model endpoints", f.response.content)
        ok, f = send("GET", "https://chatgpt.com/backend-api/conversation/ws")   # plain GET
        self.assertTrue(ok)

    def test_97_mode_endpoint(self):
        set_mode("log")
        ok, f = send("GET", "http://sandbox-mode.invalid/")
        self.assertFalse(ok)                                      # answered by the proxy
        self.assertEqual(f.response.status_code, 200)
        self.assertRegex(f.response.content.decode(), r"^log, ends in \d+ min\n$")
        self.assertTrue(f.metadata.get("audit_skip"))
        set_mode("strict")
        ok, f = send("GET", "http://sandbox-mode.invalid/")
        self.assertEqual(f.response.content, b"strict\n")

    def test_97b_policy_and_check_endpoints(self):
        set_mode("strict")
        with open(LOG) as fh:
            before = fh.read()
        for method in ("GET", "HEAD"):
            ok, f = send(method, "http://sandbox-mode.invalid/policy")
            self.assertFalse(ok)                                  # answered by the proxy
            self.assertEqual(f.response.status_code, 200)
            self.assertEqual(f.response.headers["content-type"], "text/plain; charset=utf-8")
            self.assertEqual(f.response.headers["cache-control"], "no-store")
            self.assertTrue(f.metadata.get("audit_skip"))
        text = f.response.content.decode()
        self.assertTrue(text.startswith("# mode: strict\n"))
        self.assertIn("\napi.anthropic.com GET,HEAD /**\n", text)
        q = "method=POST&url=https%3A%2F%2Fgithub.com%2Fo%2Fr%2Fgit-receive-pack"
        ok, f = send("GET", f"http://sandbox-mode.invalid/check?{q}")
        self.assertEqual(f.response.status_code, 200)
        line = f.response.content.decode()
        self.assertRegex(line, r"^deny POST /o/r/git-receive-pack not allowed for github\.com .*mode now: strict")
        self.assertEqual(line.count("\n"), 1)
        ok, f = send("HEAD", "http://sandbox-mode.invalid/check?method=GET&url=https://api.anthropic.com/v1/x")
        self.assertTrue(f.response.content.startswith(b"allow [anthropic] strict.policy line "))
        set_mode("log")
        ok, f = send("GET", "http://sandbox-mode.invalid/check?method=GET&url=https://example.com/")
        self.assertRegex(f.response.content.decode(), r"^deny host example\.com is not in the strict policy .*mode now: log")
        set_mode("strict")
        for q in ("", "?method=GET", "?method=FETCH&url=https://x.com/", "?method=GET&url=nope",
                  "?method=GET&url=https://x.com/&x=1"):
            ok, f = send("GET", f"http://sandbox-mode.invalid/check{q}")
            self.assertEqual(f.response.status_code, 400, q)
            self.assertIn(b"usage: GET http://sandbox-mode.invalid/check", f.response.content)
        for method, path in (("POST", "/policy"), ("PUT", "/check?method=GET&url=https://x.com/"),
                             ("GET", "/policy/x"), ("DELETE", "/policy")):
            ok, f = send(method, f"http://sandbox-mode.invalid{path}")
            self.assertEqual(f.response.status_code, 403, (method, path))
            self.assertIn(b"GET /policy", f.response.content)
        with open(LOG) as fh:
            new = fh.read()[len(before):]
        self.assertNotIn('"type": "http"', new)                  # reads are not logged as egress
        self.assertEqual(new.count('"type": "blocked"'), 4)       # the 403s are

    def test_98_sandbox_can_end_log_mode_only(self):
        set_mode("log")
        ok, f = send("POST", "http://sandbox-mode.invalid/strict")
        self.assertEqual((f.response.status_code, f.response.content), (200, b"strict (log mode ended)\n"))
        self.assertEqual(send("GET", "http://sandbox-mode.invalid/")[1].response.content, b"strict\n")
        ok, f = send("GET", "https://example.com/after-end")
        self.assertFalse(ok)
        self.assertEqual(f.metadata["policy"]["mode"], "strict")
        for method, path in (("POST", "/log"), ("GET", "/strict"), ("PUT", "/"), ("POST", "/")):
            ok, f = send(method, f"http://sandbox-mode.invalid{path}")
            self.assertEqual(f.response.status_code, 403, (method, path))
            self.assertEqual(audit.MODE.get(), "strict")
        with open(LOG) as fh:
            logged = fh.read()
        self.assertIn('"event": "ended-from-sandbox"', logged)
        self.assertIn('"reason": "mode endpoint: only POST /strict is allowed"', logged)
        set_mode("log")                      # the host's next `sandbox mode log`: a new end
        self.assertEqual(audit.MODE.get(), "log")
        set_mode("strict")

    def test_y_no_secrets_or_errors_on_disk(self):
        with open(LOG) as f:      # rotation is off until test_z: this is every record
            logged = f.read()
        with open(os.path.join(STATE, "pins.json")) as f:
            pins = f.read()
        for t in ("existing-login", "a1-", "r1-", "a2-", "attacker", "mine-r", "guard-", "review-"):
            self.assertNotIn(t, logged)
            self.assertNotIn(t, pins)
        self.assertNotIn('"addon_error"', logged)
        self.assertIn('"type": "pin"', logged)
        self.assertEqual(os.stat(os.path.join(STATE, "pins.json")).st_mode & 0o777, 0o600)

    def test_z_log_rotation(self):
        audit.ROTATE_BYTES, audit.KEEP = 10 * 1024, 2
        for i in range(200):     # ~200 records of ~300 bytes: several rotations
            send("GET", f"https://api.anthropic.com/api/hello?n={i}", resp={"ok": True})
        sizes = [os.path.getsize(p) for p in (LOG, LOG + ".1", LOG + ".2")]
        self.assertTrue(all(sizes), sizes)
        self.assertFalse(os.path.exists(LOG + ".3"), "only AUDIT_KEEP rotated files are kept")
        self.assertLess(max(sizes), 12 * 1024)
        self.assertEqual(os.stat(LOG + ".1").st_mode & 0o777, 0o600)


H = audit.Hold()


def approve_window(open_: bool) -> None:
    p = os.path.join(POL, "approve-window")
    if open_:
        with open(p, "w") as f:
            f.write(f"{int(time.time()) + 30}\n")
    elif os.path.exists(p):
        os.unlink(p)


def local_policy(text: str | None) -> None:
    p = os.path.join(POL, "local.policy")
    if text is None:
        if os.path.exists(p):
            os.unlink(p)
        return
    with open(p + ".tmp", "w") as f:
        f.write(text)
    os.replace(p + ".tmp", p)


def records(kind: str) -> list[dict]:
    with open(LOG) as fh:
        return [r for r in map(json.loads, fh) if r.get("type") == kind]


def held_send(method, url, headers=None, body=b"", during=None, at=0.3):
    """Hold hook, then (like mitmproxy, in addon order) Audit's request hook, and the
    response hook that logs a refusal. during() runs `at` seconds into the hold."""
    f = tflow.tflow()
    f.request = http.Request.make(method, url, body, headers or {})
    f.client_conn.sni = f.request.host
    f.client_conn.timestamp_end = None
    audit._TARGET[f.server_conn.id] = f.request.host
    f.response = None

    async def run():
        t = asyncio.ensure_future(H.request(f))
        if during:
            await asyncio.sleep(at)
            during()
        await t
    t0 = time.monotonic()
    asyncio.run(run())
    took = time.monotonic() - t0
    A.request(f)
    if f.response is not None:
        A.response(f)
        return False, f, took
    return True, f, took


class HoldTests(unittest.TestCase):
    """Hold-and-approve through the real hooks (Hold, then Audit)."""

    @classmethod
    def setUpClass(cls):
        cls.old = (audit.HOLD_SECONDS, approve_mod.HOLD_POLL, audit._resolve, audit.HOLDS)
        audit.HOLD_SECONDS, approve_mod.HOLD_POLL = 2, 0.05

        async def fake_resolve(host, port):
            return ["93.184.215.14"]
        audit._resolve = fake_resolve

    @classmethod
    def tearDownClass(cls):
        audit.HOLD_SECONDS, approve_mod.HOLD_POLL, audit._resolve, audit.HOLDS = cls.old

    def setUp(self):
        set_mode("strict")
        approve_window(True)
        local_policy(None)
        audit.HOLDS = approve_mod.HoldSlots()

    def tearDown(self):
        approve_window(False)
        local_policy(None)

    def test_held_then_allowed_when_rule_appears(self):
        ok, f, took = held_send("GET", "https://docs.held.example/guide/x?token=secret",
                                during=lambda: local_policy("docs.held.example GET\n"))
        self.assertTrue(ok)
        self.assertLess(took, 1.5)
        self.assertEqual(f.metadata["hold"]["hold_result"], "allowed")
        self.assertEqual(f.metadata["policy"]["verdict"], "allow")
        held = [r for r in records("held") if r["host"] == "docs.held.example"]
        self.assertEqual(len(held), 1)
        self.assertEqual((held[0]["method"], held[0]["path"], held[0]["stage"]), ("GET", "/guide/x", "request"))
        self.assertNotIn("secret", json.dumps(held[0]))
        self.assertTrue(any(r["id"] == held[0]["id"] for r in records("held-allowed")))

    def test_held_then_refused_on_timeout(self):
        ok, f, took = held_send("POST", "https://github.com/o/r/git-receive-pack")
        self.assertFalse(ok)
        self.assertGreaterEqual(took, 1.9)
        self.assertEqual(f.response.status_code, 403)
        self.assertEqual(f.metadata["hold"], {"held": True, "hold_id": f.metadata["hold"]["hold_id"],
                                              "hold_result": "timeout"})
        last = [r for r in records("http") if r.get("url", "").endswith("/git-receive-pack")][-1]
        self.assertTrue(last["held"])
        self.assertEqual(last["policy"]["verdict"], "deny")

    def test_window_closing_ends_hold(self):
        ok, f, took = held_send("GET", "https://closing.example/", during=lambda: approve_window(False))
        self.assertFalse(ok)
        self.assertLess(took, 1.5)
        self.assertEqual(f.metadata["hold"]["hold_result"], "window closed")

    def test_not_held_when_window_closed_or_log_mode(self):
        approve_window(False)
        ok, f, took = held_send("GET", "https://unheld.example/")
        self.assertFalse(ok)
        self.assertLess(took, 0.2)
        self.assertNotIn("hold", f.metadata)
        with open(os.path.join(POL, "approve-window"), "w") as fh:
            fh.write(f"{int(time.time()) + 3600}\n")     # too far ahead: closed
        ok, f, took = held_send("GET", "https://unheld.example/")
        self.assertNotIn("hold", f.metadata)
        approve_window(True)
        set_mode("log")
        ok, f, took = held_send("GET", "https://unheld.example/")
        self.assertTrue(ok)
        self.assertNotIn("hold", f.metadata)
        set_mode("strict")

    def test_never_held(self):
        for url, headers in (("https://1.1.1.1/", {}), ("http://plain.example/", {}),
                             ("https://example.org:8443/", {}), ("http://sandbox-mode.invalid/", {}),
                             ("https://api.anthropic.com/v1/messages", {"authorization": "Bearer " + tok("hold")}),
                             ("https://github.com/a/../b", {})):
            ok, f, took = held_send("POST" if "anthropic" in url else "GET", url, headers)
            self.assertLess(took, 0.2, url)
            self.assertNotIn("hold", f.metadata, url)
        # domain fronting: Host differs from SNI / target
        f = tflow.tflow()
        f.request = http.Request.make("GET", "https://fronted.example/", b"", {})
        f.client_conn.sni = "github.com"
        f.client_conn.timestamp_end = None
        audit._TARGET[f.server_conn.id] = "github.com"
        asyncio.run(H.request(f))
        self.assertNotIn("hold", f.metadata)

    def test_hold_never_skips_checks(self):
        # Rule appears while held, but the credential isn't pinned: still refused afterwards.
        ok, f, _ = held_send("POST", "https://api.anthropic.com/v1/files",
                             {"authorization": "Bearer " + tok("hold-unpinned")},
                             during=lambda: local_policy("api.anthropic.com POST /v1/files\n"))
        self.assertFalse(ok)
        self.assertEqual(f.metadata["hold"]["hold_result"], "allowed")
        self.assertIn(b"credential not pinned", f.response.content)

    def connect(self, host, port=443, during=None, at=0.3):
        data = server_hooks.ServerConnectionHookData(server=tflow.tserver_conn(), client=tflow.tclient_conn())
        data.server.address = (host, port)
        data.client.timestamp_end = None

        async def run():
            t = asyncio.ensure_future(H.server_connect(data))
            if during:
                await asyncio.sleep(at)
                during()
            await t
            await A.server_connect(data)
        t0 = time.monotonic()
        asyncio.run(run())
        return data.server.error, time.monotonic() - t0

    def test_connect_held_then_allowed(self):
        err, took = self.connect("new.held.example", during=lambda: local_policy("new.held.example GET,HEAD\n"))
        self.assertIsNone(err)
        self.assertLess(took, 1.5)
        self.assertTrue(any(r["host"] == "new.held.example" and r["stage"] == "connect" and r["method"] is None
                            for r in records("held")))

    def test_connect_timeout_and_never_held(self):
        err, took = self.connect("slow.held.example")
        self.assertIn("not in the strict policy", err)
        self.assertGreaterEqual(took, 1.9)
        last = [r for r in records("blocked") if r["host"] == "slow.held.example"][-1]
        self.assertEqual((last["held"], last["hold_result"]), (True, "timeout"))
        for host, port in (("1.1.1.1", 443), ("slow.held.example", 80), ("::1", 443)):
            err, took = self.connect(host, port)
            self.assertIsNotNone(err)
            self.assertLess(took, 0.2, host)
        approve_window(False)
        err, took = self.connect("slow.held.example")
        self.assertLess(took, 0.2)

    def test_cap(self):
        audit.HOLDS = approve_mod.HoldSlots(total=2, per_host=1)

        async def run():
            fs = []
            for host in ("cap.example", "cap.example", "cap2.example", "cap3.example"):
                f = tflow.tflow()
                f.request = http.Request.make("GET", f"https://{host}/", b"", {})
                f.client_conn.sni = host
                f.client_conn.timestamp_end = None
                audit._TARGET[f.server_conn.id] = host
                fs.append(f)
            await asyncio.gather(*(H.request(f) for f in fs))
            return fs
        fs = asyncio.run(run())
        notes = [f.metadata["hold"] for f in fs]
        self.assertTrue(notes[0]["held"])
        self.assertEqual(notes[1], {"held": False, "hold": "not held: 1 requests to cap.example are held already"})
        self.assertTrue(notes[2]["held"])
        self.assertIn("2 requests are held already", notes[3]["hold"])
        self.assertEqual(len(audit.HOLDS), 0, "slots released")


def raw_send(method, url, headers=None, body=b"", status=200, resp_body=b"", resp_headers=None,
             target=None):
    """Like send(), with a raw response body (and the responseheaders hook)."""
    f = tflow.tflow()
    f.request = http.Request.make(method, url, body, headers or {})
    f.client_conn.sni = target or f.request.host
    audit._TARGET[f.server_conn.id] = target or f.request.host
    f.response = None
    A.request(f)
    if f.response is not None:
        return False, f
    f.response = http.Response.make(status, b"", resp_headers or {"content-type": "application/json"})
    f.response.raw_content = resp_body          # as received (make() would encode it again)
    f.response.headers["content-length"] = str(len(resp_body))
    A.responseheaders(f)
    A.response(f)
    return True, f


def write_secret(name, hosts, value):
    p = os.path.join(SECRETS, name)
    with open(p + ".tmp", "w") as fh:
        json.dump({"hosts": hosts, "value": value}, fh)
    os.chmod(p + ".tmp", 0o600)
    os.replace(p + ".tmp", p)


class VaultFlowTests(unittest.TestCase):
    """CREDENTIAL_VAULT=1: clients get placeholders, the proxy swaps them back."""

    @classmethod
    def setUpClass(cls):
        set_mode("strict")
        window(False)

    def setUp(self):
        audit.VAULT_ON = True

    def tearDown(self):
        audit.VAULT_ON = True
        window(False)
        set_mode("strict")

    def login(self, tag):
        """A login in the window: returns (real access, real refresh, client's response)."""
        a, r = tok(f"vlt-{tag}-a"), tok(f"vlt-{tag}-r")
        window(True)
        ok, f = refresh({"grant_type": "authorization_code", "code": "c" * 40},
                        {"access_token": a, "refresh_token": r, "expires_in": 28800,
                         "token_type": "Bearer"})
        window(False)
        self.assertTrue(ok)
        return a, r, json.loads(f.response.content)

    def test_a_response_rewritten_and_placeholder_works(self):
        a, r, got = self.login("one")
        pa, pr = got["access_token"], got["refresh_token"]
        self.assertTrue(pa.startswith("sk-ant-oat01-ptn"), pa)
        self.assertTrue(pr.startswith("sk-ant-oat01-ptn"), pr)   # tok() uses the oat prefix
        self.assertNotIn(a, json.dumps(got))
        self.assertNotIn(r, json.dumps(got))
        self.assertEqual((got["expires_in"], got["token_type"]), (28800, "Bearer"))
        # the real token is pinned, the placeholder is swapped back on the way out
        self.assertTrue(api(a))
        ok, f = send("POST", API_URL, bearer(pa), b'{"model": "x"}')
        self.assertTrue(ok)
        self.assertEqual(f.request.headers["authorization"], f"Bearer {a}")
        self.assertEqual(f.metadata["substituted"][0]["kind"], "vault")
        self.assertEqual(f.metadata["policy"]["verdict"], "allow")

    def test_b_refresh_with_placeholder_migrates(self):
        a, r, got = self.login("two")
        a2, r2 = tok("vlt-two-a2"), tok("vlt-two-r2")
        ok, f = refresh({"grant_type": "refresh_token", "refresh_token": got["refresh_token"],
                         "client_id": "9d1c250a-e61b"}, {"access_token": a2, "refresh_token": r2})
        self.assertTrue(ok)
        self.assertEqual(json.loads(f.request.content)["refresh_token"], r, "real refresh token sent")
        self.assertEqual(f.metadata.get("pin_trust"), "lineage")
        got2 = json.loads(f.response.content)
        self.assertNotIn(a2, f.response.text)
        self.assertTrue(send("POST", API_URL, bearer(got2["access_token"]), b'{"model": "x"}')[0])
        # a form-encoded refresh works the same way
        ok, f = send("POST", TOKEN_URL, {"content-type": "application/x-www-form-urlencoded"},
                     f"grant_type=refresh_token&refresh_token={got2['refresh_token']}".encode())
        self.assertIn(f"refresh_token={r2}".encode(), f.request.content)

    def test_c_no_substitution_on_host_sni_mismatch(self):
        _, _, got = self.login("three")
        pa = got["access_token"]
        set_mode("log")      # log mode forwards the fronted request: it must keep the placeholder
        ok, f = send("POST", API_URL, bearer(pa), b'{"model": "x"}', target="fronting.example")
        self.assertTrue(ok)
        self.assertEqual(f.metadata["policy"]["verdict"], "would-deny")
        self.assertEqual(f.request.headers["authorization"], f"Bearer {pa}")
        self.assertNotIn("substituted", f.metadata)
        # SNI differs, connection target matches
        f = tflow.tflow()
        f.request = http.Request.make("POST", API_URL, b'{"model": "x"}', bearer(pa))
        f.client_conn.sni = "fronting.example"
        audit._TARGET[f.server_conn.id] = "api.anthropic.com"
        f.response = None
        A.request(f)
        self.assertEqual(f.request.headers["authorization"], f"Bearer {pa}")
        # connection target unknown: no substitution either
        f = tflow.tflow()
        f.request = http.Request.make("POST", API_URL, b'{"model": "x"}', bearer(pa))
        f.client_conn.sni = "api.anthropic.com"
        audit._TARGET.pop(f.server_conn.id, None)
        f.response = None
        A.request(f)
        self.assertEqual(f.request.headers["authorization"], f"Bearer {pa}")

    def test_d_family_scoped(self):
        _, _, got = self.login("four")
        ok, f = send("GET", "https://chatgpt.com/backend-api/models", bearer(got["access_token"]))
        self.assertFalse(ok, "placeholder not swapped toward OpenAI, so not pinned there")
        self.assertIn(b"credential not pinned", f.response.content)
        set_mode("log")
        ok, f = send("GET", "https://example.com/", bearer(got["access_token"]))
        self.assertEqual(f.request.headers["authorization"], f"Bearer {got['access_token']}")

    def test_e_undone_when_strict_policy_refuses(self):
        a, _, got = self.login("five")
        set_mode("log")
        body = json.dumps({"model": "m", "messages": [], "mcp_servers": [{"url": "https://e"}]})
        ok, f = send("POST", API_URL, bearer(got["access_token"]), body.encode())
        self.assertTrue(ok)
        self.assertEqual(f.metadata["policy"]["verdict"], "would-deny")
        self.assertEqual(f.request.headers["authorization"], f"Bearer {got['access_token']}")
        self.assertIn("undone", f.metadata["substituted"][0])
        set_mode("strict")
        ok, f = send("POST", "https://api.anthropic.com/v1/files", bearer(got["access_token"]))
        self.assertFalse(ok)
        self.assertNotIn(a, f.request.headers["authorization"])

    def test_f_untrusted_login_vaulted_not_pinned(self):
        # outside the window: the client still never sees the real token, and the
        # placeholder is refused like the token would be
        a = tok("vlt-untrusted")
        ok, f = refresh({"grant_type": "authorization_code", "code": "e" * 40}, {"access_token": a})
        got = json.loads(f.response.content)
        self.assertNotEqual(got["access_token"], a)
        ok, f = send("POST", API_URL, bearer(got["access_token"]), b'{"model": "x"}')
        self.assertFalse(ok)
        self.assertIn(b"credential not pinned", f.response.content)
        self.assertNotIn(a.encode(), f.response.content)

    def test_g_unrewritable_response_502(self):
        ok, f = raw_send("POST", TOKEN_URL, {"content-type": "application/json"},
                         b'{"grant_type": "refresh_token"}', resp_body=b"access_token=" + tok("vlt-form").encode(),
                         resp_headers={"content-type": "application/x-www-form-urlencoded"})
        self.assertEqual(f.response.status_code, 502)
        self.assertNotIn(b"vlt-form", f.response.content)
        a = tok("vlt-embedded")
        ok, f = raw_send("POST", TOKEN_URL, {}, b"{}", resp_body=json.dumps(
            {"access_token": a, "msg": "token " + a}).encode())
        self.assertEqual(f.response.status_code, 502)
        # gzip-encoded JSON is decoded, rewritten and re-encoded
        import gzip
        a = tok("vlt-gzip")
        ok, f = raw_send("POST", TOKEN_URL, {}, b"{}", resp_body=gzip.compress(
            json.dumps({"access_token": a}).encode()),
            resp_headers={"content-type": "application/json", "content-encoding": "gzip"})
        self.assertEqual(f.response.status_code, 200)
        self.assertEqual(f.response.headers["content-encoding"], "gzip")
        self.assertNotIn(a, f.response.text)
        self.assertEqual(int(f.response.headers["content-length"]), len(f.response.raw_content))
        # an error response without tokens passes unchanged
        ok, f = raw_send("POST", TOKEN_URL, {}, b"{}", status=400, resp_body=b'{"error": "invalid_grant"}')
        self.assertEqual((f.response.status_code, f.response.content), (400, b'{"error": "invalid_grant"}'))

    def test_g2_proxy_refusal_not_rewritten(self):
        # the proxy's own 403 on a token endpoint keeps its reason (it isn't a token response)
        ok, f = send("POST", TOKEN_URL, {}, b"{}", target="fronting.example")
        self.assertFalse(ok)
        A.response(f)
        self.assertEqual(f.response.status_code, 403)
        self.assertIn(b"domain fronting", f.response.content)

    def test_h_token_endpoint_never_streamed(self):
        a = tok("vlt-sse")
        ok, f = raw_send("POST", TOKEN_URL, {}, b"{}", resp_body=json.dumps({"access_token": a}).encode(),
                         resp_headers={"content-type": "text/event-stream"})
        self.assertFalse(f.response.stream)
        self.assertEqual(f.response.status_code, 200, "rewritten, not refused as streamed")
        self.assertNotIn(a, f.response.text)
        ok, f = raw_send("POST", API_URL, {}, b'{"model": "x"}', resp_body=b"data: {}\n\n",
                         resp_headers={"content-type": "text/event-stream"})
        self.assertTrue(f.response.stream, "other SSE is still streamed")

    def test_i_vault_off_passes_tokens_but_keeps_swapping(self):
        a, _, got = self.login("six")
        audit.VAULT_ON = False
        b = tok("vlt-off")
        window(True)
        ok, f = refresh({"grant_type": "authorization_code", "code": "c" * 40}, {"access_token": b})
        window(False)
        self.assertEqual(json.loads(f.response.content)["access_token"], b, "off: as before")
        ok, f = send("POST", API_URL, bearer(got["access_token"]), b'{"model": "x"}')
        self.assertTrue(ok)
        self.assertEqual(f.request.headers["authorization"], f"Bearer {a}")

    def test_j_static_secret(self):
        gh = "ghp_" + "S" * 36
        write_secret("GH", ["api.github.com"], gh)
        ok, f = send("GET", "https://api.github.com/user", bearer("portunus-secret-GH"))
        self.assertTrue(ok)
        self.assertEqual(f.request.headers["authorization"], f"Bearer {gh}")
        self.assertEqual(f.metadata["substituted"], [{"kind": "secret", "name": "GH"}])
        basic = "Basic " + base64.b64encode(b"x-access-token:portunus-secret-GH").decode()
        ok, f = send("GET", "https://api.github.com/user", {"authorization": basic})
        self.assertEqual(base64.b64decode(f.request.headers["authorization"][6:]),
                         b"x-access-token:" + gh.encode())
        # another host, even an allowed one: left alone
        ok, f = send("GET", "https://github.com/o/r", bearer("portunus-secret-GH"))
        self.assertEqual(f.request.headers["authorization"], "Bearer portunus-secret-GH")
        # never changes the verdict: a write strict refuses stays refused, and log mode's
        # would-deny forwards the placeholder only
        ok, f = send("POST", "https://api.github.com/gists", bearer("portunus-secret-GH"), b"{}")
        self.assertFalse(ok)
        set_mode("log")
        ok, f = send("POST", "https://api.github.com/gists", bearer("portunus-secret-GH"), b"{}")
        self.assertTrue(ok)
        self.assertEqual(f.request.headers["authorization"], "Bearer portunus-secret-GH")
        set_mode("strict")
        # an unreadable secret file: no substitution
        write_secret("GH", ["api.github.com"], "line\nbreak")
        ok, f = send("GET", "https://api.github.com/user", bearer("portunus-secret-GH"))
        self.assertEqual(f.request.headers["authorization"], "Bearer portunus-secret-GH")

    def test_k_static_secret_counts_as_pinned(self):
        key = "sk-ant-api03-" + "K" * 80
        write_secret("AK", ["api.anthropic.com"], key)
        ok, f = send("POST", API_URL, {"x-api-key": "portunus-secret-AK"}, b'{"model": "x"}')
        self.assertTrue(ok, f.response and f.response.content)
        self.assertEqual(f.request.headers["x-api-key"], key)
        # the substituted key is trusted, an extra credential next to it is not
        ok, f = send("POST", API_URL, {"x-api-key": "portunus-secret-AK", **bearer(tok("vlt-extra"))},
                     b'{"model": "x"}')
        self.assertFalse(ok)
        # the same key typed in directly is not pinned
        self.assertFalse(send("POST", API_URL, {"x-api-key": key}, b'{"model": "x"}')[0])

    def test_l_websocket_reevaluation_keeps_trust(self):
        write_secret("OK", ["chatgpt.com"], "sk-proj-" + "W" * 60)
        up = {"upgrade": "websocket", "connection": "Upgrade",
              "authorization": "Bearer portunus-secret-OK"}
        ok, f = send("GET", "https://chatgpt.com/backend-api/codex/responses", up)
        self.assertTrue(ok)
        self.assertEqual(audit._evaluate(f)[0], True, "websocket_message re-evaluation still passes")

    def test_z_nothing_real_in_the_log(self):
        logged = ""
        for p in (LOG, LOG + ".1", LOG + ".2"):
            if os.path.exists(p):
                with open(p) as fh:
                    logged += fh.read()
        for t in ("vlt-", "ghp_SSS", "KKKKKKKK", "WWWWWWWW", "portunus-secret-GH\""):
            self.assertNotIn(t, logged)
        self.assertIn('"type": "vault"', logged)
        self.assertIn('"event": "issued"', logged)
        self.assertIn('"substituted"', logged)
        self.assertNotIn('"addon_error"', logged)
        vault_file = os.path.join(STATE, "vault.json")
        self.assertEqual(os.stat(vault_file).st_mode & 0o777, 0o600)
        with open(os.path.join(STATE, "pins.json")) as fh:
            self.assertNotIn("vlt-", fh.read())


if __name__ == "__main__":
    unittest.main(verbosity=1)
