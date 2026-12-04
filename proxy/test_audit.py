"""Integration tests for audit.py's credential-pinning and hold-and-approve glue, driving the
real hooks.

Needs mitmproxy, so it runs in the proxy container (`sandbox selftest` runs it):
  docker compose exec -T proxy python3 -I -B /addon/test_audit.py
Uses temporary policy/state/log dirs; never touches /state or the real audit log.
"""
import asyncio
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
# AUDIT_REDACT=0 must have no effect: header redaction has no off switch (test_y checks).
os.environ.update(AUDIT_LOG=LOG, POLICY_DIR=POL, PIN_STATE_DIR=STATE, AUDIT_BODIES="0",
                  AUDIT_REDACT="0")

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


if __name__ == "__main__":
    unittest.main(verbosity=1)
