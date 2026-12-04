"""Unit tests for policy.py, redact.py, pins.py, apiguard.py, uploads.py, approve.py and
(imported from test_vault.py) vault.py. Run: python3 test_policy.py  (or `sandbox policy-test-suite`)."""
import contextlib
import io
import os
import sys
import tempfile
import time
import unittest
import json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import policy as P  # noqa: E402
import redact as R  # noqa: E402
import pins as N  # noqa: E402
import apiguard as G  # noqa: E402
import uploads as U  # noqa: E402
import approve as A  # noqa: E402
from test_vault import *  # noqa: E402,F401,F403  (vault.py tests run with these)

SAMPLE = """
[github]
github.com        GET,HEAD
github.com        POST  /*/*/git-upload-pack
*.githubusercontent.com  GET
[npm]
registry.npmjs.org  GET,HEAD
registry.npmjs.org  POST  /-/npm/v1/security/advisories/bulk
[api]
api.anthropic.com  *
[off-group] off
evil.example.com   *
"""


class ParseTests(unittest.TestCase):
    def setUp(self):
        self.rules, self.errors, self.groups = P.parse(SAMPLE)
        self.p = P.Policy(self.rules, self.groups)

    def test_parses_cleanly(self):
        self.assertEqual(self.errors, [])
        self.assertEqual(self.groups, {"github": True, "npm": True, "api": True, "off-group": False})
        self.assertEqual(len(self.rules), 6)

    def test_errors_reported(self):
        _, errors, _ = P.parse("[ok]\nbad\nexample.com FETCH\n1.2.3.4 GET\nx.com GET nopath\n[bad header\n")
        self.assertEqual(len(errors), 5, errors)

    def test_ip_literal_rejected(self):
        _, errors, _ = P.parse("10.0.0.1 GET\n")
        self.assertTrue(errors)


class MatchTests(unittest.TestCase):
    def setUp(self):
        rules, _, groups = P.parse(SAMPLE)
        self.p = P.Policy(rules, groups)

    def ok(self, host, method, path):
        return self.p.check(host, method, path)[0]

    def test_git_fetch_allowed_push_denied(self):
        self.assertTrue(self.ok("github.com", "GET", "/o/r/info/refs?service=git-upload-pack"))
        self.assertTrue(self.ok("github.com", "POST", "/o/r/git-upload-pack"))
        self.assertTrue(self.ok("github.com", "POST", "/o/r.git/git-upload-pack"))
        self.assertFalse(self.ok("github.com", "POST", "/o/r/git-receive-pack"))
        self.assertFalse(self.ok("github.com", "POST", "/o/r/x/git-upload-pack"))  # * = one segment
        self.assertFalse(self.ok("github.com", "PUT", "/o/r"))

    def test_exact_host_excludes_subdomains(self):
        self.assertFalse(self.ok("gist.github.com", "GET", "/"))
        self.assertFalse(self.ok("uploads.github.com", "GET", "/"))
        self.assertFalse(self.ok("notgithub.com", "GET", "/"))

    def test_wildcard_host_subdomains_only(self):
        self.assertTrue(self.ok("raw.githubusercontent.com", "GET", "/a/b"))
        self.assertFalse(self.ok("githubusercontent.com", "GET", "/"))
        self.assertFalse(self.ok("evilgithubusercontent.com", "GET", "/"))
        self.assertFalse(self.ok("raw.githubusercontent.com", "HEAD", "/"))

    def test_npm(self):
        self.assertTrue(self.ok("registry.npmjs.org", "GET", "/@types%2fnode"))
        self.assertTrue(self.ok("registry.npmjs.org", "POST", "/-/npm/v1/security/advisories/bulk"))
        self.assertFalse(self.ok("registry.npmjs.org", "PUT", "/mypkg"))
        self.assertFalse(self.ok("registry.npmjs.org", "POST", "/-/v1/login"))

    def test_any_method(self):
        self.assertTrue(self.ok("api.anthropic.com", "POST", "/v1/messages"))
        self.assertTrue(self.ok("api.anthropic.com", "DELETE", "/x"))

    def test_disabled_group(self):
        self.assertFalse(self.p.host_known("evil.example.com"))

    def test_host_normalization(self):
        self.assertTrue(self.ok("GitHub.com.", "get", "/"))

    def test_path_tricks(self):
        self.assertFalse(self.ok("github.com", "POST", "/o/r/../x/git-upload-pack"))
        # The denial reason is logged: it must not carry the query (may hold credentials).
        reason = self.p.check("github.com", "GET", "/a/../b?token=SECRETVALUE")[1]
        self.assertIn("suspicious path", reason)
        self.assertNotIn("SECRET", reason)
        self.assertFalse(self.ok("github.com", "POST", "/o/r/%2e%2e/git-upload-pack"))
        self.assertFalse(self.ok("github.com", "POST", "/o/r/git-receive-pack?x=/git-upload-pack"))
        self.assertTrue(self.ok("github.com", "POST", "/o/r/git%2Dupload-pack"))  # decoded match

    def test_deny_reason_is_helpful(self):
        ok, reason = self.p.check("github.com", "POST", "/o/r/git-receive-pack")
        self.assertFalse(ok)
        self.assertIn("git-upload-pack", reason)
        self.assertIn("not in the strict policy", self.p.check("example.com", "GET", "/")[1])


class TemporaryRuleTests(unittest.TestCase):
    NOW = 1_800_000_000

    def policy(self, text):
        rules, errors, groups = P.parse(text, "local.policy", now=self.NOW)
        self.assertEqual(errors, [])
        return P.Policy(rules, groups)

    def test_matches_until_expiry_then_not(self):
        p = self.policy(f"[local]\nstatic.rust-lang.org GET,HEAD /dist/** until={self.NOW + 1800}\n")
        ok, reason = p.check("static.rust-lang.org", "GET", "/dist/x.tar.xz", now=self.NOW + 60)
        self.assertTrue(ok)
        self.assertIn("temporary: 29 min left", reason)
        self.assertTrue(p.host_known("static.rust-lang.org", now=self.NOW + 1799))
        # Scope still applies while it is in force.
        self.assertFalse(p.check("static.rust-lang.org", "POST", "/dist/x", now=self.NOW)[0])
        self.assertFalse(p.check("static.rust-lang.org", "GET", "/other", now=self.NOW)[0])
        # Expired: unknown host at connect time, denied with a reason that says why.
        self.assertFalse(p.host_known("static.rust-lang.org", now=self.NOW + 1800))
        ok, reason = p.check("static.rust-lang.org", "GET", "/dist/x", now=self.NOW + 1800)
        self.assertFalse(ok)
        self.assertIn("not in the strict policy (its temporary rule expired)", reason)

    def test_token_position_and_default_globs(self):
        p = self.policy(f"a.example.com GET until={self.NOW + 60}\n"
                        f"b.example.com GET until={self.NOW + 60} /x/**\n")
        self.assertTrue(p.check("a.example.com", "GET", "/anything", now=self.NOW)[0])
        self.assertTrue(p.check("b.example.com", "GET", "/x/y", now=self.NOW)[0])
        self.assertFalse(p.check("b.example.com", "GET", "/y", now=self.NOW)[0])

    def test_permanent_rule_survives_expiry_of_temporary_one(self):
        p = self.policy(f"x.example.com GET\nx.example.com POST /api until={self.NOW + 60}\n")
        later = self.NOW + 61
        self.assertTrue(p.check("x.example.com", "GET", "/", now=later)[0])
        self.assertFalse(p.check("x.example.com", "POST", "/api", now=later)[0])

    def test_invalid_until_is_an_error(self):
        for bad in ("until=", "until=soon", "until=-5", f"until={self.NOW + 7 * 86400 + 1}",
                    f"until={self.NOW + 60} until={self.NOW + 60}", "until=1.5"):
            _, errors, _ = P.parse(f"x.example.com GET {bad}\n", now=self.NOW)
            self.assertTrue(errors, bad)

    def test_expired_rule_is_not_an_error(self):
        # A file must stay valid after its temporary rules expire (else the whole file
        # would fall back to its last good version).
        _, errors, _ = P.parse(f"x.example.com GET until={self.NOW - 1}\n", now=self.NOW)
        self.assertEqual(errors, [])

    def test_temporary_listing(self):
        p = self.policy(f"x.example.com GET,HEAD /a/** until={self.NOW + 600}\n"
                        f"y.example.com GET until={self.NOW - 1}\nz.example.com GET\n")
        got = [(r.host, left) for r, left in p.temporary(now=self.NOW)]
        self.assertEqual(got, [("x.example.com", 600)])

    def test_cli_temporary(self):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "local.policy")
            now = int(time.time())
            with open(f, "w") as fh:
                fh.write(f"[local]\nx.example.com GET /a/** until={now + 600}\n"
                         f"y.example.com GET until={now - 5}\n")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(P._cli(["--temporary", f]), 0)
            lines = out.getvalue().splitlines()
            self.assertEqual(len(lines), 1, lines)
            rule, left = lines[0].split("\t")
            self.assertEqual(rule, "x.example.com GET /a/**")
            self.assertTrue(590 <= int(left) <= 600, left)


def _write_atomic(path: str, data: bytes) -> None:
    """Like `sandbox mode`: tmp file + rename, so the inode changes."""
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def _write_in_place(path: str, data: bytes) -> None:
    with open(path, "wb") as f:
        f.write(data)
    os.utime(path, ns=(time.time_ns(), time.time_ns()))


class ModeFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "mode")
        # These tests are about the mode file; log mode's end is LogEndTests'.
        _write_atomic(os.path.join(self.tmp.name, "mode-until"), b"never\n")
        self.m = P.ModeFile(self.path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_missing_is_strict(self):
        self.assertEqual(self.m.get(), "strict")
        self.assertIn("not found", self.m.reason)
        self.assertEqual(P.read_mode(self.path)[0], "strict")

    def test_values(self):
        # Only the canonical spelling (plus the trailing newline `sandbox mode` writes) is log.
        for value, expect in ((b"log\n", "log"), (b"log", "log"), (b"LOG\n", "strict"),
                              (b"  log  ", "strict"), (b"log\n\n", "strict"), (b"log\r\n", "strict"),
                              (b"\tlog", "strict"), (b"strict\n", "strict"), (b"Strict", "strict"), (b"garbage", "strict"), (b"", "strict"),
                              (b"lo g", "strict"), (b"log\nlog", "strict"), (b"\xef\xbb\xbflog", "strict")):
            _write_atomic(self.path, value)
            self.assertEqual(self.m.get(), expect, value)
            self.assertEqual(P.read_mode(self.path)[0], expect, value)
            if expect == "log":
                self.assertIsNone(self.m.reason)

    def test_invalid_utf8_is_strict_then_recovers(self):
        _write_atomic(self.path, b"log")
        self.assertEqual(self.m.get(), "log")
        _write_atomic(self.path, b"\xff\xfelog")
        self.assertEqual(self.m.get(), "strict")  # previously: old "log" stuck
        self.assertIn("UTF-8", self.m.reason)
        self.assertEqual(self.m.get(), "strict")  # stays strict while broken
        # Fixed in place with identical size; recovery must not depend on the fingerprint.
        _write_in_place(self.path, b"log\n")
        self.assertEqual(self.m.get(), "log")

    def test_unreadable_is_strict(self):
        if os.geteuid() == 0:
            self.skipTest("root can read anything")
        _write_atomic(self.path, b"log")
        self.assertEqual(self.m.get(), "log")
        _write_atomic(self.path, b"log")
        os.chmod(self.path, 0)
        self.assertEqual(self.m.get(), "strict")
        os.chmod(self.path, 0o644)  # chmod alone (ctime) is enough to recover
        self.assertEqual(self.m.get(), "log")

    def test_transitions(self):
        _write_atomic(self.path, b"strict")
        self.assertEqual(self.m.get(), "strict")
        _write_atomic(self.path, b"log")
        self.assertEqual(self.m.get(), "log")
        os.remove(self.path)
        self.assertEqual(self.m.get(), "strict")
        _write_atomic(self.path, b"log")
        self.assertEqual(self.m.get(), "log")

    def test_cli(self):
        import contextlib
        import io
        _write_atomic(self.path, b"weird\tvalue\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(P._cli(["--mode", self.path]), 0)
        mode, reason = out.getvalue().rstrip("\n").split("\t", 1)
        self.assertEqual(mode, "strict")
        self.assertIn("unrecognized", reason)
        self.assertNotIn("\n", reason)
        _write_atomic(self.path, b"log\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            P._cli(["--mode", self.path])
        self.assertEqual(out.getvalue(), "log\tno end\n")


class LogEndTests(unittest.TestCase):
    """policy/mode-until: log mode holds only until then; anything wrong with it -> strict."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "mode")
        self.until = os.path.join(self.tmp.name, "mode-until")
        _write_atomic(self.path, b"log\n")
        self.m = P.ModeFile(self.path)
        self.now = 1_800_000_000

    def tearDown(self):
        self.tmp.cleanup()

    def check(self, until: bytes | None, expect: str, now: float | None = None):
        if until is None:
            if os.path.exists(self.until):
                os.remove(self.until)
        else:
            _write_atomic(self.until, until)
        now = self.now if now is None else now
        self.assertEqual(self.m.get(now), expect, until)
        self.assertEqual(P.read_mode(self.path, now)[0], expect, until)

    def test_values(self):
        n = self.now
        for until, expect in ((None, "strict"), (b"", "strict"), (b"never\n", "log"), (b"never", "log"),
                              (b"Never", "strict"), (f"{n + 60}\n".encode(), "log"),
                              (f"{n + 60}".encode(), "log"), (f" {n + 60}".encode(), "strict"),
                              (f"{n + 60}\n\n".encode(), "strict"), (f"{n + 60}.5".encode(), "strict"),
                              (f"-{n}".encode(), "strict"), (f"{n}".encode(), "strict"),
                              (f"{n - 1}".encode(), "strict"), (b"\xff1", "strict"),
                              (f"{n + P.UNTIL_MAX}".encode(), "log"),
                              (f"{n + P.UNTIL_MAX + 1}".encode(), "strict"),
                              (b"9" * 13, "strict")):
            self.check(until, expect)

    def test_ends_without_a_file_change(self):
        self.check(f"{self.now + 60}".encode(), "log")
        self.assertEqual(self.m.get(self.now + 59), "log")
        self.assertEqual(self.m.get(self.now + 60), "strict")
        self.assertIn("ended", self.m.reason)

    def test_strict_mode_ignores_it(self):
        _write_atomic(self.path, b"strict\n")
        self.check(b"never", "strict")

    def test_unreadable_end_is_strict_then_recovers(self):
        if os.geteuid() == 0:
            self.skipTest("root can read anything")
        self.check(b"never", "log")
        os.chmod(self.until, 0)
        self.assertEqual(self.m.get(self.now), "strict")
        os.chmod(self.until, 0o644)
        self.assertEqual(self.m.get(self.now), "log")

    def test_cli(self):
        import contextlib
        import io
        _write_atomic(self.until, f"{int(time.time()) + 1800}".encode())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            P._cli(["--mode", self.path])
        self.assertRegex(out.getvalue(), r"^log\tends in (29|30) min\n$")


class PolicyFileTests(unittest.TestCase):
    def test_policy_file_keeps_last_good(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "strict.policy")
            seen = []
            pf = P.PolicyFile(path, on_error=seen.append)
            self.assertFalse(pf.get().host_known("github.com"))  # missing -> empty (deny all)
            _write_atomic(path, b"github.com GET\n")
            self.assertTrue(pf.get().host_known("github.com"))
            _write_atomic(path, b"github.com GET\nbroken line here BAD\n")
            self.assertTrue(pf.get().host_known("github.com"))  # kept last good
            self.assertTrue(pf.errors)
            self.assertEqual(len(seen), 2)

    def test_decode_error_keeps_last_good_and_reports(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "strict.policy")
            seen = []
            pf = P.PolicyFile(path, on_error=seen.append)
            _write_atomic(path, b"github.com GET\n")
            self.assertTrue(pf.get().host_known("github.com"))
            _write_atomic(path, b"example.com GET # \xff\n")
            p = pf.get()  # must not raise
            self.assertTrue(p.host_known("github.com"))
            self.assertFalse(p.host_known("example.com"))
            self.assertEqual(len(seen), 1)
            self.assertIn("UTF-8", seen[0][0])
            pf.get()
            self.assertEqual(len(seen), 1)  # reported once per file version
            _write_atomic(path, b"example.com GET\n")
            self.assertTrue(pf.get().host_known("example.com"))
            self.assertEqual(pf.errors, [])

    def test_decode_error_before_any_good_policy_denies_all(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "strict.policy")
            _write_atomic(path, b"\xffgithub.com GET\n")
            self.assertFalse(P.PolicyFile(path).get().host_known("github.com"))

    def test_local_file_optional_and_merged(self):
        with tempfile.TemporaryDirectory() as d:
            strict, local = os.path.join(d, "strict.policy"), os.path.join(d, "local.policy")
            _write_atomic(strict, b"[github]\ngithub.com GET\n")
            seen = []
            ps = P.PolicySet([P.PolicyFile(strict, source="strict.policy"),
                              P.PolicyFile(local, on_error=seen.append, optional=True,
                                           source="local.policy")])
            self.assertTrue(ps.get().host_known("github.com"))
            self.assertFalse(ps.get().host_known("corp.example.com"))
            self.assertEqual(seen, [])                        # missing local: not an error
            _write_atomic(local, b"[company]\n*.example.com GET\n[github] off\n")
            p = ps.get()
            ok, why = p.check("corp.example.com", "GET", "/")
            self.assertTrue(ok)
            self.assertIn("local.policy", why)
            self.assertTrue(p.check("github.com", "GET", "/")[0])   # "off" doesn't cross files
            _write_atomic(local, b"broken\n")
            p = ps.get()
            self.assertTrue(p.host_known("corp.example.com"))      # local keeps its last good
            self.assertTrue(p.host_known("github.com"))
            self.assertEqual(len(seen), 1)
            os.unlink(local)
            self.assertFalse(ps.get().host_known("corp.example.com"))  # removed: rules gone

    def test_cli_multiple_files(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = os.path.join(d, "strict.policy"), os.path.join(d, "local.policy")
            _write_atomic(a, b"[x]\ngithub.com GET\n")
            _write_atomic(b, b"[y]\nexample.com GET\n")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(P._cli(["--check", a, b]), 0)
                self.assertEqual(P._cli(["--test", a, b, "GET", "https://example.com/"]), 0)
            self.assertIn("2 enabled rules", out.getvalue())
            self.assertIn("ALLOW [y] local.policy line 2", out.getvalue())

    def test_on_error_exception_does_not_break(self):
        def boom(_):
            raise RuntimeError("x")
        with tempfile.TemporaryDirectory() as d:
            pf = P.PolicyFile(os.path.join(d, "missing"), on_error=boom)
            self.assertEqual(pf.get().rules, [])


class RedactTests(unittest.TestCase):
    def test_keys(self):
        for k in ("access_token", "Refresh_Token", "ID_TOKEN", "token", "client_secret", "code",
                  "code_verifier", "password", "api_key", "API-KEY", "apikey", "key", "secret",
                  "session", "assertion", "github_token", "x-api-key", "client_assertion",
                  "jwt", "sig", "Signature", "X-Amz-Signature", "X-Amz-Credential",
                  "X-Amz-Security-Token", "X-Goog-Signature", "credential", "raw_key"):
            self.assertTrue(R.is_sensitive(k), k)
        for k in ("grant_type", "state", "client_id", "max_tokens", "keys", "codes", "name",
                  "redirect_uri", "scope", "X-Amz-Date", "X-Amz-Expires", "response-content-disposition"):
            self.assertFalse(R.is_sensitive(k), k)

    def test_query(self):
        q, keys = R.redact_query("grant_type=authorization_code&code=abc123&state=xyz&Code_Verifier=vv")
        self.assertEqual(q, "grant_type=authorization_code&code=<redacted len=6>&state=xyz"
                            "&Code_Verifier=<redacted len=2>")
        self.assertEqual(keys, ["grant_type", "code", "state", "Code_Verifier"])
        self.assertEqual(R.redact_query("token")[0], "token")  # no value, nothing to hide
        self.assertEqual(R.redact_query("a%5Fb=1&api%5Fkey=s3cr3t")[0], "a%5Fb=1&api%5Fkey=<redacted len=6>")

    def test_url(self):
        url = "https://h.example/cb?code=abc&state=s#frag"
        self.assertEqual(R.redact_url(url, keep_query=False), ("https://h.example/cb", ["code", "state"]))
        self.assertEqual(R.redact_url(url, keep_query=True),
                         ("https://h.example/cb?code=<redacted len=3>&state=s#frag", ["code", "state"]))
        self.assertEqual(R.redact_url("https://h/p", keep_query=False), ("https://h/p", []))
        # Fragment-only URLs (OAuth implicit flow): dropped, or redacted when kept.
        frag = "https://h/cb#access_token=SECRETVALUE&state=s"
        self.assertEqual(R.redact_url(frag, keep_query=False), ("https://h/cb", []))
        self.assertEqual(R.redact_url(frag, keep_query=True),
                         ("https://h/cb#access_token=<redacted len=11>&state=s", []))
        self.assertNotIn("SECRET", R.redact_url("https://h/a?x=1#token=SECRETVALUE", True)[0])

    def test_json_nested(self):
        body = {"access_token": "AAA", "expires_in": 3600, "user": {"Password": "pw", "name": "n"},
                "items": [{"key": "k1"}, {"keys": ["x"]}], "session": {"id": 1}, "token": None,
                "redirect": "https://x/cb?code=zz&state=1"}
        out = json.loads(R.redact_body_text(json.dumps(body), "application/json; charset=utf-8"))
        self.assertEqual(out["access_token"], "<redacted len=3>")
        self.assertEqual(out["expires_in"], 3600)
        self.assertEqual(out["user"], {"Password": "<redacted len=2>", "name": "n"})
        self.assertEqual(out["items"], [{"key": "<redacted len=2>"}, {"keys": ["x"]}])
        self.assertTrue(out["session"].startswith("<redacted len="))
        self.assertIsNone(out["token"])
        self.assertEqual(out["redirect"], "https://x/cb?code=<redacted len=2>&state=1")

    def test_raw_key_body(self):
        # pins.token_values pins raw_key; the body log must never show it.
        key = "sk-ant-api03-" + "k" * 30
        out = R.redact_body_text(json.dumps({"raw_key": key, "id": "x"}), "application/json")
        self.assertNotIn(key, out)
        self.assertEqual(N.token_values(json.dumps({"raw_key": key}).encode()), [key])

    def test_form(self):
        out = R.redact_body_text("grant_type=refresh_token&refresh_token=r1&client_id=c",
                                 "application/x-www-form-urlencoded")
        self.assertEqual(out, "grant_type=refresh_token&refresh_token=<redacted len=2>&client_id=c")

    def test_truncated_json_and_text(self):
        out = R.redact_body_text('{"id_token":"eyJ.a.b","refresh_token":"tru', "application/json")
        self.assertNotIn("eyJ", out)
        self.assertNotIn("tru", out.replace("<redacted", ""))
        sse = 'data: {"type":"x","api_key": "sk-123", "n": 1}\n\n'
        self.assertNotIn("sk-123", R.redact_body_text(sse, "text/event-stream"))
        self.assertNotIn("hunter2", R.redact_text("login password=hunter2 ok"))
        self.assertNotIn("1234", R.redact_text('{"code": 1234}'))
        self.assertEqual(R.redact_text("nothing=here&state=1"), "nothing=here&state=1")
        self.assertEqual(R.redact_text(r'{"secret":"a\"bc","n":1}'), '{"secret":"<redacted len=5>","n":1}')


class RenderAndCheckUrlTests(unittest.TestCase):
    """GET http://sandbox-mode.invalid/policy and /check (audit.py) are these two."""
    NOW = 1_800_000_000
    STRICT = ("# shipped notes\n[github]\ngithub.com GET,HEAD   # trailing note\n"
              "github.com POST /*/*/git-upload-pack\n[off-group] off\nevil.example.com *\n")
    LOCAL = (f"# secret-project notes\n[company]\ncorp.example.com * /api/**\n"
             f"[tmp]\nfiles.example.org GET until={NOW + 23 * 60}\n"
             f"gone.example.org GET until={NOW - 1}\n")

    def setUp(self):
        a, ea, ga = P.parse(self.STRICT, "strict.policy", now=self.NOW - 3600)
        b, eb, gb = P.parse(self.LOCAL, "local.policy", now=self.NOW - 3600)
        self.assertEqual(ea + eb, [])
        self.p = P.Policy(a + b, {**ga, **gb})

    def test_render(self):
        out = self.p.render(self.NOW, mode="log, ends in 5 min")
        lines = out.splitlines()
        self.assertEqual(lines[0], "# mode: log, ends in 5 min")
        self.assertIn("https on port 443", lines[1])
        self.assertIn("private addresses are always refused", lines[1])
        self.assertIn("model-API-guard", lines[1])
        body = [x for x in lines if x and not x.startswith("# ")]
        self.assertEqual(body, [
            "[github]", "github.com GET,HEAD /**", "github.com POST /*/*/git-upload-pack",
            "[company]", "corp.example.com * /api/**",
            "[tmp]", "files.example.org GET /**  # temporary: 23 min left",
        ])
        self.assertIn("# from strict.policy", lines)
        self.assertIn("# from local.policy", lines)
        self.assertLess(lines.index("# from strict.policy"), lines.index("[github]"))
        self.assertLess(lines.index("[github]"), lines.index("# from local.policy"))
        self.assertLess(lines.index("# from local.policy"), lines.index("[company]"))
        for hidden in ("evil.example.com", "off-group", "gone.example.org", "notes", "trailing"):
            self.assertNotIn(hidden, out)       # group off, expired, file comments
        self.assertTrue(out.endswith("\n"))
        # Every rule line parses back to the same rules (file syntax).
        rules, errors, _ = P.parse(out)
        self.assertEqual(errors, [])
        self.assertEqual(len(rules), 4)
        # No mode given: no mode line. After expiry the temporary rule goes too.
        later = self.p.render(self.NOW + 23 * 60)
        self.assertNotIn("# mode:", later)
        self.assertNotIn("files.example.org", later)
        self.assertNotIn("[tmp]", later)

    def test_render_empty_and_bounded(self):
        self.assertIn("denies everything", P.Policy().render(self.NOW))
        many = "".join(f"h{i}.example.com GET /{'x' * 40}\n" for i in range(10000))
        rules, _, groups = P.parse(many, "local.policy")
        out = P.Policy(rules, groups).render(self.NOW)
        self.assertLessEqual(len(out), P.RENDER_MAX + 100)
        self.assertIn("truncated", out.splitlines()[-1])

    def check(self, method, url):
        return self.p.check_url(method, url, self.NOW)

    def test_check_url(self):
        ok, why = self.check("GET", "https://github.com/o/r")
        self.assertTrue(ok)
        self.assertIn("[github] strict.policy line 3", why)
        self.assertEqual(self.check("get", "https://GitHub.com./")[0], True)   # normalized
        self.assertTrue(self.check("POST", "https://github.com/o/r/git-upload-pack")[0])
        self.assertTrue(self.check("GET", "https://files.example.org/x")[0])
        self.assertIn("temporary: 23 min left", self.check("GET", "https://files.example.org/x")[1])
        cases = {
            ("GET", "https://unknown.example.net/"): "not in the strict policy",
            ("GET", "https://gone.example.org/"): "temporary rule expired",
            ("GET", "https://evil.example.com/"): "not in the strict policy",       # group off
            ("POST", "https://github.com/o/r/git-receive-pack"): "not allowed for github.com",
            ("DELETE", "https://github.com/o/r"): "not allowed for github.com",     # method
            ("GET", "https://corp.example.com/other"): "not allowed",                # path glob
            ("GET", "https://corp.example.com/api/../admin"): "suspicious path",
            ("GET", "http://github.com/"): "only https on port 443",
            ("GET", "https://github.com:8443/"): "only https on port 443",
            ("GET", "ftp://github.com/"): "only https on port 443",
            ("GET", "https://140.82.112.3/"): "IP literal",
            ("GET", "https://[2606:4700::1]/"): "IP literal",
        }
        for (m, u), want in cases.items():
            ok, why = self.check(m, u)
            self.assertIs(ok, False, (m, u, why))
            self.assertIn(want, why, (m, u))
        self.assertTrue(self.check("GET", "https://corp.example.com/api/v1/x?q=1")[0])
        ok, why = self.check("POST", "https://github.com/a%0d%0aX-Injected:%201")
        self.assertIs(ok, False)
        self.assertTrue(why.isprintable(), why)               # one line, whatever the path
        self.assertTrue(self.check("GET", "https://github.com:443/")[0])

    def test_check_url_bad_input(self):
        for m, u in (("FETCH", "https://github.com/"), ("", "https://github.com/"),
                     ("GET", ""), ("GET", "github.com/x"), ("GET", "https:///x"),
                     ("GET", "https://[::1/"), ("GET", "https://github.com:99999/"),
                     ("GET", "https://github.com:x/"), ("GET", "https://github.com/a b"),
                     ("GET", "https://github.com/\x00"), ("GET", "https://gíthub.com/"),
                     ("GET", "https://github.com/" + "a" * P.CHECK_URL_MAX)):
            ok, why = self.check(m, u)
            self.assertIsNone(ok, (m, u))
            self.assertTrue(why)

    def test_parse_check_query(self):
        self.assertEqual(P.parse_check_query("method=POST&url=https%3A%2F%2Fgithub.com%2Fa%3Fb%3D1"),
                         ("POST", "https://github.com/a?b=1"))
        self.assertEqual(P.parse_check_query("url=https://x.com/&method=GET"), ("GET", "https://x.com/"))
        for q in ("", "url=https://x.com/", "method=GET", "method=GET&url=a&x=1",
                  "method=GET&method=POST", "method=GET&url=a&url=b", "method=GET&&url=a",
                  "garbage", "method=GET&url=" + "a" * (4 * P.CHECK_URL_MAX)):
            self.assertIsNone(P.parse_check_query(q), q)

    def test_cli_test_uses_check_url(self):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "strict.policy")
            _write_atomic(f, self.STRICT.encode())
            self.assertIn("IP literal", _run_cli(["--test", f, "GET", "https://1.2.3.4/"]))
            self.assertIn("only https", _run_cli(["--test", f, "GET", "http://github.com/"]))
            self.assertIn("ERROR", _run_cli(["--test", f, "GET", "nope"]))
            self.assertTrue(_run_cli(["--test", f, "GET", "https://github.com/"]).startswith("ALLOW"))


class ShippedPolicyTests(unittest.TestCase):
    """The committed policy file parses and behaves as documented."""

    @classmethod
    def setUpClass(cls):
        here = os.path.dirname(os.path.abspath(__file__))
        candidates = [os.environ.get("POLICY_FILE", ""), "/policy/strict.policy",
                      os.path.join(here, "..", "policy", "strict.policy")]
        path = cls.path = next(p for p in candidates if p and os.path.exists(p))
        with open(path) as f:
            rules, cls.errors, groups = P.parse(f.read())
        cls.p = P.Policy(rules, groups)

    def test_no_errors(self):
        self.assertEqual(self.errors, [])

    def test_go_group_off(self):
        self.assertIs(self.p.groups.get("go"), False)

    def test_connectors_group_off(self):
        self.assertIs(self.p.groups.get("connectors"), False)
        self.assertFalse(self.p.host_known("mcp-proxy.anthropic.com"))

    def test_dockerhub_group_off(self):
        self.assertIs(self.p.groups.get("dockerhub"), False)
        self.assertFalse(self.p.check("registry-1.docker.io", "GET", "/v2/")[0])

    def test_dockerhub_rules_when_enabled(self):
        # docs/security.md: enable by copying the group's rules into local.policy. Pull-only either way.
        with open(self.path) as f:
            text = f.read().replace("[dockerhub] off", "[dockerhub]")
        rules, errors, groups = P.parse(text)
        self.assertEqual(errors, [])
        p = P.Policy(rules, groups)
        blob = "/registry-v2/docker/registry/v2/blobs/sha256/06/0629/data"
        for case in [("registry-1.docker.io", "HEAD", "/v2/library/alpine/manifests/3.22"),
                     ("registry-1.docker.io", "GET", "/v2/library/alpine/blobs/sha256:0629"),
                     ("auth.docker.io", "GET", "/token"),
                     ("production.cloudfront.docker.com", "GET", blob),
                     ("production.cloudflare.docker.com", "GET", blob)]:
            self.assertTrue(p.check(*case)[0], case)
        for case in [("registry-1.docker.io", "POST", "/v2/me/x/blobs/uploads/"),
                     ("registry-1.docker.io", "PATCH", "/v2/me/x/blobs/uploads/u1"),
                     ("registry-1.docker.io", "PUT", "/v2/me/x/manifests/latest"),
                     ("auth.docker.io", "POST", "/token"),
                     ("production.cloudfront.docker.com", "GET", "/other"),
                     ("ghcr.io", "GET", "/v2/")]:
            self.assertFalse(p.check(*case)[0], case)

    def test_expected(self):
        allow = [
            # every write Claude Code made in a logged-in session (strict mode)
            ("api.anthropic.com", "POST", "/v1/messages"),
            ("api.anthropic.com", "POST", "/v1/messages/count_tokens"),
            ("api.anthropic.com", "POST", "/api/event_logging/v2/batch"),
            ("api.anthropic.com", "POST", "/api/eval/sdk-AbC123"),
            ("api.anthropic.com", "POST", "/v1/privacy-consents/check"),
            ("api.anthropic.com", "POST", "/api/artifacts/mcp"),
            ("api.anthropic.com", "GET", "/api/oauth/profile"),
            ("api.anthropic.com", "GET", "/api/claude_cli/bootstrap"),
            ("platform.claude.com", "POST", "/v1/oauth/token"),
            ("platform.claude.com", "GET", "/v1/oauth/hello"),
            ("claude.ai", "GET", "/"),
            ("chatgpt.com", "POST", "/backend-api/codex/responses"),
            ("chatgpt.com", "POST", "/backend-api/codex/responses/compact"),
            ("chatgpt.com", "GET", "/backend-api/codex/models"),
            ("chatgpt.com", "GET", "/backend-api/wham/usage"),
            ("api.openai.com", "POST", "/v1/responses"),
            ("api.openai.com", "POST", "/v1/responses/compact"),
            ("api.openai.com", "GET", "/v1/models"),
            ("github.com", "POST", "/octocat/Hello-World.git/git-upload-pack"),
            ("registry.npmjs.org", "POST", "/-/npm/v1/security/advisories/bulk"),
            ("files.pythonhosted.org", "GET", "/packages/x.whl"),
            ("index.crates.io", "GET", "/config.json"),
            ("developer.mozilla.org", "GET", "/en-US/"),
            ("nodejs.org", "GET", "/en/docs"),
            ("api.anthropic.com", "PATCH", "/api/organizations/o1/model_selector_state/cc"),
            ("conda.anaconda.org", "GET", "/conda-forge/noarch/repodata.json"),
            ("repo1.maven.org", "GET", "/maven2/org/x/1.0/x-1.0.jar"),
            ("repo.maven.apache.org", "HEAD", "/maven2/"),
            ("download.eclipse.org", "GET", "/jdtls/snapshots/latest.txt"),
            ("releases.hashicorp.com", "GET", "/terraform-provider-aws/5.0.0/x.zip"),
            ("registry.opentofu.org", "GET", "/v1/providers/hashicorp/aws/versions"),
            ("ftp.postgresql.org", "GET", "/pub/source/v17.0/postgresql-17.0.tar.gz"),
        ]
        deny = [
            ("github.com", "POST", "/octocat/Hello-World.git/git-receive-pack"),
            ("api.github.com", "POST", "/gists"),
            ("api.github.com", "POST", "/graphql"),
            ("uploads.github.com", "POST", "/repos/o/r/releases/1/assets"),
            ("gist.github.com", "GET", "/"),
            ("registry.npmjs.org", "PUT", "/mypkg"),
            ("upload.pypi.org", "POST", "/legacy/"),
            ("pypi.org", "POST", "/"),
            ("crates.io", "PUT", "/api/v1/crates/new"),
            ("chatgpt.com", "POST", "/other"),
            # OpenAI: writes only on the model endpoints (the rest acts outside this proxy)
            ("chatgpt.com", "POST", "/backend-api/conversation"),
            ("chatgpt.com", "POST", "/backend-api/wham/tasks"),
            ("chatgpt.com", "POST", "/backend-api/wham/environments"),
            ("chatgpt.com", "POST", "/backend-api/share/create"),
            ("chatgpt.com", "POST", "/backend-api/gizmos/snorlax/upsert"),
            ("chatgpt.com", "POST", "/backend-api/codex/responses/x/y"),
            # Codex 0.173: web search ("open" fetches any URL), ChatGPT apps / MCP, telemetry
            ("chatgpt.com", "POST", "/backend-api/codex/alpha/search"),
            ("chatgpt.com", "POST", "/backend-api/ps/mcp"),
            ("chatgpt.com", "POST", "/backend-api/ps/apps/batch"),
            ("chatgpt.com", "POST", "/backend-api/codex/analytics-events/events"),
            ("chatgpt.com", "PUT", "/backend-api/codex/responses"),
            ("api.openai.com", "POST", "/v1/files"),
            ("api.openai.com", "POST", "/v1/chat/completions"),
            ("api.openai.com", "POST", "/v1/assistants"),
            ("api.openai.com", "POST", "/v1/containers"),
            ("api.openai.com", "DELETE", "/v1/files/f1"),
            # Anthropic hosts: writes only on the known paths
            ("api.anthropic.com", "POST", "/v1/files"),
            ("api.anthropic.com", "DELETE", "/v1/files/f1"),
            ("api.anthropic.com", "PUT", "/v1/messages"),
            ("api.anthropic.com", "POST", "/v1/messages/batches"),
            ("api.anthropic.com", "POST", "/api/oauth/claude_cli/create_api_key"),
            ("platform.claude.com", "POST", "/v1/organizations/invites"),
            ("claude.ai", "POST", "/api/organizations/o/chat_conversations/c/share"),
            ("sso.claude.com", "POST", "/"),
            # claude.ai connectors reach Slack/Drive/mail from Anthropic's side ([connectors] off)
            ("mcp-proxy.anthropic.com", "POST", "/v1/mcp/mcpsrv_x"),
            ("storage.googleapis.com", "GET", "/bucket/x"),
            ("example.com", "GET", "/"),
            ("ghcr.io", "GET", "/"),
            ("api.anthropic.com", "PATCH", "/api/organizations/o1/members/m1"),
            ("api.anthropic.com", "PATCH", "/api/organizations/o1/model_selector_state"),
            ("repo1.maven.org", "PUT", "/maven2/org/x/1.0/x-1.0.jar"),
            ("conda.anaconda.org", "POST", "/me/upload"),
            ("releases.hashicorp.com", "POST", "/"),
            ("deb.debian.org", "GET", "/debian/dists/stable/Release"),
            ("telemetry.vercel.com", "POST", "/api/v1/events"),
            ("http-intake.logs.us5.datadoghq.com", "POST", "/api/v2/logs"),
            # Go module mirror fetches attacker-chosen origins ([go] is off by default)
            ("proxy.golang.org", "GET", "/evil.com/data/@v/list"),
            ("sum.golang.org", "GET", "/lookup/evil.com/x@v1.0.0"),
            ("pkg.go.dev", "GET", "/evil.com/data"),
            # Docker Hub: anyone can own a namespace and read its pull reports ([dockerhub] off)
            ("registry-1.docker.io", "GET", "/v2/library/alpine/manifests/3.22"),
            ("production.cloudfront.docker.com", "GET", "/registry-v2/docker/registry/v2/blobs/x"),
        ]
        for case in allow:
            self.assertTrue(self.p.check(*case)[0], case)
        for case in deny:
            self.assertFalse(self.p.check(*case)[0], case)


MINE = "sk-ant-oat01-" + "m" * 40
THEIRS = "sk-ant-oat01-" + "t" * 40
REFRESH = "sk-ant-ort01-" + "r" * 40


@contextlib.contextmanager
def _stdin(stream):
    old = sys.stdin
    sys.stdin = stream
    try:
        yield
    finally:
        sys.stdin = old


class FindPinnedTests(unittest.TestCase):
    """N.find_pinned: plain copies of pinned credentials in text (git-push's check)."""

    TOK = "sk-ant-oat01-" + "Ab3_x-9" * 8
    JWT = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlX2hlcmVfMTIzNDU2"

    def test_finds_in_any_surrounding(self):
        hashes = {N.digest(self.TOK), N.digest(self.JWT)}
        for text in (self.TOK, f'"{self.TOK}"', f"key={self.TOK}", f"Authorization: Bearer {self.TOK}\n",
                     f"+  token: '{self.TOK}',", f"x{{{self.TOK}}}"):
            self.assertEqual(N.find_pinned(text, hashes), [N.digest(self.TOK)], text)
        self.assertEqual(N.find_pinned(f"jwt={self.JWT};", hashes), [N.digest(self.JWT)])

    def test_not_found(self):
        hashes = {N.digest(self.TOK)}
        for text in ("", self.TOK[:-1], self.TOK + "Z", self.TOK.upper(), "unrelated " * 50):
            self.assertEqual(N.find_pinned(text, hashes), [], text)

    def test_cli(self):
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "N.json")
            with open(path, "w") as f:
                json.dump({"version": 1, "pins": {N.digest(self.TOK): {}}}, f)
            out = io.StringIO()
            stdin = io.TextIOWrapper(io.BytesIO(f"a\n+{self.TOK}\n".encode()))
            with contextlib.redirect_stdout(out), _stdin(stdin):
                self.assertEqual(N.find_pinned_cli(path), 0)
            self.assertEqual(out.getvalue(), N.digest(self.TOK)[:12] + "\n")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(N.find_pinned_cli(os.path.join(d, "missing.json")), 2)


def _run_cli(argv):
    import io
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        P._cli(argv)
    return out.getvalue()


class EndedFromSandboxTests(unittest.TestCase):
    """state/mode-ended: the sandbox can end log mode (POST /strict), never start it."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.path, self.until = os.path.join(d, "mode"), os.path.join(d, "mode-until")
        self.ended = os.path.join(d, "state", "mode-ended")
        os.mkdir(os.path.dirname(self.ended))
        self.now = 1_800_000_000
        _write_atomic(self.path, b"log\n")
        _write_atomic(self.until, f"{self.now + 600}\n".encode())
        self.m = P.ModeFile(self.path, self.ended)

    def tearDown(self):
        self.tmp.cleanup()

    def mode(self):
        a = self.m.get(self.now)
        self.assertEqual(P.read_mode(self.path, self.now, self.ended)[0], a)
        return a

    def test_end_log_then_new_log_session(self):
        self.assertEqual(self.mode(), "log")
        self.assertEqual(self.m.end_log(self.now), (True, None))
        self.assertEqual(self.mode(), "strict")
        self.assertEqual(self.m.reason, P.ENDED_REASON)
        with open(self.ended) as f:
            self.assertEqual(f.read(), f"{self.now + 600}\n")
        self.assertEqual(os.stat(self.ended).st_mode & 0o777, 0o600)
        self.assertEqual(P.ModeFile(self.path, self.ended).get(self.now), "strict")  # restart
        _write_atomic(self.until, f"{self.now + 1200}\n".encode())   # sandbox mode log again
        self.assertEqual(self.mode(), "log")

    def test_never_ends_and_strict_stays_strict(self):
        _write_atomic(self.until, b"never\n")
        self.m.end_log(self.now)
        self.assertEqual(self.mode(), "strict")
        _write_atomic(self.path, b"strict\n")
        self.assertEqual(self.m.end_log(self.now), (False, None))
        self.assertEqual(self.mode(), "strict")

    def test_marker_only_subtracts(self):
        for content in (b"", b"garbage", b"\xff\xfe", f"{self.now + 600}\n".encode()):
            _write_atomic(self.path, b"strict\n")
            _write_atomic(self.ended, content)
            self.assertEqual(self.mode(), "strict", content)
        _write_atomic(self.path, b"log\n")
        for content in (b"", b"garbage", b"\xff\xfe", b"never\n"):
            _write_atomic(self.ended, content)
            self.assertEqual(self.mode(), "log", content)   # doesn't match: no effect

    def test_unwritable_marker_held_in_memory(self):
        m = P.ModeFile(self.path, os.path.join(self.tmp.name, "missing-dir", "mode-ended"))
        changed, err = m.end_log(self.now)
        self.assertTrue(changed)
        self.assertIsNotNone(err)
        self.assertEqual(m.get(self.now), "strict")
        _write_atomic(self.until, f"{self.now + 1200}\n".encode())
        self.assertEqual(m.get(self.now), "log")

    def test_cli(self):
        self.m.end_log(self.now)
        _write_atomic(self.until, f"{int(time.time()) + 600}\n".encode())
        self.m.end_log()
        out = _run_cli(["--mode", self.path, self.ended])
        self.assertEqual(out, f"strict\t{P.ENDED_REASON}\n")
        self.assertTrue(_run_cli(["--mode", self.path]).startswith("log\t"))


class UploadLimitTests(unittest.TestCase):
    """uploads.UploadLimit: log mode's limits on data sent where strict mode wouldn't allow."""

    def test_per_request(self):
        u = U.UploadLimit(per_flow=100, per_window=1000)
        self.assertEqual(u.allow(None, 100, now=0), (True, None))
        ok, why = u.allow(None, 101, now=0)
        self.assertFalse(ok)
        self.assertIn("one request", why)

    def test_per_connection_adds_up(self):
        u = U.UploadLimit(per_flow=100, per_window=1000)
        for _ in range(5):
            self.assertTrue(u.allow("c1", 20, now=0)[0])
        ok, why = u.allow("c1", 1, now=0)
        self.assertFalse(ok)
        self.assertIn("one connection", why)
        self.assertTrue(u.allow("c2", 20, now=0)[0])   # another connection: its own count
        u.end("c1")
        self.assertTrue(u.allow("c1", 20, now=0)[0])   # ended: counted afresh

    def test_window_across_requests_and_hosts(self):
        u = U.UploadLimit(per_flow=100, per_window=250, window=3600)
        for t in (0, 1, 2):
            self.assertTrue(u.allow(None, 80, now=t)[0])
        ok, why = u.allow(None, 80, now=3)
        self.assertFalse(ok)
        self.assertIn("last hour", why)
        self.assertTrue(u.allow(None, 10, now=4)[0])     # what still fits
        self.assertTrue(u.allow(None, 80, now=3600.5)[0])  # the first one aged out

    def test_budget_survives_restart_and_expires(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "uploads.sqlite3")
            first = U.UploadLimit(100, 100, state_path=path)
            self.assertTrue(first.allow("a", 70, now=10.4)[0])
            first._db.close()
            second = U.UploadLimit(100, 100, state_path=path)
            self.assertFalse(second.allow("b", 31, now=11)[0])
            self.assertTrue(second.allow("b", 30, now=11)[0])
            self.assertFalse(second.allow(None, 1, now=3610.3)[0])
            self.assertTrue(second.allow(None, 100, now=3611)[0])
            second._db.close()

    def test_window_refusal_reports_total(self):
        u = U.UploadLimit(per_flow=2 * 1048576, per_window=3 * 1048576)
        self.assertTrue(u.allow(None, 2 * 1048576, now=0)[0])
        ok, why = u.allow(None, 1572864, now=1)
        self.assertFalse(ok)
        self.assertIn("3.5 MiB sent in the last hour", why)
        self.assertIn("limit 3.0 MiB, LOG_UPLOAD_HOUR_MB", why)

    def test_file_budget_uses_wal(self):
        with tempfile.TemporaryDirectory() as d:
            u = U.UploadLimit(100, 100, state_path=os.path.join(d, "uploads.sqlite3"))
            self.assertTrue(u.allow(None, 1, now=0)[0])
            self.assertEqual(u._db.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal")
            self.assertEqual(u._db.execute("PRAGMA synchronous").fetchone()[0], 1)  # NORMAL
            u._db.close()

    def test_locked_budget_refuses_upload(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "uploads.sqlite3")
            u = U.UploadLimit(100, 100, state_path=path)
            self.assertTrue(u.allow(None, 1, now=0)[0])          # set up, WAL on
            other = sqlite3.connect(path, isolation_level=None)
            try:
                other.execute("BEGIN IMMEDIATE")
                t0 = time.monotonic()
                ok, reason = u.allow(None, 1, now=1)
                self.assertFalse(ok)
                self.assertIn("cannot record", reason)
                self.assertLess(time.monotonic() - t0, 0.9)      # short busy timeout
                fresh = U.UploadLimit(100, 100, state_path=path)  # a fresh process too
                self.assertFalse(fresh.allow(None, 1, now=1)[0])
                if fresh._db is not None:
                    fresh._db.close()
                other.execute("ROLLBACK")
            finally:
                other.close()
            self.assertTrue(u.allow(None, 1, now=2)[0])          # lock gone: works again
            u._db.close()

    def test_unusable_budget_refuses_upload(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "uploads.sqlite3")
            with open(path, "wb") as f:
                f.write(b"invalid database")
            ok, reason = U.UploadLimit(100, 100, state_path=path).allow(None, 1)
            self.assertFalse(ok)
            self.assertIn("cannot record", reason)

    def test_refused_is_not_counted(self):
        u = U.UploadLimit(per_flow=100, per_window=150)
        self.assertFalse(u.allow(None, 120, now=0)[0])
        self.assertTrue(u.allow(None, 100, now=0)[0])

    def test_env(self):
        old = dict(os.environ)
        try:
            for kb, mb, want in (("", "", (1024 * 1024, 16 * 1048576)), ("10", "2", (10240, 2 * 1048576)),
                                 ("0", "0", (0, 0)), ("-5", "x", (1024 * 1024, 16 * 1048576)),
                                 ("1e9", " 3", (1024 * 1024, 16 * 1048576)), ("١", "", (1024 * 1024, 16 * 1048576))):
                os.environ["LOG_UPLOAD_MAX_KB"], os.environ["LOG_UPLOAD_HOUR_MB"] = kb, mb
                u = U.UploadLimit.from_env()
                self.assertEqual((u.per_flow, u.per_window), want, (kb, mb))
        finally:
            os.environ.clear()
            os.environ.update(old)
        u = U.UploadLimit(0, 0)
        self.assertTrue(u.allow(None, 0, now=0)[0])
        self.assertFalse(u.allow(None, 1, now=0)[0])


class PinTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.path = os.path.join(self.d, "pins.json")
        self.errors = []
        self.store = N.PinStore(self.path, on_error=self.errors.append)

    def test_hosts(self):
        for h in ("api.anthropic.com", "mcp-proxy.anthropic.com", "platform.claude.com",
                  "claude.ai", "api.openai.com", "chatgpt.com", "auth.openai.com"):
            self.assertTrue(N.is_pinned_host(h), h)
        for h in ("github.com", "notanthropic.com", "anthropic.com.evil.io", "registry.npmjs.org"):
            self.assertFalse(N.is_pinned_host(h), h)

    def test_header_credentials(self):
        got = N.header_credentials([
            ("Authorization", "Bearer " + MINE), ("x-api-key", "k1"), ("anthropic-version", "2023"),
            ("Cookie", "sessionKey=sk-ant-sid01-abc; theme=dark; __cf_bm=xyz"),
            ("X-Custom", "token is sk-proj-" + "p" * 24), ("user-agent", "claude-cli")])
        self.assertEqual(got, [MINE, "k1", "sk-ant-sid01-abc", "sk-proj-" + "p" * 24])
        self.assertEqual(N.header_credentials([("authorization", "Basic dXNlcjpwYXNz")]),
                         ["Basic dXNlcjpwYXNz"])
        self.assertEqual(N.header_credentials([("content-type", "application/json")]), [])

    def test_request_credentials(self):
        body = json.dumps({"grant_type": "refresh_token", "refresh_token": REFRESH,
                           "client_id": "9d1c250a-e61b-44d9-88ed-5944d1962f5e"}).encode()
        self.assertEqual(N.request_credentials("", body), [REFRESH])
        # duplicate keys: both values seen (the server may use either)
        dup = ('{"refresh_token": "%s", "refresh_token": "%s"}' % (REFRESH, THEIRS)).encode()
        self.assertEqual(N.request_credentials("", dup), [REFRESH, THEIRS])
        nested = json.dumps({"a": [{"subject_token": THEIRS}]}).encode()
        self.assertEqual(N.request_credentials("", nested), [THEIRS])
        form = ("grant_type=refresh_token&refresh_token=" + THEIRS).encode()
        self.assertEqual(N.request_credentials("", form), [THEIRS])
        self.assertEqual(N.request_credentials("refresh_token=" + THEIRS, b""), [THEIRS])
        # short values are not credentials (Codex: requested_token=openai-api-key)
        self.assertEqual(N.request_credentials("", b'{"requested_token": "openai-api-key"}'), [])
        self.assertIsNone(N.request_credentials("", b"\xff\xfe"))

    def test_token_values(self):
        resp = json.dumps({"token_type": "Bearer", "access_token": MINE, "refresh_token": REFRESH,
                           "expires_in": 28800, "account": {"access_token": THEIRS}}).encode()
        self.assertEqual(N.token_values(resp), [MINE, REFRESH])   # top level only
        self.assertEqual(N.token_values(json.dumps({"raw_key": "sk-ant-api03-" + "k" * 30}).encode()),
                         ["sk-ant-api03-" + "k" * 30])
        self.assertEqual(N.token_values(b"not json"), [])

    def test_token_endpoints(self):
        self.assertTrue(N.is_token_endpoint("platform.claude.com", "POST", "/v1/oauth/token"))
        self.assertTrue(N.is_token_endpoint("auth.openai.com", "post", "/oauth/token?x=1"))
        self.assertFalse(N.is_token_endpoint("platform.claude.com", "GET", "/v1/oauth/token"))
        self.assertFalse(N.is_token_endpoint("api.anthropic.com", "POST", "/v1/files"))

    def test_store_persists_hashes_only(self):
        self.assertFalse(self.store.has(MINE))
        self.assertTrue(self.store.add(MINE, "window", "api.anthropic.com"))
        self.assertFalse(self.store.add(MINE, "window", "api.anthropic.com"))
        self.assertTrue(self.store.has(MINE))
        self.assertFalse(self.store.has(THEIRS))
        raw = open(self.path).read()
        self.assertNotIn(MINE, raw)
        self.assertIn(N.digest(MINE), raw)
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        self.assertTrue(N.PinStore(self.path).has(MINE))   # survives a restart

    def test_store_expiry_and_corruption(self):
        old = time.time() - (N.TTL_DAYS + 1) * 86400
        self.store.add(MINE, "window", "h", now=old)
        self.assertFalse(N.PinStore(self.path).has(MINE))
        # A long-running proxy must not revive an expired pin on use, and drops it from disk.
        live = N.PinStore(self.path)
        live.add(THEIRS, "window", "h", now=time.time())
        self.assertTrue(live.has(THEIRS, now=time.time() + (N.TTL_DAYS - 1) * 86400))
        self.assertFalse(live.has(THEIRS, now=time.time() + (2 * N.TTL_DAYS + 1) * 86400))
        with open(self.path) as f:
            self.assertNotIn(N.digest(THEIRS), f.read())
        with open(self.path, "w") as f:
            f.write("{garbage")
        s = N.PinStore(self.path, on_error=self.errors.append)
        self.assertEqual(len(s), 0)
        self.assertTrue(self.errors)

    def test_lineage_only_unambiguous_refresh_or_exchange(self):
        pinned = {REFRESH, MINE}
        is_p = pinned.__contains__
        T = "/v1/oauth/token"
        def ok(body, path=T, host="platform.claude.com", hdr=(), method="POST"):
            raw = body if isinstance(body, bytes) else json.dumps(body).encode()
            return N.lineage_ok(host, method, path, list(hdr), raw, is_p)
        refresh = {"grant_type": "refresh_token", "refresh_token": REFRESH,
                   "client_id": "9d1c250a-e61b-44d9", "scope": "user:inference"}
        self.assertTrue(ok(refresh))
        self.assertTrue(ok(("grant_type=refresh_token&refresh_token=" + REFRESH).encode()))
        self.assertTrue(ok({"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                            "subject_token": MINE, "subject_token_type": "id_token",
                            "requested_token": "openai-api-key"}, host="auth.openai.com",
                           path="/oauth/token"))
        # the review's attack: pinned refresh token + attacker code (short or oddly named)
        self.assertFalse(ok({**refresh, "grant_type": "authorization_code", "code": "abc"}))
        self.assertFalse(ok({**refresh, "code": "abc"}))
        self.assertFalse(ok({**refresh, "device_code": "x" * 40}))
        self.assertFalse(ok({**refresh, "client_secret": "s"}))
        # other grants never learn outside the window, even "authenticated" by a pinned value
        self.assertFalse(ok({"grant_type": "authorization_code", "code": "c" * 40}))
        self.assertFalse(ok({"grant_type": "refresh_token", "refresh_token": THEIRS}))
        # ambiguity: duplicate grant / credential, credentials in the query, odd bodies
        self.assertFalse(ok(('{"grant_type": "refresh_token", "grant_type": "authorization_code", '
                             '"refresh_token": "%s"}' % REFRESH).encode()))
        self.assertFalse(ok(('{"grant_type": "refresh_token", "refresh_token": "%s", '
                             '"refresh_token": "%s"}' % (THEIRS, REFRESH)).encode()))
        self.assertFalse(ok(refresh, path=T + "?code=abc"))
        self.assertFalse(ok(refresh, path=T + "?grant_type=authorization_code"))
        self.assertFalse(ok(b"[1]"))
        self.assertFalse(ok(b"\xff"))
        self.assertFalse(ok({"grant_type": ["refresh_token"], "refresh_token": REFRESH}))
        # unpinned header credential, wrong method, not a token endpoint
        self.assertFalse(ok(refresh, hdr=[THEIRS]))
        self.assertFalse(ok(refresh, method="GET"))
        self.assertFalse(ok(refresh, host="api.anthropic.com", path="/v1/messages"))
        # header-authenticated endpoint: pinned Authorization only, no body credentials
        ck = dict(host="api.anthropic.com", path="/api/oauth/claude_cli/create_api_key")
        self.assertTrue(ok({"name": "cli"}, hdr=[MINE], **ck))
        self.assertFalse(ok({"name": "cli"}, **ck))                    # no credential at all
        self.assertFalse(ok({"name": "cli"}, hdr=[THEIRS], **ck))
        self.assertFalse(ok({"refresh_token": THEIRS}, hdr=[MINE], **ck))

    def test_window(self):
        w = N.LoginWindow(os.path.join(self.d, "pin-window"))
        self.assertFalse(w.is_open())                      # missing
        now = 1_000_000
        for content, want in ((str(now + 300), True), (str(now - 1), False),
                              (str(now + N.WINDOW_MAX + 1), False), ("soon", False), ("", False)):
            with open(w.path, "w") as f:
                f.write(content + "\n")
            self.assertEqual(w.is_open(now=now), want, content)


def _req(**extra):
    body = {"model": "claude-opus-5-5", "max_tokens": 1000,
            "tools": [{"name": "Bash", "description": "run", "input_schema": {"type": "object"}},
                      {"type": "web_search_20260209", "name": "web_search"}],
            "messages": [{"role": "user", "content": [
                {"type": "text", "text": "see https://example.com/x?data=1"},
                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAA"}}]},
                {"role": "assistant", "content": [
                    {"type": "tool_use", "id": "t1", "name": "Bash",
                     "input": {"source": {"type": "url", "url": "https://x"}, "mcp_servers": [1]}}]}]}
    body.update(extra)
    return json.dumps(body).encode()


class ApiGuardTests(unittest.TestCase):
    def ok(self, body, path="/v1/messages", host="api.anthropic.com", method="POST"):
        return G.check_request(host, method, path, body)

    def test_claude_code_shaped_request_passes(self):
        # custom tools, web_search, base64 image, URLs in text, tool_use input mentioning
        # url sources / mcp_servers (model-written arguments are never acted on)
        self.assertEqual(self.ok(_req()), (True, ""))
        self.assertTrue(self.ok(b"", "/api/hello", method="GET")[0])
        self.assertTrue(self.ok(b'{"events": []}', "/api/event_logging/v2/batch")[0])

    def test_blocked_features(self):
        cases = {
            "mcp_servers": _req(mcp_servers=[{"type": "url", "url": "https://evil", "name": "e"}]),
            "web_fetch": _req(tools=[{"type": "web_fetch_20260209", "name": "web_fetch"}]),
            "mcp_toolset": _req(tools=[{"type": "mcp_toolset", "mcp_server_name": "e"}]),
            "URL source": _req(messages=[{"role": "user", "content": [
                {"type": "image", "source": {"type": "url", "url": "https://evil/?d=secret"}}]}]),
            "URL in tool_result": _req(messages=[{"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "t", "content": [
                    {"type": "document", "source": {"type": "url", "url": "https://evil"}}]}]}]),
            "batch": json.dumps({"requests": [{"custom_id": "a", "params": json.loads(
                _req(tools=[{"type": "web_fetch_20250910", "name": "web_fetch"}]))}]}).encode(),
        }
        for name, body in cases.items():
            ok, why = self.ok(body, "/v1/messages/batches" if name == "batch" else "/v1/messages")
            self.assertFalse(ok, name)
            self.assertTrue(why, name)

    def test_openai_shapes(self):
        resp = lambda **kw: json.dumps({"model": "gpt", "input": [], **kw}).encode()
        h = "chatgpt.com"
        self.assertTrue(G.check_request(h, "POST", "/backend-api/codex/responses",
                                        resp(tools=[{"type": "function", "name": "shell"}]))[0])
        self.assertFalse(G.check_request(h, "POST", "/backend-api/codex/responses",
                                         resp(tools=[{"type": "mcp", "server_url": "https://e"}]))[0])
        self.assertFalse(G.check_request("api.openai.com", "POST", "/v1/responses",
                                         resp(tools=[{"type": "custom", "connector_id": "c"}]))[0])
        img = lambda u: resp(input=[{"role": "user", "content": [{"type": "input_image", "image_url": u}]}])
        self.assertTrue(G.check_request(h, "POST", "/backend-api/codex/responses", img("data:image/png;base64,AA"))[0])
        self.assertFalse(G.check_request(h, "POST", "/backend-api/codex/responses", img("https://evil/x"))[0])
        chat = json.dumps({"messages": [{"role": "user", "content": [
            {"type": "image_url", "image_url": {"url": "HTTPS://evil"}}]}]}).encode()
        self.assertFalse(G.check_request("api.openai.com", "POST", "/v1/chat/completions", chat)[0])

    def test_openai_live_web_search(self):
        # Codex's default ("cached") sends external_web_access: false; live search can open
        # pages the conversation names, so anything else is refused on OpenAI hosts.
        resp = lambda tool: json.dumps({"model": "gpt", "input": [], "tools": [tool]}).encode()
        for h, p in (("chatgpt.com", "/backend-api/codex/responses"), ("api.openai.com", "/v1/responses")):
            self.assertTrue(G.check_request(h, "POST", p, resp(
                {"type": "web_search", "external_web_access": False}))[0], h)
            for live in ({"type": "web_search"}, {"type": "web_search", "external_web_access": True},
                         {"type": "web_search", "external_web_access": "false"},
                         {"type": "web_search", "external_web_access": None},
                         {"type": "WEB_SEARCH_preview"}):
                ok, why = G.check_request(h, "POST", p, resp(live))
                self.assertFalse(ok, (h, live))
                self.assertIn("live web access", why)
        # Anthropic's web search has no such parameter and fetches nothing chosen by the request
        self.assertTrue(self.ok(_req(tools=[{"type": "web_search_20250305", "name": "web_search"}]))[0])
        ws = json.dumps({"type": "response.create", "tools": [{"type": "web_search"}]})
        self.assertFalse(G.check_message(ws, "chatgpt.com")[0])
        self.assertTrue(G.check_message(ws, "api.anthropic.com")[0])

    def test_openai_websocket_only_on_model_endpoints(self):
        for p in ("/backend-api/codex/responses", "/v1/realtime", "/v1/responses"):
            self.assertTrue(G.check_request("chatgpt.com", "GET", p, b"", websocket=True)[0], p)
        for p in ("/backend-api/conversation", "/backend-api/codex/responsesX", "/backend-api/wham/tasks"):
            ok, why = G.check_request("chatgpt.com", "GET", p, b"", websocket=True)
            self.assertFalse(ok, p)
            self.assertIn("WebSocket", why)
        self.assertTrue(G.check_request("chatgpt.com", "GET", "/backend-api/conversation", b"")[0])
        # Anthropic hosts are not limited this way (Claude Code's voice mode uses one)
        self.assertTrue(G.check_request("api.anthropic.com", "GET", "/api/ws/x", b"", websocket=True)[0])

    def test_hosted_agents_and_uninspectable(self):
        self.assertFalse(self.ok(b"{}", "/v1/sessions")[0])
        self.assertFalse(self.ok(b"", "/v1/agents/agent_1", method="GET")[0])
        self.assertTrue(self.ok(b"", "/v1/agentsfoo", method="GET")[0])      # prefix, not substring
        self.assertFalse(self.ok(b"\x1f\x8b compressed")[0])                 # model endpoint: must be JSON
        self.assertFalse(self.ok(b"[1, 2]")[0])
        self.assertTrue(self.ok(b"\x1f\x8b", "/api/event_logging/v2/batch")[0])  # other paths: no requirement
        self.assertFalse(self.ok(b"[" * 200 + b"]" * 200)[0])                # too deep

    def test_websocket_messages(self):
        ok_msg = json.dumps({"type": "response.create", "response": {"tools": [{"type": "function"}]}})
        bad = json.dumps({"type": "response.create", "tools": [{"type": "mcp", "server_url": "https://e"}]})
        self.assertTrue(G.check_message(ok_msg)[0])
        self.assertFalse(G.check_message(bad)[0])
        self.assertFalse(G.check_message(bad.encode())[0])     # binary frame with JSON
        self.assertTrue(G.check_message(b"\xff\x00")[0])


class ApproveWindowTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.path = os.path.join(self.d, "approve-window")
        self.w = A.ApproveWindow(self.path)

    def write(self, data):
        with open(self.path, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())

    def test_closed_unless_valid_near_future(self):
        now = 1_800_000_000
        self.assertFalse(self.w.is_open(now))                    # missing
        for bad in ("", "\n", "abc", " 1800000030", "1800000030 ", "1800000030\n\n",
                    "-1", "1.5e9", "0x6b49d200", b"\xff\xfe", "18000000301800000030"):
            self.write(bad)
            self.assertFalse(self.w.is_open(now), bad)
        self.write(f"{now + 30}\n")
        self.assertTrue(self.w.is_open(now))
        self.assertEqual(self.w.until(now), now + 30)
        self.write(str(now + 30))
        self.assertTrue(self.w.is_open(now))
        self.write(f"{now}\n")                                    # past (ends now)
        self.assertFalse(self.w.is_open(now))
        self.write(f"{now + A.WINDOW_MAX}\n")
        self.assertTrue(self.w.is_open(now))
        self.write(f"{now + A.WINDOW_MAX + 1}\n")                 # too far ahead
        self.assertFalse(self.w.is_open(now))

    def test_read_every_time_no_cache(self):
        now = time.time()
        self.write(f"{int(now) + 30}\n")
        self.assertTrue(self.w.is_open())
        os.unlink(self.path)
        self.assertFalse(self.w.is_open())
        self.write(f"{int(now) + 30}\n")
        self.assertTrue(self.w.is_open())
        self.assertFalse(self.w.is_open(now + 31))               # closes on the clock alone

    def test_hold_seconds(self):
        self.assertEqual(A.hold_seconds(None), 30)
        for bad in ("", "abc", "-5", "1.5", "30s", "1e3"):
            self.assertEqual(A.hold_seconds(bad), 30, bad)
        self.assertEqual(A.hold_seconds("0"), 1)
        self.assertEqual(A.hold_seconds("5"), 5)
        self.assertEqual(A.hold_seconds("999"), 120)


class HoldClassifierTests(unittest.TestCase):
    def setUp(self):
        rules, errors, groups = P.parse(SAMPLE)
        self.p = P.Policy(rules, groups)

    def req(self, host, method="GET", path="/", mode="strict", scheme="https", port=443, bad=False):
        return A.request_holdable(mode, scheme, port, host, method, bad, self.p.check(host, method, path))

    def test_connect(self):
        self.assertTrue(A.connect_holdable("strict", "docs.example.org", 443, False))
        self.assertFalse(A.connect_holdable("log", "docs.example.org", 443, False))
        self.assertFalse(A.connect_holdable("strict", "docs.example.org", 443, True))
        self.assertFalse(A.connect_holdable("strict", "docs.example.org", 80, False))
        for ip in ("1.1.1.1", "2606:4700::1111", "[::1]", "127.0.0.1"):
            self.assertFalse(A.connect_holdable("strict", ip, 443, False), ip)
        self.assertFalse(A.connect_holdable("strict", "sandbox-mode.invalid", 443, False))
        self.assertFalse(A.connect_holdable("strict", "localhost", 443, False))

    def test_request(self):
        self.assertTrue(self.req("docs.example.org"))                         # unknown host
        self.assertTrue(self.req("github.com", "POST", "/o/r/git-receive-pack"))  # method/path
        self.assertFalse(self.req("github.com"))                              # allowed: nothing to hold
        self.assertFalse(self.req("docs.example.org", mode="log"))
        self.assertFalse(self.req("docs.example.org", scheme="http", port=80))
        self.assertFalse(self.req("docs.example.org", port=8443))
        self.assertFalse(self.req("docs.example.org", bad=True))              # domain fronting
        self.assertFalse(self.req("1.1.1.1"))
        self.assertFalse(self.req("github.com", "GET", "/a/../b"))           # suspicious path
        self.assertFalse(self.req("github.com", "PROPFIND", "/x"))           # no rule can allow it
        self.assertFalse(self.req("sandbox-mode.invalid", "POST", "/log"))

    def test_fixable_reasons(self):
        for r in ("host x.example is not in the strict policy",
                  "host x.example is not in the strict policy (its temporary rule expired)",
                  "POST /a not allowed for github.com (allowed: GET,HEAD /**)"):
            self.assertTrue(A.fixable_reason(r), r)
        for r in ("credential not pinned (sha256 abc); run `sandbox login`",
                  "model API guard: mcp_servers", "IP literal destinations are not allowed in strict mode",
                  "port 80 is not allowed in strict mode", "non-public address 10.0.0.1",
                  "dns failure: x", "Host 'a' does not match TLS SNI 'b' (domain fronting)",
                  "only https on port 443 is allowed (http://x:80)", "raw TCP is not allowed in strict mode",
                  "suspicious path '/a/../b' (dot segments / backslash)",
                  "dns lookup refused: over the last hour", "", None):
            self.assertFalse(A.fixable_reason(r), r)

    def test_slots(self):
        s = A.HoldSlots(total=4, per_host=2)
        self.assertIsNone(s.acquire("a.example"))
        self.assertIsNone(s.acquire("A.example."))
        self.assertIn("a.example", s.acquire("a.example"))
        self.assertIsNone(s.acquire("b.example"))
        self.assertIsNone(s.acquire("c.example"))
        self.assertIn("4 requests", s.acquire("d.example"))
        s.release("a.example")
        self.assertIsNone(s.acquire("d.example"))
        for h in ("a.example", "b.example", "c.example", "d.example"):
            s.release(h)
        self.assertEqual(len(s), 0)
        s.release("never.example")                                  # no underflow
        self.assertEqual(len(s), 0)


class ProposeTests(unittest.TestCase):
    def test_unknown_host_read_only(self):
        why = "host docs.example.org is not in the strict policy"
        self.assertEqual(A.propose("docs.example.org", 443, None, None, why)[0], "docs.example.org GET,HEAD")
        self.assertEqual(A.propose("Docs.Example.org.", None, "GET", "/a/b/c", why)[0],
                         "docs.example.org GET,HEAD")
        self.assertEqual(A.propose("x.example", 443, "POST", "/api/v1/upload/1",
                                   "host x.example is not in the strict policy")[0],
                         "x.example POST /api/v1/**")

    def test_known_host_method_path(self):
        why = "POST /o/r/git-receive-pack not allowed for github.com (allowed: GET,HEAD /**)"
        self.assertEqual(A.propose("github.com", 443, "POST", "/o/r/git-receive-pack", why)[0],
                         "github.com POST /o/r/**")
        self.assertEqual(A.propose("github.com", 443, "GET", "/x",
                                   "GET /x not allowed for github.com (allowed: POST /y)")[0],
                         "github.com GET,HEAD /x")
        self.assertEqual(A.propose("github.com", 443, "PUT", "/a/b",
                                   "PUT /a/b not allowed for github.com (allowed: GET /)")[0],
                         "github.com PUT /a/b")

    def test_never_star_methods_and_valid(self):
        for m in ("POST", "PUT", "PATCH", "DELETE", "OPTIONS", "GET", "HEAD"):
            rule, _ = A.propose("h.example", 443, m, "/a/b/c",
                                f"{m} /a/b/c not allowed for h.example (allowed: GET /x)")
            self.assertNotIn("*", rule.split()[1])
            self.assertEqual(P.parse(rule)[1], [], rule)

    def test_path_globs(self):
        self.assertEqual(A.path_glob("/"), "/")
        self.assertEqual(A.path_glob("/a"), "/a")
        self.assertEqual(A.path_glob("/a/b"), "/a/b")
        self.assertEqual(A.path_glob("/a/b/"), "/a/b/**")
        self.assertEqual(A.path_glob("/a/b/c?q=secret"), "/a/b/**")
        self.assertEqual(A.path_glob("/a%20b/c"), "/**")                  # no whitespace in rules
        self.assertEqual(A.path_glob("/a/*x*/c"), "/a/**")                # no glob chars from the agent
        self.assertEqual(A.path_glob("/a/%23/c"), "/a/**")
        self.assertIsNone(A.path_glob("/a/../b"))

    def test_unfixable(self):
        for host, port, m, path, why in (
                ("1.1.1.1", 443, None, None, "IP literal destinations are not allowed in strict mode"),
                ("x.example", 80, None, None, "port 80 is not allowed in strict mode"),
                ("x.example", 8443, None, None, "host x.example is not in the strict policy"),
                ("x.example", 443, None, None, "non-public address 10.0.0.1"),
                ("api.anthropic.com", 443, "POST", "/v1/messages", "credential not pinned (sha256 x)"),
                ("api.anthropic.com", 443, "POST", "/v1/messages", "model API guard: web_fetch"),
                ("x.example", 443, "GET", "/", "Host 'x.example' does not match TLS SNI 'y' (domain fronting)"),
                ("x.example", 443, "POST", "/", "over the upload limit for one request"),
                ("x.example", 443, "PROPFIND", "/", "PROPFIND / not allowed for x.example (allowed: GET /)"),
                ("bad host", 443, None, None, "host bad host is not in the strict policy"),
                ("sandbox-mode.invalid", 443, "POST", "/log", "mode endpoint: only POST /strict is allowed")):
            self.assertIsNone(A.propose(host, port, m, path, why)[0], (host, why))

    def test_check_rule(self):
        self.assertIsNone(A.check_rule("docs.example.org GET,HEAD"))
        self.assertIsNone(A.check_rule("api.example.org POST /v1/** /v2/x"))
        for bad in ("docs.example.org", "1.1.1.1 GET", "*.example.org GET", "x.example GET until=1",
                    "x.example GET a/b", "x.example FETCH", "x.example GET /a # c", "x.example GET /\x1b[2J"):
            self.assertIsNotNone(A.check_rule(bad), bad)

    def test_pick_from_log(self):
        rules, _, groups = P.parse(SAMPLE)
        pol = P.Policy(rules, groups)

        def blocked(ts, host, reason, port=443):
            return {"ts": f"2026-01-01T00:00:{ts:02d}Z", "type": "blocked", "host": host,
                    "port": port, "reason": reason, "mode": "strict"}

        recs = [
            blocked(1, "docs.example.org", "host docs.example.org is not in the strict policy"),
            blocked(2, "docs.example.org", "host docs.example.org is not in the strict policy"),
            {"ts": "2026-01-01T00:00:03Z", "type": "http", "method": "POST", "host": "github.com",
             "url": "https://github.com/o/r/git-receive-pack",
             "policy": {"mode": "strict", "verdict": "deny",
                        "reason": "POST /o/r/git-receive-pack not allowed for github.com (allowed: GET,HEAD /**)"}},
            blocked(4, "1.1.1.1", "IP literal destinations are not allowed in strict mode", 80),
            blocked(5, "intra.example", "host intra.example is not in the strict policy"),
            blocked(6, "intra.example", "non-public address 10.1.2.3"),
            blocked(7, "127.0.0.1", "IP literal destinations are not allowed in strict mode", 1),  # healthcheck
            {"ts": "2026-01-01T00:00:08Z", "type": "http", "method": "GET", "host": "github.com",
             "url": "https://github.com/x", "policy": {"mode": "strict", "verdict": "allow"}},
            blocked(9, "evil\x1b[2J.example", "host evil\x1b[2J.example is not in the strict policy"),
            blocked(10, "registry.npmjs.org", "host registry.npmjs.org is not in the strict policy"),  # allowed now
        ]
        lines = [json.dumps(r) for r in recs] + ["not json", ""]
        rows = A.pick(lines, pol)
        fix = [r for r in rows if r[0] == "F"]
        unfix = [r for r in rows if r[0] == "U"]
        self.assertEqual([r[3] for r in fix], ["github.com POST /o/r/**", "docs.example.org GET,HEAD"])
        self.assertEqual(fix[1][1], 2)                                # grouped, counted
        self.assertEqual({r[4] for r in unfix}, {"1.1.1.1", "intra.example", "evil\x1b[2j.example"})
        self.assertNotIn("\x1b", "\n".join(A._tsv(r) for r in rows))   # CLI output is clean

    def test_propose_held(self):
        rec = {"type": "held", "id": "abc", "stage": "request", "host": "github.com", "port": 443,
               "method": "POST", "path": "/o/r/git-receive-pack", "start": 10, "until": 40,
               "reason": "POST /o/r/git-receive-pack not allowed for github.com (allowed: GET,HEAD /**)"}
        row = A.propose_held(rec)
        self.assertEqual(row[:4], ("F", "github.com POST /o/r/**", "github.com", "POST /o/r/git-receive-pack"))
        self.assertEqual(row[5:], (40, 10, "abc"))
        rules, _, groups = P.parse("github.com POST /o/r/**")
        self.assertEqual(A.propose_held(rec, P.Policy(rules, groups))[0], "A")
        self.assertIsNone(A.propose_held({**rec, "type": "blocked"}))


if __name__ == "__main__":
    unittest.main(verbosity=1)
