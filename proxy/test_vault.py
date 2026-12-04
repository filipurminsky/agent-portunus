"""Unit tests for vault.py (credential vault, secrets). Stdlib only.

Run on their own (python3 test_vault.py) or as part of test_policy.py, which imports them so
the existing fast check and CI step (python3 proxy/test_policy.py) cover them.
"""
import base64
import json
import os
import re
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pins as N  # noqa: E402
import vault as V  # noqa: E402

__all__ = ["PlaceholderTests", "VaultStoreTests", "RewriteTests", "HeaderSubstitutionTests",
           "BodySubstitutionTests", "SecretTests"]   # what test_policy.py imports


def b64u(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


JWT = b64u({"alg": "RS256", "typ": "JWT"}) + "." + b64u({"exp": 1999999999, "sub": "acct"}) \
    + "." + "s1gnature_" * 30
OAT = "sk-ant-oat01-" + "A" * 95 + "AA"
ORT = "sk-ant-ort01-" + "B" * 95 + "AA"


class FakeVault:
    """resolve() backed by a dict: placeholder -> real."""

    def __init__(self, m):
        self.m = m

    def __call__(self, tok):
        return (self.m[tok], {"kind": "vault"}) if tok in self.m else None


class PlaceholderTests(unittest.TestCase):
    def test_jwt_keeps_header_and_payload(self):
        self.assertTrue(V.is_jwt(JWT))
        p = V.make_placeholder(JWT)
        h, pl, sig = p.split(".")
        self.assertEqual((h, pl), tuple(JWT.split(".")[:2]))
        self.assertTrue(sig.startswith(V.MARK))
        self.assertTrue(re.fullmatch(r"[A-Za-z0-9_-]+", sig))
        self.assertEqual(len(sig), len(JWT.split(".")[2]))
        self.assertNotEqual(p, JWT)
        self.assertTrue(V.is_jwt(p))

    def test_not_jwt(self):
        for t in ("a.b.c", "x" * 40, "eyJhbGciOiJub25lIn0.notjson.sig", JWT + ".x",
                  b64u([1, 2]) + "." + b64u({"a": 1}) + ".s"):
            self.assertFalse(V.is_jwt(t), t)

    def test_prefixes(self):
        cases = {OAT: "sk-ant-oat01-", ORT: "sk-ant-ort01-",
                 "sk-ant-api03-" + "k" * 90: "sk-ant-api03-",
                 "sk-proj-" + "Q" * 100: "sk-proj-", "sk-" + "Z" * 48: "sk-",
                 "rt_" + "r" * 60: "rt_", "Opaque" + "o" * 50: ""}
        for real, prefix in cases.items():
            p = V.make_placeholder(real)
            self.assertTrue(p.startswith(prefix + V.MARK), (real, p))
            self.assertGreaterEqual(len(p) - len(prefix) - len(V.MARK), V.RANDOM_MIN)
            self.assertGreaterEqual(len(p), len(real))
            self.assertTrue(re.fullmatch(r"[A-Za-z0-9_-]+", p[len(prefix):]))

    def test_unguessable(self):
        ps = {V.make_placeholder(OAT) for _ in range(50)}
        self.assertEqual(len(ps), 50)


class VaultStoreTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.path = os.path.join(self.d, "vault.json")
        self.errors = []
        self.v = V.Vault(self.path, self.errors.append)

    def test_round_trip_and_persistence(self):
        p, new = self.v.issue(OAT, "anthropic", "platform.claude.com")
        self.assertTrue(new)
        self.assertEqual(self.v.lookup(p, "anthropic"), OAT)
        self.assertEqual(self.v.issue(OAT, "anthropic", "platform.claude.com"), (p, False))
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        v2 = V.Vault(self.path)
        self.assertEqual(v2.lookup(p, "anthropic"), OAT)
        self.assertIsNone(v2.lookup(OAT, "anthropic"), "the real value is not a placeholder")
        self.assertIsNone(v2.lookup(p + "x", "anthropic"))
        self.assertEqual(self.errors, [])

    def test_family_scoping(self):
        p, _ = self.v.issue(OAT, "anthropic", "platform.claude.com")
        self.assertIsNone(self.v.lookup(p, "openai"))
        self.assertIsNone(self.v.lookup(p, None))
        self.assertEqual(V.family("api.anthropic.com"), "anthropic")
        self.assertEqual(V.family("Claude.AI."), "anthropic")
        self.assertEqual(V.family("chatgpt.com"), "openai")
        self.assertEqual(V.family("auth.openai.com"), "openai")
        self.assertIsNone(V.family("anthropic.com.evil.example"))
        self.assertIsNone(V.family("notopenai.com"))
        with self.assertRaises(ValueError):
            self.v.issue(OAT, "github", "github.com")

    def test_expiry(self):
        now = time.time()
        p, _ = self.v.issue(OAT, "anthropic", "h", now=now - (N.TTL_DAYS + 1) * 86400)
        self.assertIsNone(self.v.lookup(p, "anthropic", now=now))
        self.assertEqual(len(self.v), 0)
        p2, new = self.v.issue(OAT, "anthropic", "h", now=now)
        self.assertTrue(new)
        self.assertNotEqual(p, p2)

    def test_corrupt_file(self):
        with open(self.path, "w") as f:
            f.write("{nope")
        v = V.Vault(self.path, self.errors.append)
        self.assertEqual(len(v), 0)
        self.assertTrue(self.errors)
        self.assertNotIn("nope", self.errors[0])
        p, _ = v.issue(OAT, "anthropic", "h")       # replaced on the next save
        self.assertEqual(V.Vault(self.path).lookup(p, "anthropic"), OAT)

    def test_tampered_entry_ignored(self):
        p, _ = self.v.issue(OAT, "anthropic", "h")
        with open(self.path) as f:
            data = json.load(f)
        k = next(iter(data["entries"]))
        data["entries"][k]["placeholder"] = "something-else" + "x" * 40
        with open(self.path, "w") as f:
            json.dump(data, f)
        self.assertEqual(len(V.Vault(self.path)), 0)

    def test_switch(self):
        for v, on in (("1", True), ("on", True), ("0", False), ("", False), (None, False)):
            self.assertEqual(V.parse_switch(v), (on, None))
        on, warn = V.parse_switch("maybe")
        self.assertFalse(on)
        self.assertIn("off", warn)


class RewriteTests(unittest.TestCase):
    def setUp(self):
        self.map = {}

    def issue(self, real):
        return self.map.setdefault(real, "ph-" + V.MARK + str(len(self.map)) + "x" * 40)

    def test_rewrites_tokens_keeps_the_rest(self):
        body = ('{"token_type": "Bearer", "access_token": "%s", "expires_in": 28800, '
                '"refresh_token": "%s", "scope": "user:inference", "ratio": 1.50, '
                '"account": {"uuid": "u-1", "id_token": "%s"}, "n": null, "ok": true}'
                % (OAT, ORT, JWT)).encode()
        new, reals = V.rewrite_token_response(body, self.issue)
        self.assertEqual(set(reals), {OAT, ORT, JWT})
        text = new.decode()
        for r in (OAT, ORT, JWT):
            self.assertNotIn(r, text)
        obj = json.loads(text)
        orig = json.loads(body)
        self.assertEqual(obj["access_token"], self.map[OAT])
        self.assertEqual(obj["account"]["id_token"], self.map[JWT])
        for k in ("token_type", "expires_in", "scope", "n", "ok"):
            self.assertEqual(obj[k], orig[k])
        self.assertIn('"ratio":1.50', text, "numbers keep their source text")

    def test_equal_value_under_other_key_replaced(self):
        body = json.dumps({"access_token": OAT, "echo": OAT}).encode()
        new, _ = V.rewrite_token_response(body, self.issue)
        self.assertNotIn(OAT, new.decode())

    def test_embedded_value_refused(self):
        body = json.dumps({"access_token": OAT, "note": "your token is " + OAT}).encode()
        with self.assertRaises(V.RewriteError):
            V.rewrite_token_response(body, self.issue)

    def test_unparsable_refused(self):
        for body in (b"access_token=" + OAT.encode(), b"<html>", b"\xff\xfe", b'{"a": NaN}'):
            with self.assertRaises(V.RewriteError):
                V.rewrite_token_response(body, self.issue)

    def test_nothing_to_rewrite(self):
        for body in (b"", None, b'{"error": "invalid_grant"}', b'{"access_token": "short"}'):
            self.assertEqual(V.rewrite_token_response(body, self.issue), (body, []))

    def test_duplicate_keys_all_replaced(self):
        body = ('{"access_token": "%s", "access_token": "%s"}' % (OAT, ORT)).encode()
        new, reals = V.rewrite_token_response(body, self.issue)
        self.assertEqual(len(reals), 2)
        self.assertNotIn(OAT, new.decode())
        self.assertNotIn(ORT, new.decode())
        self.assertEqual(new.decode().count('"access_token"'), 2)

    def test_escaped_value_replaced(self):
        body = ('{"access_token": "%s"}' % OAT.replace("s", "\\u0073", 1)).encode()
        new, _ = V.rewrite_token_response(body, self.issue)
        self.assertNotIn(OAT[3:], new.decode())


class HeaderSubstitutionTests(unittest.TestCase):
    def setUp(self):
        self.ph = "sk-ant-oat01-ptn" + "P" * 50
        self.r = FakeVault({self.ph: OAT, "portunus-secret-GH": "ghp_" + "g" * 36})

    def sub(self, name, value):
        return V.substitute_header(name, value, self.r)

    def test_bearer(self):
        new, subs, trusted = self.sub("Authorization", f"Bearer {self.ph}")
        self.assertEqual(new, f"Bearer {OAT}")
        self.assertEqual(trusted, [OAT])
        self.assertEqual(N.header_credentials([("authorization", new)]), [OAT])
        self.assertIsNone(self.sub("Authorization", "Bearer sk-ant-oat01-other" + "x" * 40))

    def test_bare_and_api_key_headers(self):
        self.assertEqual(self.sub("x-api-key", self.ph)[0], OAT)
        self.assertEqual(self.sub("Private-Token", "portunus-secret-GH")[0], "ghp_" + "g" * 36)
        self.assertEqual(self.sub("authorization", "token portunus-secret-GH")[0],
                         "token ghp_" + "g" * 36)
        self.assertIsNone(self.sub("user-agent", self.ph), "not a credential header")
        self.assertIsNone(self.sub("x-note", "portunus-secret-GH"))
        self.assertIsNone(self.sub("proxy-authorization", f"Bearer {self.ph}"))

    def test_basic(self):
        val = "Basic " + base64.b64encode(b"x-access-token:portunus-secret-GH").decode()
        new, subs, trusted = self.sub("Authorization", val)
        self.assertEqual(base64.b64decode(new.split()[1]).decode(), "x-access-token:ghp_" + "g" * 36)
        self.assertEqual(trusted, [], "the user name was not substituted")
        val = "Basic " + base64.b64encode(b"portunus-secret-GH:").decode()
        new, subs, trusted = self.sub("Authorization", val)
        self.assertEqual(trusted, [new])
        self.assertIsNone(self.sub("Authorization", "Basic " + base64.b64encode(b"a:b").decode()))
        self.assertIsNone(self.sub("Authorization", "Basic !!notbase64"))

    def test_cookie(self):
        new, subs, trusted = self.sub("Cookie", f"a=1; sessionKey={self.ph}; b=2")
        self.assertEqual(new, f"a=1; sessionKey={OAT}; b=2")
        self.assertEqual(trusted, [OAT])

    def test_header_unsafe_value_never_substituted(self):
        r = FakeVault({self.ph: "evil\r\nx-injected: 1"})
        self.assertIsNone(V.substitute_header("authorization", f"Bearer {self.ph}", r))


class BodySubstitutionTests(unittest.TestCase):
    def setUp(self):
        self.ph = "sk-ant-ort01-ptn" + "P" * 50
        self.r = FakeVault({self.ph: ORT})

    def test_json(self):
        body = json.dumps({"grant_type": "refresh_token", "refresh_token": self.ph,
                           "client_id": "c"}).encode()
        new, subs = V.substitute_lineage_body(body, self.r)
        self.assertEqual(json.loads(new)["refresh_token"], ORT)
        self.assertEqual(new.decode().replace(ORT, self.ph), body.decode(), "nothing else changes")

    def test_form(self):
        body = f"grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token={self.ph}".encode()
        new, subs = V.substitute_lineage_body(body, self.r)
        self.assertEqual(new, body.replace(self.ph.encode(), ORT.encode()))

    def test_ambiguous_left_alone(self):
        for body in (
            '{"refresh_token": "%s", "refresh_token": "%s"}' % (self.ph, self.ph),   # duplicate
            '{"refresh_token": "%s", "note": "%s"}' % (self.ph, self.ph),            # repeated
            f"refresh_token={self.ph}&refresh_token=x",
            f"refresh_token={self.ph}&x={self.ph}",
            '["refresh_token", "%s"]' % self.ph,                                     # not an object
            '{"refresh_token": "%s"' % self.ph,                                      # truncated
            '{"refresh_token": "%s"}' % self.ph.replace("P", "\\u0050"),             # escaped
            '{"nested": {"refresh_token": "%s"}}' % self.ph,                         # not top-level
            '{"access_token": "%s"}' % self.ph,                                      # other field
        ):
            self.assertIsNone(V.substitute_lineage_body(body.encode(), self.r), body)
        self.assertIsNone(V.substitute_lineage_body(b"\xff" + self.ph.encode(), self.r))
        self.assertIsNone(V.substitute_lineage_body(b"", self.r))

    def test_encoded_field_with_lookalike_elsewhere(self):
        # the field is percent-encoded, a literal copy sits in another field: never swap that
        enc = "%" + format(ord(self.ph[0]), "02X") + self.ph[1:]
        body = f"refresh_token={enc}&x={self.ph}".encode()
        self.assertIsNone(V.substitute_lineage_body(body, self.r))


class SecretTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.errors = []
        self.s = V.SecretStore(self.d, self.errors.append)

    def write(self, name, obj, mode=0o600):
        p = os.path.join(self.d, name)
        with open(p + ".tmp", "w") as f:
            f.write(obj if isinstance(obj, str) else json.dumps(obj))
        os.chmod(p + ".tmp", mode)
        os.replace(p + ".tmp", p)

    def test_host_matching(self):
        self.write("GH", {"hosts": ["api.github.com", "*.githubusercontent.com"], "value": "ghp_x"})
        self.assertEqual(self.s.lookup("portunus-secret-GH", "api.github.com"), ("GH", "ghp_x"))
        self.assertEqual(self.s.lookup("portunus-secret-GH", "API.GitHub.com."), ("GH", "ghp_x"))
        self.assertEqual(self.s.lookup("portunus-secret-GH", "raw.githubusercontent.com")[0], "GH")
        self.assertIsNone(self.s.lookup("portunus-secret-GH", "githubusercontent.com"))
        self.assertIsNone(self.s.lookup("portunus-secret-GH", "github.com"))
        self.assertIsNone(self.s.lookup("portunus-secret-GH", "api.github.com.evil.example"))
        self.assertIsNone(self.s.lookup("portunus-secret-OTHER", "api.github.com"))
        self.assertIsNone(self.s.lookup("portunus-secret-G/../GH", "api.github.com"))
        self.assertEqual(self.errors, [])

    def test_reload_and_remove(self):
        self.write("K", {"hosts": ["api.example.com"], "value": "one"})
        self.assertEqual(self.s.lookup("portunus-secret-K", "api.example.com")[1], "one")
        self.write("K", {"hosts": ["api.example.com"], "value": "two-longer"})
        self.assertEqual(self.s.lookup("portunus-secret-K", "api.example.com")[1], "two-longer")
        os.unlink(os.path.join(self.d, "K"))
        self.assertIsNone(self.s.lookup("portunus-secret-K", "api.example.com"))

    def test_invalid_files_fail_closed(self):
        self.write("A", "{not json")
        self.write("B", {"hosts": ["1.2.3.4"], "value": "v"})
        self.write("C", {"hosts": ["*.com"], "value": "v"})
        self.write("D", {"hosts": ["ok.example.com"], "value": "line\nbreak"})
        self.write("E", {"hosts": [], "value": "v"})
        self.write("bad-name", {"hosts": ["ok.example.com"], "value": "v"})
        for n in "ABCDE":
            self.assertIsNone(self.s.lookup(f"portunus-secret-{n}", "ok.example.com"), n)
        self.assertEqual(len(self.errors), 6)
        if os.geteuid() != 0:
            self.write("F", {"hosts": ["ok.example.com"], "value": "v"}, mode=0)
            self.assertIsNone(self.s.lookup("portunus-secret-F", "ok.example.com"))
        self.assertIsNone(V.SecretStore(os.path.join(self.d, "missing")).lookup(
            "portunus-secret-A", "ok.example.com"))


if __name__ == "__main__":
    unittest.main(verbosity=1)
