"""Credential vault and host-provided secrets. Stdlib only (no mitmproxy), so it tests on the host.

Goal: the agent never holds a real model-provider credential, so it has nothing worth stealing.

Vault (Claude Code / Codex logins, CREDENTIAL_VAULT=1 on the proxy):
  Token endpoints (pins.TOKEN_ENDPOINTS) return real tokens. The proxy pins them as before,
  stores real <-> placeholder in state/vault.json and hands the client a placeholder instead
  (rewrite_token_response). A placeholder keeps the shape clients rely on: a JWT keeps its
  header and payload (claims such as exp or the account id) with a random signature; an
  opaque token keeps its provider prefix (sk-ant-oat01-, sk-proj-, rt_, ...). On the way out,
  substitute_headers / substitute_lineage_body swap placeholders back, but only toward the
  provider family that issued them (FAMILIES), and the caller only does it for a request whose
  Host, SNI and connection target agree (audit.py). Toward any other host a placeholder is
  left alone: it is worthless there.

Secrets (other hosts: API keys, a GitHub token):
  The host writes secrets/NAME (`sandbox secret set NAME HOST...`), mounted read-only into the
  proxy only. The agent writes `portunus-secret-NAME` where the credential goes; the proxy
  substitutes the value only toward the listed hosts (same host syntax as the policy).

Substitution never widens the policy: audit.py undoes it for any request the strict policy
doesn't allow (log mode's would-deny), so a substituted credential only travels on requests
strict mode would send. Only credential-carrying headers are touched (credential_header), and
in bodies only the refresh / token-exchange field of a token endpoint request
(pins.LINEAGE_GRANTS), when the body is unambiguous. Model request bodies are never touched:
a provider could echo a substituted value back to the agent.
"""
from __future__ import annotations

import base64
import binascii
import json
import os
import re
import secrets
import tempfile
import threading
import time
from urllib.parse import parse_qsl, quote

import pins
import policy
import redact

FAMILIES = {
    "anthropic": ("anthropic.com", "claude.ai", "claude.com"),
    "openai": ("openai.com", "chatgpt.com"),
}
MARK = "ptn"                    # follows the kept prefix / JWT payload: "...ptn<random>"
RANDOM_MIN = 43                 # >= 256 bits of randomness (secrets.token_urlsafe(32))
MAX_ENTRIES = 5000              # least recently used entries are dropped beyond this
SECRET_PREFIX = "portunus-secret-"
SECRET_NAME_RE = re.compile(r"[A-Za-z0-9_]{1,40}")
SECRET_MAX = 8192
# Values that may go into a header: visible ASCII and space, nothing that splits a header.
_HEADER_SAFE_RE = re.compile(r"[\x20-\x7e]+")
# A provider prefix: sk- plus up to two lowercase segments (sk-ant-oat01-, sk-proj-), or a
# short lowercase word and "_" (rt_, ghp_).
_PREFIX_RE = re.compile(r"sk-(?:[a-z]+[0-9]*-){0,2}|[a-z]{2,10}_")
_B64URL_RE = re.compile(r"[A-Za-z0-9_-]+")


def family(host: str) -> str | None:
    h = policy.norm_host(host)
    for fam, domains in FAMILIES.items():
        if any(h == d or h.endswith("." + d) for d in domains):
            return fam
    return None


def parse_switch(value: str | None) -> tuple[bool, str | None]:
    """CREDENTIAL_VAULT: "1"/"on"/"true" = on; unset, "", "0"/"off"/"false" = off. Anything
    else is off with a warning (off is the behaviour without a vault, never a wider one)."""
    v = (value or "").strip().lower()
    if v in ("1", "on", "true", "yes"):
        return True, None
    if v in ("", "0", "off", "false", "no"):
        return False, None
    return False, f"CREDENTIAL_VAULT={value!r} is not 0/1: credential vault off"


def _b64url_json_object(part: str) -> bool:
    if not part or not _B64URL_RE.fullmatch(part):
        return False
    try:
        obj = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (ValueError, binascii.Error):
        return False
    return isinstance(obj, dict)


def is_jwt(token: str) -> bool:
    parts = token.split(".")
    return len(parts) == 3 and _b64url_json_object(parts[0]) and _b64url_json_object(parts[1])


def _random(n: int) -> str:
    n = max(RANDOM_MIN, n)
    return secrets.token_urlsafe(n)[:n]   # token_urlsafe(n) yields >= n chars


def make_placeholder(real: str) -> str:
    """Placeholder for a real token: same shape, the secret part replaced by MARK + random
    base64url (at least RANDOM_MIN chars, as long as the original where it is longer)."""
    if is_jwt(real):
        header, payload, sig = real.split(".")
        return f"{header}.{payload}.{MARK}{_random(len(sig) - len(MARK))}"
    m = _PREFIX_RE.match(real)
    prefix = m.group(0) if m and len(m.group(0)) < len(real) else ""
    return prefix + MARK + _random(len(real) - len(prefix) - len(MARK))


def is_placeholder_shaped(token: str) -> bool:
    """Cheap pre-check before a vault lookup (the lookup itself is by exact value)."""
    return MARK in token


# ---------------------------------------------------------------------------- vault store

class Vault:
    """real <-> placeholder, persisted atomically to a JSON file (0600, proxy-only state/).

    {"version": 1, "entries": {"<sha256 of placeholder>": {"placeholder": p, "real": r,
        "real_sha256": "<sha256 of real>", "family": f, "host": h, "first": ts, "last": ts}}}
    A missing file is an empty vault. A corrupt one is reported via on_error and treated as
    empty (placeholders then go out unchanged and fail: log in again); replaced on next save.
    Entries unused for pins.TTL_DAYS are dropped (checked on lookup, not only at load).
    """

    def __init__(self, path: str, on_error=None):
        self.path = path
        self.on_error = on_error or (lambda msg: None)
        self._lock = threading.Lock()
        self.entries: dict[str, dict] = {}
        self._by_real: dict[str, str] = {}
        self._load()

    def _load(self) -> None:
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            entries = data["entries"]
            if not isinstance(entries, dict):
                raise ValueError("entries is not an object")
        except FileNotFoundError:
            return
        except (OSError, ValueError, KeyError, TypeError) as e:
            self.on_error(f"cannot read {self.path}: {type(e).__name__}; starting with an empty vault")
            return
        cutoff = time.time() - pins.TTL_DAYS * 86400
        for k, m in entries.items():
            try:
                if (isinstance(m, dict) and isinstance(m.get("placeholder"), str)
                        and isinstance(m.get("real"), str) and m.get("family") in FAMILIES
                        and k == pins.digest(m["placeholder"])
                        and float(m.get("last", 0) or 0) >= cutoff):
                    m["real_sha256"] = pins.digest(m["real"])
                    self.entries[k] = m
                    self._by_real[m["real_sha256"]] = k
            except (TypeError, ValueError):
                continue

    def _save(self) -> None:
        d = os.path.dirname(self.path) or "."
        try:
            fd, tmp = tempfile.mkstemp(prefix=".vault.", dir=d)
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump({"version": 1, "entries": self.entries}, f, indent=1, sort_keys=True)
                os.replace(tmp, self.path)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
        except OSError as e:
            # Entries stay valid in memory; lost on restart (placeholders fail: log in again).
            self.on_error(f"cannot write {self.path}: {e}")

    def _drop(self, key: str) -> None:
        m = self.entries.pop(key, None)
        if m is not None and self._by_real.get(m["real_sha256"]) == key:
            del self._by_real[m["real_sha256"]]

    def issue(self, real: str, fam: str, host: str, now: float | None = None) -> tuple[str, bool]:
        """Placeholder for real (the existing one if real is already vaulted for fam).
        Returns (placeholder, new)."""
        if fam not in FAMILIES:
            raise ValueError(f"unknown provider family {fam!r}")
        now = int(time.time() if now is None else now)
        rd = pins.digest(real)
        with self._lock:
            key = self._by_real.get(rd)
            m = self.entries.get(key) if key else None
            if m is not None and m["family"] == fam \
                    and float(m.get("last", 0) or 0) >= now - pins.TTL_DAYS * 86400:
                m["last"] = now
                self._save()
                return m["placeholder"], False
            if key:
                self._drop(key)
            ph = make_placeholder(real)
            while pins.digest(ph) in self.entries:      # never in practice
                ph = make_placeholder(real)
            key = pins.digest(ph)
            self.entries[key] = {"placeholder": ph, "real": real, "real_sha256": rd,
                                 "family": fam, "host": policy.norm_host(host),
                                 "first": now, "last": now}
            self._by_real[rd] = key
            if len(self.entries) > MAX_ENTRIES:
                for k in sorted(self.entries, key=lambda k: self.entries[k].get("last", 0)
                                )[:len(self.entries) - MAX_ENTRIES]:
                    self._drop(k)
            self._save()
            return ph, True

    def lookup(self, token: str, fam: str | None, now: float | None = None) -> str | None:
        """The real value behind placeholder token, only if it was issued for fam."""
        if not fam or not token:
            return None
        now = time.time() if now is None else now
        key = pins.digest(token)
        with self._lock:
            m = self.entries.get(key)
            if m is None or m["placeholder"] != token:
                return None
            if float(m.get("last", 0) or 0) < now - pins.TTL_DAYS * 86400:
                self._drop(key)           # expired: never revived by use
                self._save()
                return None
            if m["family"] != fam:
                return None
            if now - float(m.get("last", 0) or 0) >= pins.TOUCH_EVERY:
                m["last"] = int(now)
                self._save()
            return m["real"]

    def __len__(self) -> int:
        return len(self.entries)


# ------------------------------------------------------------- token response rewriting

class RewriteError(ValueError):
    pass


class _Num(str):
    """A JSON number kept as its source text, so re-serializing doesn't change it."""


def _dump(obj) -> str:
    if isinstance(obj, pins._Pairs):
        return "{" + ",".join(json.dumps(str(k), ensure_ascii=False) + ":" + _dump(v)
                              for k, v in obj) + "}"
    if isinstance(obj, list):
        return "[" + ",".join(_dump(v) for v in obj) + "]"
    if isinstance(obj, _Num):
        return str.__str__(obj)
    return json.dumps(obj, ensure_ascii=False)


def _parse(text: str):
    return json.loads(text, object_pairs_hook=pins._pairs, parse_float=_Num, parse_int=_Num,
                      parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))


def _strings(obj, out: list[str]) -> None:
    if isinstance(obj, pins._Pairs):
        for k, v in obj:
            out.append(str(k))
            _strings(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _strings(v, out)
    elif isinstance(obj, str) and not isinstance(obj, _Num):
        out.append(obj)


def rewrite_token_response(body: bytes | None, issue) -> tuple[bytes | None, list[str]]:
    """Replace every credential in a token endpoint's JSON response with a placeholder.

    issue(real) -> placeholder. Credentials: string values >= pins.MIN_LEN under a key
    redact.is_sensitive() matches, at any depth (pins.token_values pins the top-level ones);
    a string anywhere equal to one of them is replaced too. Every other byte of meaning is
    kept (numbers keep their source text). Returns (new body, real values replaced); the body
    is returned unchanged when there is nothing to replace. Raises RewriteError when the body
    can't be checked (not UTF-8, not JSON) or a real value would survive (e.g. inside a longer
    string): the caller must then refuse the response.
    """
    if not body:
        return body, []
    try:
        text = body.decode("utf-8")
        obj = _parse(text)
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise RewriteError(f"token response is not JSON ({type(e).__name__})") from None
    reals: list[str] = []

    def collect(o):
        if isinstance(o, pins._Pairs):
            for k, v in o:
                if isinstance(v, str) and not isinstance(v, _Num) and len(v) >= pins.MIN_LEN \
                        and redact.is_sensitive(str(k)):
                    reals.append(v)
                else:
                    collect(v)
        elif isinstance(o, list):
            for v in o:
                collect(v)

    collect(obj)
    reals = list(dict.fromkeys(reals))
    if not reals:
        return body, []
    mapping = {r: issue(r) for r in reals}

    def swap(o):
        if isinstance(o, pins._Pairs):
            return pins._Pairs((k, swap(v)) for k, v in o)
        if isinstance(o, list):
            return [swap(v) for v in o]
        if isinstance(o, str) and not isinstance(o, _Num) and o in mapping:
            return mapping[o]
        return o

    new = swap(obj)
    out = _dump(new)
    left: list[str] = []
    _strings(_parse(out), left)
    if any(r in s for s in left for r in reals):
        raise RewriteError("a credential occurs inside another value")
    return out.encode("utf-8"), reals


# --------------------------------------------------------------------- request substitution

def credential_header(name: str) -> bool:
    """Headers whose value may be a credential and may be substituted: Authorization,
    Cookie and names like x-api-key, x-auth-token, private-token, api-key."""
    n = name.strip().lower().replace("_", "-")
    if n in ("authorization", "cookie"):
        return True
    if n in ("proxy-authorization", "host", ":authority"):
        return False
    return redact.is_sensitive(n) or bool(
        re.search(r"(^|-)(api-?key|key|token|auth|secret|password|credential)s?($|-)", n))


def _sub_token(tok: str, resolve, subs: list) -> str | None:
    """Real value for tok, or None. Records (info, real) in subs."""
    if not tok:
        return None
    r = resolve(tok)
    if r is None:
        return None
    real, info = r
    if not isinstance(real, str) or not _HEADER_SAFE_RE.fullmatch(real):
        return None
    subs.append((info, real))
    return real


def _sub_basic(rest: str, resolve, subs: list) -> tuple[str, bool] | None:
    """Basic credentials with a placeholder as user and/or password. Returns (new base64,
    fully substituted: every non-empty part was a placeholder) or None if nothing changed."""
    try:
        raw = base64.b64decode(rest.strip(), validate=True).decode("utf-8")
    except (binascii.Error, ValueError):
        return None
    user, sep, pw = raw.partition(":")
    n0 = len(subs)
    u2 = _sub_token(user, resolve, subs)
    p2 = _sub_token(pw, resolve, subs) if sep else None
    if len(subs) == n0:
        return None
    full = (not user or u2 is not None) and (not pw or p2 is not None)
    new = (u2 if u2 is not None else user) + sep + (p2 if p2 is not None else pw)
    return base64.b64encode(new.encode("utf-8")).decode("ascii"), full


def substitute_header(name: str, value: str, resolve):
    """One header. Returns (new value, subs, trusted) or None when nothing was substituted.
    subs: [(info, real)]. trusted: the credentials pins.header_credentials will see in the
    new value that consist only of substituted material."""
    if not credential_header(name):
        return None
    n = name.strip().lower()
    subs: list = []
    trusted: list[str] = []
    v = value.strip()
    if n == "cookie":
        parts, changed = [], False
        for part in value.split(";"):
            k, sep, cv = part.partition("=")
            real = _sub_token(cv.strip(), resolve, subs) if sep else None
            if real is not None:
                lead = part[:len(part) - len(part.lstrip())]
                parts.append(f"{lead}{k.strip()}={real}")
                trusted.append(real)
                changed = True
            else:
                parts.append(part)
        return (";".join(parts), subs, trusted) if changed else None
    scheme, sp, rest = v.partition(" ")
    if sp and rest.strip() and scheme.lower() == "basic":
        r = _sub_basic(rest, resolve, subs)
        if r is None:
            return None
        new = f"{scheme} {r[0]}"
        if r[1]:
            trusted.append(new)           # header_credentials: the whole Basic value
        return new, subs, trusted
    if sp and rest.strip() and " " not in rest.strip():
        real = _sub_token(rest.strip(), resolve, subs)     # Bearer X, token X, ...
        if real is None:
            return None
        new = f"{scheme} {real}"
        trusted.append(real if scheme.lower() == "bearer" else new)
        return new, subs, trusted
    real = _sub_token(v, resolve, subs)                    # bare value
    if real is None:
        return None
    trusted.append(real)
    return real, subs, trusted


def substitute_lineage_body(body: bytes | None, resolve) -> tuple[bytes, list] | None:
    """Token endpoint request body: substitute the refresh / token-exchange credential field
    (pins.LINEAGE_GRANTS values), and nothing else. Only for an unambiguous body: a single
    JSON object or a strict form, the field present once, its placeholder written literally
    exactly once in the raw body. Returns (new body, [(info, real)]) or None (leave as is)."""
    if not body:
        return None
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return None
    fields = _fields(text)
    if fields is None:
        return None
    is_json = fields[0]
    subs: list = []
    expect: dict[str, str] = {}
    for key in sorted(set(pins.LINEAGE_GRANTS.values())):
        vals = [v for k, v in fields[1] if k == key]
        if not vals:
            continue
        if len(vals) != 1 or not isinstance(vals[0], str) or text.count(vals[0]) != 1:
            return None                   # duplicate, escaped or repeated: ambiguous
        real = _sub_token(vals[0], resolve, subs)
        if real is None:
            continue
        old = f'"{vals[0]}"' if is_json else vals[0]
        enc = json.dumps(real, ensure_ascii=False) if is_json else quote(real, safe="")
        if text.count(old) != 1:
            return None
        text = text.replace(old, enc)
        expect[key] = real
    if not subs:
        return None
    # The single literal occurrence must have been the field itself (not a look-alike
    # elsewhere while the field was percent- or \u-encoded): check the result.
    after = _fields(text)
    if after is None or after[0] != is_json:
        return None
    for key, real in expect.items():
        if [v for k, v in after[1] if k == key] != [real]:
            return None
    return text.encode("utf-8"), subs


def _fields(text: str) -> tuple[bool, list] | None:
    """(is_json, top-level fields with normalized keys, duplicates kept) of a JSON-object or
    strict form body; None for anything else."""
    try:
        obj = json.loads(text, object_pairs_hook=pins._pairs)
    except ValueError:
        try:
            return False, [(pins._norm_key(k), v) for k, v in
                           parse_qsl(text, keep_blank_values=True, strict_parsing=True)]
        except ValueError:
            return None
    if not isinstance(obj, pins._Pairs):
        return None
    return True, [(pins._norm_key(str(k)), v) for k, v in obj]


# -------------------------------------------------------------------------- static secrets

def host_matches(pattern: str, host: str) -> bool:
    """Same matching as a policy rule: "*.example.com" = any subdomain (not the apex)."""
    host = policy.norm_host(host)
    if pattern.startswith("*."):
        return host.endswith(pattern[1:])
    return host == pattern


def parse_secret(text: str) -> tuple[list[str], str]:
    """secrets/NAME: {"hosts": ["api.example.com", "*.example.org"], "value": "..."}"""
    obj = json.loads(text)
    if not isinstance(obj, dict) or set(obj) - {"hosts", "value", "version"}:
        raise ValueError("expected {\"hosts\": [...], \"value\": \"...\"}")
    hosts, value = obj.get("hosts"), obj.get("value")
    if not isinstance(hosts, list) or not hosts or not all(isinstance(h, str) for h in hosts):
        raise ValueError("hosts must be a non-empty list of host names")
    out = []
    for h in hosts:
        h = policy.norm_host(h)
        if not policy._HOST_RE.fullmatch(h) or h.rsplit(".", 1)[-1].isdigit():
            raise ValueError(f"invalid host {h!r}")
        out.append(h)
    if not isinstance(value, str) or not value or len(value) > SECRET_MAX \
            or not _HEADER_SAFE_RE.fullmatch(value):
        raise ValueError("value must be 1-8192 visible ASCII characters")
    return out, value


class SecretStore:
    """Host-written secrets in a directory (read-only mount), one JSON file per NAME. The
    directory is re-read when any file's (inode, mtime, ctime, size) or the listing changes.
    An unreadable or invalid file disables that secret (reported once per version); an
    unreadable directory disables all of them. Never raises."""

    def __init__(self, path: str, on_error=None):
        self.path = path
        self.on_error = on_error or (lambda msg: None)
        self._lock = threading.Lock()
        self._key: object = object()
        self.secrets: dict[str, tuple[list[str], str]] = {}

    def _listing(self):
        try:
            names = sorted(e for e in os.listdir(self.path) if not e.startswith("."))
        except FileNotFoundError:
            return ("missing",), []
        except OSError as e:
            return ("error", type(e).__name__), None
        key = []
        for n in names:
            try:
                key.append((n, policy._fingerprint(os.stat(os.path.join(self.path, n)))))
            except OSError as e:
                key.append((n, ("error", type(e).__name__)))
        return tuple(key), names

    def _report(self, msg: str) -> None:
        try:
            self.on_error(msg)
        except Exception:
            pass

    def _reload(self) -> None:
        key, names = self._listing()
        if key == self._key:
            return
        self._key = key
        loaded: dict[str, tuple[list[str], str]] = {}
        if names is None:
            self._report(f"{self.path}: cannot list the secrets directory; no secrets substituted")
        for n in names or []:
            if not SECRET_NAME_RE.fullmatch(n):
                self._report(f"{self.path}/{n}: ignored (names are [A-Za-z0-9_]{{1,40}})")
                continue
            try:
                with open(os.path.join(self.path, n), "rb") as f:
                    loaded[n] = parse_secret(f.read(65536).decode("utf-8"))
            except (OSError, ValueError, UnicodeDecodeError) as e:
                self._report(f"{self.path}/{n}: unusable ({type(e).__name__}: {str(e)[:120]}); not substituted")
        self.secrets = loaded

    def lookup(self, token: str, host: str) -> tuple[str, str] | None:
        """(name, value) when token is portunus-secret-NAME and host is one of its hosts."""
        if not token.startswith(SECRET_PREFIX):
            return None
        name = token[len(SECRET_PREFIX):]
        if not SECRET_NAME_RE.fullmatch(name):
            return None
        with self._lock:
            self._reload()
            s = self.secrets.get(name)
        if s is None or not any(host_matches(p, host) for p in s[0]):
            return None
        return name, s[1]
