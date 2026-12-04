"""Credential pinning for AI-provider hosts. Stdlib only (no mitmproxy), so it tests on the host.

Threat: a prompt-injected agent sends workspace data to the provider API with *someone
else's* credentials (an attacker's API key or OAuth token). The policy can't tell accounts
apart: /v1/messages is the same path for your account and theirs.

Rule: a request to a pinned host (PINNED_DOMAINS and their subdomains) may carry credentials
(Authorization, *-api-key headers, session cookies, any header value that looks like a
provider key) only if the SHA-256 of each one is pinned. Requests without credentials pass:
login bootstrap needs them, and the provider rejects anything account-bound without one.

Pins are learned two ways:
  window   while the host-opened login window is open (`sandbox login`: policy/pin-window
           holds an expiry epoch), every credential sent to a pinned host, and every token a
           token endpoint returns, is pinned.
  lineage  outside the window, tokens returned by a TOKEN_ENDPOINT are pinned only when the
           request is unambiguously one of the grants in LINEAGE_GRANTS, authenticated by
           a pinned credential (see lineage_ok): a refresh with your refresh token, or a token
           exchange with your token as subject_token, or (header-authenticated endpoints)
           pinned Authorization only. Any other grant, any extra credential field (whatever
           its length or name: code, device_code, client_secret...), credentials in the query,
           a duplicate field or an unparsable body: nothing is learned. The request still goes
           through; the tokens it returns are simply refused later. Never "every value I can
           see is pinned": the agent can read your pinned tokens and add its own next to them.
           Only token endpoints are learned from: other responses can carry content the agent
           chose (e.g. an uploaded file), which must never become a credential.

Only hashes are stored (state/pins.json, 0600, mounted into the proxy only). Tokens never
reach disk or the audit log; the log shows the first 12 hex digits of the hash.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qsl

import redact

# Every host that issues or accepts credentials for these providers, including subdomains.
PINNED_DOMAINS = ("anthropic.com", "claude.ai", "claude.com", "openai.com", "chatgpt.com")

# (host, path) pairs that return new credentials. POST only.
TOKEN_ENDPOINTS = frozenset({
    ("platform.claude.com", "/v1/oauth/token"),      # Claude OAuth code exchange / refresh
    ("console.anthropic.com", "/v1/oauth/token"),    # older Claude OAuth endpoint
    ("api.anthropic.com", "/api/oauth/claude_cli/create_api_key"),  # Console (API billing) login
    ("auth.openai.com", "/oauth/token"),             # Codex: code exchange, refresh, token exchange
})
# Token endpoints authenticated by the Authorization header (no grant in the body).
HEADER_AUTH_TOKEN_ENDPOINTS = frozenset({
    ("api.anthropic.com", "/api/oauth/claude_cli/create_api_key"),
})
# grant_type -> the one body field that authenticates it (and must be pinned).
LINEAGE_GRANTS = {
    "refresh_token": "refresh_token",
    "urn:ietf:params:oauth:grant-type:token-exchange": "subject_token",
}
# Body keys allowed next to the grant's credential although redact.is_sensitive() matches
# them, because they never carry a credential (Codex: requested_token=openai-api-key).
LINEAGE_NONCREDENTIAL_KEYS = frozenset({"requested_token"})
# Body/query values shorter than this are not credentials (e.g. requested_token=openai-api-key).
MIN_LEN = 20
# Cookies that authenticate a browser session on claude.ai / chatgpt.com.
SESSION_COOKIES = ("sessionkey", "__secure-next-auth.session-token")
_KEY_RE = re.compile(r"\bsk-[A-Za-z0-9_-]{20,}")
TTL_DAYS = 60          # pins unused this long are dropped
TOUCH_EVERY = 3600     # last-used is written at most this often per pin
WINDOW_MAX = 3600      # a window ending further in the future than this is invalid (closed)


def digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "surrogateescape")).hexdigest()


def short(token: str) -> str:
    return digest(token)[:12]


def is_pinned_host(host: str) -> bool:
    h = host.lower().rstrip(".")
    return any(h == d or h.endswith("." + d) for d in PINNED_DOMAINS)


def is_token_endpoint(host: str, method: str, path: str) -> bool:
    return method.upper() == "POST" and (host.lower(), path.split("?", 1)[0]) in TOKEN_ENDPOINTS


def header_credentials(headers) -> list[str]:
    """Credential values in request headers: iterable of (name, value) pairs."""
    out: list[str] = []
    for name, value in headers:
        n = name.strip().lower()
        v = value.strip()
        if not v:
            continue
        if n == "authorization":
            scheme, _, rest = v.partition(" ")
            out.append(rest.strip() if scheme.lower() == "bearer" and rest.strip() else v)
        elif n == "cookie":
            for part in v.split(";"):
                k, sep, cv = part.strip().partition("=")
                kl = k.strip().lower()
                if sep and cv.strip() and (kl.startswith(SESSION_COOKIES) or redact.is_sensitive(kl)
                                           or _KEY_RE.search(cv)):
                    out.append(cv.strip())
        elif redact.is_sensitive(n):
            out.append(v)
        else:
            out.extend(_KEY_RE.findall(v))
    return list(dict.fromkeys(out))


def _sensitive_json(obj, out: list[str]) -> None:
    if isinstance(obj, _Pairs):   # before list: _Pairs is a list subclass
        for k, v in obj:
            if isinstance(v, str) and redact.is_sensitive(str(k)) and len(v) >= MIN_LEN:
                out.append(v)
            else:
                _sensitive_json(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _sensitive_json(v, out)


class _Pairs(list):
    """JSON object kept as a list of pairs, so duplicate keys are all seen."""


def _pairs(items):
    return _Pairs(items)


def request_credentials(query: str, body: bytes | None) -> list[str] | None:
    """Sensitive values in the query string and body (JSON and/or form). None if the body
    can't be inspected (not UTF-8): such a request is never trusted for learning."""
    out: list[str] = []
    for k, v in parse_qsl(query, keep_blank_values=True):
        if redact.is_sensitive(k) and len(v) >= MIN_LEN:
            out.append(v)
    if body:
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            return None
        try:
            _sensitive_json(json.loads(text, object_pairs_hook=_pairs), out)
        except ValueError:
            pass
        # Also as a form, whatever the content type says: the server may parse it that way.
        for k, v in parse_qsl(text, keep_blank_values=True):
            if redact.is_sensitive(k) and len(v) >= MIN_LEN:
                out.append(v)
    return list(dict.fromkeys(out))


def _norm_key(k: str) -> str:
    return k.strip().lower().replace("-", "_")


def _body_fields(body: bytes | None) -> list[tuple[str, object]] | None:
    """Top-level fields of a JSON-object or form body, duplicates kept. None if the body is
    neither (or not UTF-8): the server's reading of it can't be predicted."""
    if not body:
        return []
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return None
    try:
        obj = json.loads(text, object_pairs_hook=_pairs)
    except ValueError:
        obj = None
    if isinstance(obj, _Pairs):
        return [(_norm_key(str(k)), v) for k, v in obj]
    if obj is not None:
        return None                       # JSON, but not an object
    try:
        return [(_norm_key(k), v) for k, v in parse_qsl(text, keep_blank_values=True,
                                                        strict_parsing=True)]
    except ValueError:
        return None


def lineage_ok(host: str, method: str, path: str, header_creds: list[str], body: bytes | None,
               is_pinned) -> bool:
    """May the tokens this token-endpoint request returns be pinned without a login window?
    Only for an unambiguous refresh / token exchange authenticated by a pinned credential."""
    base, _, query = path.partition("?")
    host = host.lower()
    if method.upper() != "POST" or (host, base) not in TOKEN_ENDPOINTS:
        return False
    q = [_norm_key(k) for k, _ in parse_qsl(query, keep_blank_values=True)]
    if any(k == "grant_type" or redact.is_sensitive(k) for k in q):
        return False                      # credentials or grants in the URL: ambiguous
    if not all(is_pinned(c) for c in header_creds):
        return False
    fields = _body_fields(body)
    if fields is None:
        return False
    # Credential-like fields: redact's list plus any *_code (device_code, user_code, ...).
    sensitive = [(k, v) for k, v in fields
                 if (redact.is_sensitive(k) or k.endswith("_code"))
                 and k not in LINEAGE_NONCREDENTIAL_KEYS]
    if (host, base) in HEADER_AUTH_TOKEN_ENDPOINTS:
        return bool(header_creds) and not sensitive and not any(k == "grant_type" for k, _ in fields)
    grants = [v for k, v in fields if k == "grant_type"]
    if len(grants) != 1 or not isinstance(grants[0], str):
        return False
    cred_key = LINEAGE_GRANTS.get(grants[0])
    if cred_key is None:
        return False                      # e.g. authorization_code, device_code: window only
    if len(sensitive) != 1 or sensitive[0][0] != cred_key:
        return False                      # exactly the grant's own credential, nothing else
    cred = sensitive[0][1]
    return isinstance(cred, str) and bool(cred) and is_pinned(cred)


def token_values(body: bytes | None) -> list[str]:
    """Credentials in a token endpoint's JSON response (top-level keys only)."""
    if not body:
        return []
    try:
        obj = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return []
    if not isinstance(obj, dict):
        return []
    return [v for k, v in obj.items()
            if isinstance(v, str) and len(v) >= MIN_LEN
            and redact.is_sensitive(str(k))]   # same classification as the log redactor


class LoginWindow:
    """policy/pin-window: one integer, the epoch second the window closes. Read on every
    call (no caching). Missing, unreadable, malformed, past, or more than WINDOW_MAX ahead
    means closed."""

    def __init__(self, path: str):
        self.path = path

    def until(self, now: float | None = None) -> int | None:
        now = time.time() if now is None else now
        try:
            with open(self.path, "rb") as f:
                raw = f.read(64)
            end = int(raw.decode("ascii").strip())
        except (OSError, ValueError, UnicodeDecodeError):
            return None
        return end if now < end <= now + WINDOW_MAX else None

    def is_open(self, now: float | None = None) -> bool:
        return self.until(now) is not None


class PinStore:
    """Pinned credential hashes, persisted atomically to a JSON file (0600).

    {"version": 1, "pins": {"<sha256>": {"first": ts, "last": ts, "how": "window|lineage",
                                         "host": "..."}}}
    A missing file is an empty store. A corrupt one is reported via on_error and treated as
    empty (deny until the next login); it is replaced on the next save.
    """

    def __init__(self, path: str, on_error=None):
        self.path = path
        self.on_error = on_error or (lambda msg: None)
        self._lock = threading.Lock()
        self.pins: dict[str, dict] = {}
        self._load()

    def _load(self) -> None:
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            pins = data["pins"]
            if not isinstance(pins, dict):
                raise ValueError("pins is not an object")
        except FileNotFoundError:
            return
        except (OSError, ValueError, KeyError, TypeError) as e:
            self.on_error(f"cannot read {self.path}: {type(e).__name__}: {e}; starting with no pins")
            return
        cutoff = time.time() - TTL_DAYS * 86400
        self.pins = {h: m for h, m in pins.items()
                     if isinstance(h, str) and re.fullmatch(r"[0-9a-f]{64}", h)
                     and isinstance(m, dict) and float(m.get("last", 0) or 0) >= cutoff}

    def _save(self) -> None:
        d = os.path.dirname(self.path) or "."
        try:
            fd, tmp = tempfile.mkstemp(prefix=".pins.", dir=d)
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump({"version": 1, "pins": self.pins}, f, indent=1, sort_keys=True)
                os.replace(tmp, self.path)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
        except OSError as e:
            # Pins stay valid in memory; they are lost on restart (re-login then).
            self.on_error(f"cannot write {self.path}: {e}")

    def has(self, token: str, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        h = digest(token)
        with self._lock:
            m = self.pins.get(h)
            if m is None:
                return False
            if float(m.get("last", 0) or 0) < now - TTL_DAYS * 86400:
                del self.pins[h]      # expired: never revived by use, dropped from disk too
                self._save()
                return False
            if now - float(m.get("last", 0) or 0) >= TOUCH_EVERY:
                m["last"] = int(now)
                self._save()
            return True

    def add(self, token: str, how: str, host: str, now: float | None = None) -> bool:
        """Pin token; returns True if it was new."""
        now = int(time.time() if now is None else now)
        h = digest(token)
        with self._lock:
            if h in self.pins:
                self.pins[h]["last"] = now
                return False
            self.pins[h] = {"first": now, "last": now, "how": how, "host": host}
            self._save()
            return True

    def __len__(self) -> int:
        return len(self.pins)


# Token alphabets: base64url (Anthropic / OpenAI keys and tokens), JWTs and base64 (with
# dots, slashes, plus), and the same with "=" padding. Each maximal run is a candidate, so a
# token is found whatever surrounds it (quotes, "key=", "Bearer ").
_CANDIDATE_RES = tuple(re.compile(r"[%s]{%d,}" % (chars, MIN_LEN)) for chars in
                       ("A-Za-z0-9_-", "A-Za-z0-9._~+/-", "A-Za-z0-9._~+/=-"))


def find_pinned(text: str, hashes) -> list[str]:
    """Digests of pinned credentials that occur verbatim in text (e.g. a diff about to be
    pushed). Finds plain copies only: an encoded or split token is not found."""
    found: list[str] = []
    for rx in _CANDIDATE_RES:
        for m in rx.finditer(text):
            d = digest(m.group(0))
            if d in hashes and d not in found:
                found.append(d)
    return found


def find_pinned_cli(pins_path: str) -> int:
    """stdin: text. Prints the first 12 hex digits of each pinned credential found, one per
    line; "error<TAB>reason" (exit 2) when the pin store can't be read."""
    try:
        with open(pins_path, encoding="utf-8") as f:
            pins = json.load(f)["pins"]
            if not isinstance(pins, dict) or not all(re.fullmatch(r"[0-9a-f]{64}", h) for h in pins):
                raise ValueError("invalid credential hashes")
            hashes = set(pins)
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f"error\t{type(e).__name__}")
        return 2
    text = sys.stdin.buffer.read().decode("utf-8", "surrogateescape")
    for d in find_pinned(text, hashes):
        print(d[:12])
    return 0
