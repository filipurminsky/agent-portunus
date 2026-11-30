"""Credential redaction for the audit log. Stdlib only (no mitmproxy), so it tests on the host.

Values of credential-looking keys are replaced with "<redacted len=N>" in:
  - URL query strings            (redact_query / redact_url)
  - JSON bodies, nested          (redact_json)
  - form bodies                  (redact_query on the body)
  - anything else textual        (redact_text: JSON-ish "key": "value" and key=value pairs;
                                  also covers truncated JSON and SSE "data:" lines)

Key matching is case-insensitive, and "-" counts as "_" (so "api-key" == "api_key").
"""
from __future__ import annotations

import json
import re
from urllib.parse import unquote_plus

SENSITIVE_KEYS = frozenset({
    "access_token", "refresh_token", "id_token", "token", "client_secret", "code",
    "code_verifier", "password", "api_key", "apikey", "key", "secret", "session",
    "assertion", "raw_key",
    # Signed URLs: GitHub release assets (?jwt=), Azure SAS (?sig=), S3 presigned
    # (X-Amz-Signature, X-Amz-Credential), GCS (X-Goog-Signature), CloudFront (Signature).
    "jwt", "sig", "signature", "credential",
})
# Compound names like "github_token", "x_api_key", "db_password", "client_assertion",
# "x_amz_signature", "x_goog_credential".
SENSITIVE_SUFFIXES = ("_token", "_secret", "_password", "_api_key", "_apikey", "_assertion",
                      "_jwt", "_signature", "_credential")


def is_sensitive(key: str) -> bool:
    k = key.strip().lower().replace("-", "_")
    return k in SENSITIVE_KEYS or k.endswith(SENSITIVE_SUFFIXES)


def mask(value) -> str:
    if not isinstance(value, str):
        value = json.dumps(value, ensure_ascii=False, default=str)
    return f"<redacted len={len(value)}>"


def _split_pair(part: str) -> tuple[str, str | None]:
    k, sep, v = part.partition("=")
    return k, (v if sep else None)


def redact_query(query: str) -> tuple[str, list[str]]:
    """Redact sensitive values in an application/x-www-form-urlencoded string.

    Returns (redacted string, decoded key names in order). Non-sensitive pairs are kept
    byte-for-byte; sensitive ones become key=<redacted len=N> (N = length of the raw value).
    """
    out, keys = [], []
    for part in query.split("&"):
        if not part:
            out.append(part)
            continue
        k, v = _split_pair(part)
        name = unquote_plus(k)
        keys.append(name)
        if v is not None and is_sensitive(name):
            out.append(f"{k}={mask(v)}")
        else:
            out.append(part)
    return "&".join(out), keys


def redact_url(url: str, keep_query: bool) -> tuple[str, list[str]]:
    """Returns (url for the log, query key names).

    keep_query=False drops the query string and fragment entirely; keep_query=True keeps
    both with sensitive values redacted (OAuth implicit flows put tokens in the fragment).
    The query key names are returned either way.
    """
    url, hsep, frag = url.partition("#")
    base, sep, query = url.partition("?")
    redacted, keys = redact_query(query) if sep else ("", [])
    if not keep_query:
        return base, keys
    out = f"{base}?{redacted}" if sep else base
    return out + (f"#{redact_query(frag)[0]}" if hsep else ""), keys


def redact_json(obj):
    """Recursively redact values of sensitive keys in parsed JSON."""
    if isinstance(obj, dict):
        return {k: (mask(v) if is_sensitive(str(k)) and v is not None else redact_json(v))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_json(v) for v in obj]
    if isinstance(obj, str) and "=" in obj:
        return _FORM_RE.sub(_sub_form, obj)  # e.g. a redirect URL carrying ?code=...
    return obj


# "key": "value"  (JSON string values; also inside truncated / embedded JSON)
# (a value cut off by truncation at the end of the text counts too)
_JSON_STR_RE = re.compile(r'"([A-Za-z0-9_.-]{1,64})"(\s*:\s*)"((?:[^"\\]|\\.)*)(?:"|\\?\Z)')
# "key": 12345  (non-string scalars)
_JSON_NUM_RE = re.compile(r'"([A-Za-z0-9_.-]{1,64})"(\s*:\s*)(-?[0-9][0-9.eE+-]*|true|false)')
# key=value  (form-ish fragments, URLs embedded in text)
_FORM_RE = re.compile(r"(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{1,64})=([^&\s\"'<>]*)")


def _sub_json(m: re.Match) -> str:
    if not is_sensitive(m.group(1)):
        return m.group(0)
    return f'"{m.group(1)}"{m.group(2)}"{mask(m.group(3))}"'


def _sub_form(m: re.Match) -> str:
    if not is_sensitive(m.group(1)):
        return m.group(0)
    return f"{m.group(1)}={mask(m.group(2))}"


def redact_text(text: str) -> str:
    """Best-effort redaction for unstructured or truncated text."""
    text = _JSON_STR_RE.sub(_sub_json, text)
    text = _JSON_NUM_RE.sub(_sub_json, text)
    return _FORM_RE.sub(_sub_form, text)


def redact_body_text(text: str, ctype: str) -> str:
    """Redact a decoded body by content type, falling back to redact_text."""
    ct = ctype.lower()
    if "json" in ct:
        try:
            return json.dumps(redact_json(json.loads(text)), ensure_ascii=False)
        except ValueError:
            pass  # truncated or not really JSON
    elif "x-www-form-urlencoded" in ct:
        return redact_query(text)[0]
    return redact_text(text)
