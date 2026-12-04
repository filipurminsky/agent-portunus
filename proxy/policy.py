"""Strict egress policy: parser, matcher, live file reloaders, and a small CLI.

Policy file format (one rule per line, '#' starts a comment):

    [group-name]            # label for following rules; "[group-name] off" disables them
    HOST  METHODS  [PATH_GLOB ...]

HOST       exact hostname ("github.com" does NOT include subdomains),
           or "*.example.com" (any subdomain, not the apex)
METHODS    comma list (GET,HEAD,POST,PUT,PATCH,DELETE,OPTIONS) or "*" for any
PATH_GLOB  matched against the percent-decoded path without query string;
           "*" matches within one path segment, "**" across segments; default "/**"
until=N    optional, anywhere after METHODS: the rule is a temporary one and stops matching
           at epoch second N, on the proxy's clock, checked on every request (`sandbox allow
           --for 30m`). N more than 7 days ahead when the file is read is an error; a rule
           that has expired is kept but never matches.

A request is allowed when any enabled rule for its host matches its method and path.
Everything else is denied.

Two files are merged (rules are a union): policy/strict.policy (shipped, committed) and
policy/local.policy (optional, gitignored: your own hosts, `sandbox allow`). Each keeps its
own last good version; a missing local.policy just adds nothing. "[group] off" only
affects rules in the same file.

CLI:
    python3 policy.py --check FILE [FILE...]
    python3 policy.py --test FILE [FILE...] METHOD URL
                                      strict verdict (Policy.check_url, the same as GET
                                      http://sandbox-mode.invalid/check): exit 0 ALLOW, 2 DENY,
                                      64 bad METHOD / URL
    python3 policy.py --temporary FILE [FILE...]
                                      temporary rules still in force, one per line:
                                      "HOST METHODS GLOBS<TAB>SECONDS LEFT"
    python3 policy.py --mode FILE [ENDED]
                                      effective mode of a policy/mode file (with its sibling
                                      mode-until): prints "log<TAB>ends in N min" (or "no end"),
                                      "strict", or "strict<TAB>reason" when it fell back to
                                      strict (missing, unreadable, invalid UTF-8, empty,
                                      unrecognized value, log mode expired or without a valid
                                      expiry, or ended from the sandbox: ENDED is
                                      state/mode-ended). Always exits 0.
"""
from __future__ import annotations

import ipaddress
import os
import re
import sys
import time
from dataclasses import dataclass
from urllib.parse import parse_qsl, unquote, urlsplit

VALID_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
MODES = ("log", "strict")
# Log mode ends on its own: policy/mode-until holds the epoch second it ends ("never": no
# end, an explicit choice). Missing, malformed, past, or more than UNTIL_MAX ahead -> strict.
UNTIL_NAME = "mode-until"
UNTIL_MAX = 7 * 86400
# A temporary rule's "until=EPOCH" token (sandbox allow --for), same 7-day cap.
_RULE_UNTIL_RE = re.compile(r"until=([0-9]{1,12})")

_HOST_RE = re.compile(r"(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+")
_GROUP_RE = re.compile(r"\[([A-Za-z0-9_.-]+)\](?:\s+(on|off))?")


def norm_host(host: str) -> str:
    return host.strip().lower().rstrip(".")


def glob_to_regex(glob: str) -> re.Pattern:
    out, i = [], 0
    while i < len(glob):
        if glob.startswith("**", i):
            out.append(".*")
            i += 2
        elif glob[i] == "*":
            out.append("[^/]*")
            i += 1
        else:
            out.append(re.escape(glob[i]))
            i += 1
    return re.compile("".join(out) + r"\Z")


def norm_path(path: str) -> str | None:
    """Strip the query, percent-decode once. Returns None for dot-segment tricks."""
    path = path.split("?", 1)[0].split("#", 1)[0] or "/"
    decoded = unquote(path)
    if not decoded.startswith("/"):
        decoded = "/" + decoded
    segments = decoded.split("/")
    if any(s in (".", "..") for s in segments) or "\\" in decoded:
        return None
    return decoded


@dataclass(frozen=True)
class Rule:
    group: str
    line: int
    host: str
    methods: frozenset | None  # None = any method
    globs: tuple[str, ...]
    regexes: tuple[re.Pattern, ...]
    source: str = ""   # file name, for verdict reasons when several files are merged
    until: int | None = None   # temporary rule: matches only before this epoch second

    def active(self, now: float) -> bool:
        return self.until is None or now < self.until

    def host_matches(self, host: str) -> bool:
        if self.host.startswith("*."):
            return host.endswith(self.host[1:])
        return host == self.host

    def describe(self) -> str:
        m = "*" if self.methods is None else ",".join(sorted(self.methods))
        return f"{m} {' '.join(self.globs)}"


def parse(text: str, source: str = "", now: float | None = None,
          ) -> tuple[list[Rule], list[str], dict[str, bool]]:
    """Returns (enabled rules, errors, {group: enabled})."""
    now = time.time() if now is None else now
    rules: list[Rule] = []
    errors: list[str] = []
    groups: dict[str, bool] = {}
    group, enabled = "default", True
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            m = _GROUP_RE.fullmatch(line)
            if not m:
                errors.append(f"line {n}: bad group header {line!r} (expected [name] or [name] off)")
                continue
            group, enabled = m.group(1), m.group(2) != "off"
            groups[group] = enabled
            continue
        parts = line.split()
        if len(parts) < 2:
            errors.append(f"line {n}: expected 'HOST METHODS [PATHS...]', got {line!r}")
            continue
        host, methods_s, rest = norm_host(parts[0]), parts[1], parts[2:]
        until_tokens = [t for t in rest if t.startswith("until=")]
        globs = [t for t in rest if not t.startswith("until=")] or ["/**"]
        until = None
        if until_tokens:
            m = _RULE_UNTIL_RE.fullmatch(until_tokens[0])
            if len(until_tokens) > 1 or not m:
                errors.append(f"line {n}: expected one until=EPOCH_SECONDS, got {until_tokens}")
                continue
            until = int(m.group(1))
            if until > now + UNTIL_MAX:
                errors.append(f"line {n}: until={until} is more than 7 days ahead")
                continue
        if not _HOST_RE.fullmatch(host) or host.rsplit(".", 1)[-1].isdigit():
            errors.append(f"line {n}: invalid host {parts[0]!r} (hostnames only, no IPs)")
            continue
        if methods_s == "*":
            methods = None
        else:
            ms = {m.strip().upper() for m in methods_s.split(",") if m.strip()}
            bad = ms - VALID_METHODS
            if not ms or bad:
                errors.append(f"line {n}: invalid method(s) {sorted(bad) or methods_s!r}")
                continue
            methods = frozenset(ms)
        bad_globs = [g for g in globs if not g.startswith("/")]
        if bad_globs:
            errors.append(f"line {n}: path globs must start with '/': {bad_globs}")
            continue
        groups.setdefault(group, enabled)
        if enabled:
            rules.append(Rule(group, n, host, methods, tuple(globs),
                              tuple(glob_to_regex(g) for g in globs), source, until))
    return rules, errors, groups


class Policy:
    def __init__(self, rules: list[Rule] | None = None, groups: dict[str, bool] | None = None):
        self.rules = rules or []
        self.groups = groups or {}

    def rules_for(self, host: str, now: float | None = None) -> list[Rule]:
        """The host's rules in force now: temporary rules drop out when they expire, on
        this (the proxy's) clock, without any file change."""
        host, now = norm_host(host), time.time() if now is None else now
        return [r for r in self.rules if r.host_matches(host) and r.active(now)]

    def host_known(self, host: str, now: float | None = None) -> bool:
        return bool(self.rules_for(host, now))

    def temporary(self, now: float | None = None) -> list[tuple[Rule, int]]:
        """Temporary rules still in force, with the seconds left."""
        now = time.time() if now is None else now
        return [(r, int(r.until - now)) for r in self.rules
                if r.until is not None and r.active(now)]

    def check(self, host: str, method: str, path: str,
              now: float | None = None) -> tuple[bool, str]:
        host, method = norm_host(host), method.upper()
        now = time.time() if now is None else now
        rules = self.rules_for(host, now)
        if not rules:
            expired = any(r.host_matches(host) for r in self.rules)
            return False, (f"host {host} is not in the strict policy"
                           + (" (its temporary rule expired)" if expired else ""))
        p = norm_path(path)
        if p is None:
            # Query dropped: the reason is logged and a query may carry credentials.
            return False, f"suspicious path {path.partition('?')[0][:200]!r} (dot segments / backslash)"
        for r in rules:
            if r.methods is not None and method not in r.methods:
                continue
            if any(rx.match(p) for rx in r.regexes):
                left = "" if r.until is None else f", temporary: {_minutes(r.until - now)} left"
                return True, f"[{r.group}] {r.source + ' ' if r.source else ''}line {r.line}{left}"
        allowed = "; ".join(r.describe() for r in rules)
        return False, f"{method} {p} not allowed for {host} (allowed: {allowed})"

    def check_url(self, method: str, url: str, now: float | None = None) -> tuple[bool | None, str]:
        """Strict-mode verdict for METHOD URL without touching the network (no DNS, no
        connection): the scheme/port and IP-literal rules the proxy applies in strict mode,
        then check(). Returns (True, rule) / (False, reason), or (None, why) for bad input.
        What only the real request shows (resolved addresses, credentials, bodies) is not
        evaluated here."""
        method = method.upper()
        if method not in VALID_METHODS:
            return None, f"method must be one of {','.join(sorted(VALID_METHODS))}"
        if not url or len(url) > CHECK_URL_MAX or not all("!" <= c <= "~" for c in url):
            return None, (f"url must be 1-{CHECK_URL_MAX} printable ASCII characters, no spaces "
                          "(percent-encode the rest)")
        try:
            u = urlsplit(url)
            host, port = u.hostname, u.port
        except ValueError as e:
            return None, f"url does not parse ({e})"
        if not u.scheme or not host:
            return None, "url needs a scheme and a host (https://HOST/PATH)"
        scheme = u.scheme.lower()
        port = port if port is not None else {"https": 443, "http": 80}.get(scheme)
        if scheme != "https" or port != 443:
            return False, "only https on port 443 is allowed in strict mode"
        if is_ip_literal(host):
            return False, "IP literal destinations are not allowed in strict mode"
        ok, why = self.check(host, method, (u.path or "/") + ("?" + u.query if u.query else ""), now)
        # One line: the path in a reason is percent-decoded (%0a would end the line).
        return ok, "".join(c if c.isprintable() else "?" for c in why)

    def render(self, now: float | None = None, mode: str | None = None) -> str:
        """The rules in force now, in the policy file syntax, for the agent to read
        (GET http://sandbox-mode.invalid/policy). Only rules: no comment from the files is
        copied (they may hold notes not meant for the agent). Rules of groups that are off
        were never loaded; expired temporary rules are left out, the others say how long
        they have left. Grouped by source file and group, in file order. At most RENDER_MAX
        characters (whole lines, then a truncation note)."""
        now = time.time() if now is None else now
        out = []
        if mode is not None:
            out.append(f"# mode: {mode}")
        out += [
            "# Strict mode allows only these rules, only https on port 443, by hostname (no IP"
            " literals); private addresses are always refused, and pinned-credential and"
            " model-API-guard checks also apply.",
            "# HOST METHODS [PATH_GLOBS]: *.example.com = any subdomain; in paths * = one"
            " segment, ** = any; default /**. Check one: GET /check?method=GET&url=https://HOST/PATH",
        ]
        where: tuple[str, str] | None = None
        for r in self.rules:
            if not r.active(now):
                continue
            if where is None or r.source != where[0]:
                out += ["", f"# from {r.source}"] if r.source else [""]
            if (r.source, r.group) != where:
                out.append(f"[{r.group}]")
                where = (r.source, r.group)
            line = f"{r.host} {r.describe()}"
            if r.until is not None:
                line += f"  # temporary: {_minutes(r.until - now)} left"
            out.append(line)
        if where is None:
            out += ["", "# no rules in force: strict mode denies everything"]
        text, size = [], 0
        for line in out:
            size += len(line) + 1
            if size > RENDER_MAX:
                text.append("# ... truncated (too many rules); ask with /check")
                break
            text.append(line)
        return "\n".join(text) + "\n"


CHECK_URL_MAX = 2048
RENDER_MAX = 256 * 1024
CHECK_USAGE = ("usage: GET http://sandbox-mode.invalid/check?method=METHOD&url=URL"
               " (URL percent-encoded, e.g. curl -sG --data-urlencode url=https://host/path"
               " -d method=GET http://sandbox-mode.invalid/check)")


def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def parse_check_query(query: str) -> tuple[str, str] | None:
    """The query of GET /check: exactly method=... and url=..., each once, nothing else.
    Returns (method, url), or None (the caller answers 400 with CHECK_USAGE)."""
    if len(query) > 3 * CHECK_URL_MAX + 64:
        return None
    try:
        pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=True, max_num_fields=2)
    except ValueError:
        return None
    keys = [k for k, _ in pairs]
    if sorted(keys) != ["method", "url"]:
        return None
    d = dict(pairs)
    return d["method"], d["url"]


def _minutes(seconds: float) -> str:
    return f"{max(1, round(seconds / 60))} min"


def _fingerprint(st: os.stat_result) -> tuple:
    # ctime too, so a chmod that makes an unreadable file readable is noticed.
    return (st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)


class _Watched:
    """Re-reads a file only when its (inode, mtime, ctime, size) fingerprint changes.

    The fingerprint of the content actually read comes from fstat() on the open file,
    so a file replaced between the check and the read is simply read again next time.
    """

    _MISSING = ("missing",)

    def __init__(self, path: str):
        self.path = path
        self._key: object = object()  # never equal to a real fingerprint: first get() reads

    def _current_key(self) -> object:
        try:
            return _fingerprint(os.stat(self.path))
        except FileNotFoundError:
            return self._MISSING
        except OSError as e:
            return ("stat-error", type(e).__name__, str(e))

    def _read(self) -> tuple[object, str | None, str | None]:
        """Returns (fingerprint, text, error). text is None when the read/decode failed."""
        try:
            with open(self.path, "rb") as f:
                key = _fingerprint(os.fstat(f.fileno()))
                raw = f.read()
        except FileNotFoundError:
            return self._MISSING, None, f"{self.path} not found"
        except OSError as e:
            return self._current_key(), None, f"{self.path}: cannot read: {e}"
        try:
            return key, raw.decode("utf-8"), None
        except UnicodeDecodeError as e:
            return key, None, f"{self.path}: invalid UTF-8 at byte {e.start}"


ENDED_REASON = "log mode ended from the sandbox"


def _ended(mode: str, reason: str | None, until_text: str | None,
           ended: tuple[str | None, ...]) -> tuple[str, str | None]:
    """The sandbox may end log mode early (never start it): state/mode-ended holds a copy of
    mode-until as it was then. While it still matches, log mode is over; a new `sandbox mode
    log` writes a new end, so it no longer matches. Only ever turns log into strict."""
    if mode == "log" and until_text is not None and until_text in ended:
        return "strict", ENDED_REASON
    return mode, reason


def read_mode(path: str, now: float | None = None,
              ended_path: str | None = None) -> tuple[str, str | None]:
    """The single parser for policy/mode, used by the proxy and (via --mode) the host.

    Returns (mode, reason). reason is None when the file says exactly "log" or "strict",
    optionally followed by one newline (what `sandbox mode` writes); anything else, including
    other case or extra whitespace, means "strict" and reason says why: missing, unreadable,
    invalid UTF-8, empty, or unrecognized value. Fail closed: only canonical "log" opens egress,
    and only until the time in the sibling mode-until file (see _expire).
    """
    _, text, err = _Watched(path)._read()
    _, utext, uerr = _Watched(until_path(path))._read()
    etext = _Watched(ended_path)._read()[1] if ended_path else None
    return _ended(*_expire(*_mode_from(text, err), _until_from(utext, uerr), now), utext, (etext,))


def until_path(mode_path: str) -> str:
    return os.path.join(os.path.dirname(mode_path), UNTIL_NAME)


def _until_from(text: str | None, err: str | None) -> tuple[int | str | None, str | None]:
    """policy/mode-until: digits (epoch s) or "never", one trailing newline allowed. Returns
    (value, None), or (None, reason)."""
    if text is None:
        return None, err or "unreadable"
    value = text[:-1] if text.endswith("\n") else text
    if value == "never":
        return "never", None
    if re.fullmatch(r"[0-9]{1,12}", value):
        return int(value), None
    return None, f"{UNTIL_NAME}: unrecognized value {_ascii(value)}"


def _expire(mode: str, reason: str | None, until: tuple[int | str | None, str | None],
            now: float | None = None) -> tuple[str, str | None]:
    """Log mode holds only while mode-until is valid and in the future (at most UNTIL_MAX
    ahead, so a wrong clock or a typo can't make it practically permanent)."""
    if mode != "log":
        return mode, reason
    value, why = until
    if value == "never":
        return "log", None
    if value is None:
        return "strict", f"log mode without a valid end ({why})"
    now = time.time() if now is None else now
    if now >= value:
        return "strict", f"log mode ended at {_utc(value)}"
    if value > now + UNTIL_MAX:
        return "strict", f"log mode end {_utc(value)} is more than {UNTIL_MAX // 86400} days ahead"
    return "log", None


def _utc(epoch: int) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime(epoch))


def _mode_from(text: str | None, err: str | None) -> tuple[str, str | None]:
    if text is None:
        return "strict", err or "unreadable"
    value = text[:-1] if text.endswith("\n") else text
    if value in MODES:
        return value, None
    if not value.strip():
        return "strict", "mode file is empty"
    return "strict", f"unrecognized value {_ascii(value)}"


def _ascii(s: str, limit: int = 40) -> str:
    """Printable, single-line, bounded rendering of untrusted text for messages."""
    s = s[:limit] + ("..." if len(s) > limit else "")
    return ascii(s)


class ModeFile(_Watched):
    """Live view of policy/mode. Fails closed: the result is "log" only while the file
    exists, is readable, is valid UTF-8, and says "log", and the sibling mode-until says a
    time that hasn't passed (or "never"). Missing, unreadable, invalid UTF-8, empty, or any
    other value -> "strict" (with the reason in .reason).

    A failed read is never cached, so the next get() tries again and recovers as soon as
    the file is fixed, even if the fix doesn't change the fingerprint. The end time is
    compared with the clock on every get(), so log mode ends without any file changing.
    """

    def __init__(self, path: str, ended_path: str | None = None):
        super().__init__(path)
        self.until_file = _Watched(until_path(path))
        self.ended_file = _Watched(ended_path) if ended_path else None
        self._until_text: str | None = None
        self._ended_text: str | None = None
        self._ended_mem: str | None = None   # end_log() whose marker couldn't be written
        self.mode = "strict"
        self.reason: str | None = "not read yet"
        self._raw: tuple[str, str | None] = ("strict", "not read yet")
        self._until: tuple[int | str | None, str | None] = (None, "not read yet")

    def get(self, now: float | None = None) -> str:
        if self._current_key() != self._key:
            key, text, err = self._read()
            self._raw = _mode_from(text, err)
            # Cache only a successful read (a missing file is a stable, known state too).
            self._key = key if (text is not None or key == self._MISSING) else object()
        u = self.until_file
        if u._current_key() != u._key:
            key, text, err = u._read()
            self._until = _until_from(text, err)
            self._until_text = text
            self._ended_mem = None   # mode-until rewritten: a new `sandbox mode log`
            u._key = key if (text is not None or key == u._MISSING) else object()
        e = self.ended_file
        if e is not None and e._current_key() != e._key:
            key, text, _ = e._read()
            self._ended_text = text
            e._key = key if (text is not None or key == e._MISSING) else object()
        self.mode, self.reason = _ended(*_expire(*self._raw, self._until, now), self._until_text,
                                        (self._ended_text, self._ended_mem))
        return self.mode

    def end_log(self, now: float | None = None) -> tuple[bool, str | None]:
        """Called for the sandbox: end the current log mode (no-op when strict). Writes the
        marker atomically; if that fails, holds it in memory (until the proxy restarts).
        Returns (changed, error)."""
        if self.get(now) != "log":
            return False, None
        text = self._until_text
        err = None if self.ended_file is not None else "nowhere to save it"
        if self.ended_file is not None:
            tmp = self.ended_file.path + ".tmp"
            try:
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(text or "")
                os.replace(tmp, self.ended_file.path)
            except OSError as ex:
                err = f"{self.ended_file.path}: {ex}"
        if err:
            self._ended_mem = text
        self.get(now)
        return True, err

    def describe(self, now: float | None = None) -> str:
        """"strict", "log, ends in N min" or "log, no end" (what the mode endpoint says)."""
        if self.get(now) != "log":
            return "strict"
        value = self._until[0]
        if value == "never":
            return "log, no end"
        now = time.time() if now is None else now
        return f"log, ends in {max(1, round((int(value or 0) - now) / 60))} min"


class PolicyFile(_Watched):
    """Keeps the last good policy when the file is missing, unreadable, not UTF-8, or has
    errors, and reports them via on_error (once per file version). Never raises for those.
    Before any good policy has been loaded the policy is empty, i.e. strict denies all.
    """

    def __init__(self, path: str, on_error=None, optional: bool = False, source: str = ""):
        super().__init__(path)
        self.policy = Policy()
        self.errors: list[str] = []
        self.on_error = on_error
        self.optional = optional   # missing file = no rules, not an error (local.policy)
        self.source = source

    def get(self) -> Policy:
        if self._current_key() == self._key:
            return self.policy
        key, text, err = self._read()
        self._key = key
        if text is None and self.optional and key == self._MISSING:
            self.policy, self.errors = Policy(), []
            return self.policy
        if text is None:
            self._fail([err or f"{self.path}: unreadable"])
            return self.policy
        rules, errors, groups = parse(text, self.source)
        if errors:
            self._fail(errors)
        else:
            self.policy, self.errors = Policy(rules, groups), []
        return self.policy

    def _fail(self, errors: list[str]) -> None:
        self.errors = errors
        if self.on_error:
            try:
                self.on_error(errors)
            except Exception:  # reporting must never break enforcement
                pass


class PolicySet:
    """Union of several PolicyFiles (strict.policy + optional local.policy). Each file
    keeps its own last good version, so a broken local.policy never drops shipped rules."""

    def __init__(self, files: list[PolicyFile]):
        self.files = files
        self._parts: list[Policy] = []
        self.policy = Policy()

    def get(self) -> Policy:
        parts = [f.get() for f in self.files]
        if len(parts) != len(self._parts) or any(a is not b for a, b in zip(parts, self._parts)):
            self._parts = parts
            groups: dict[str, bool] = {}
            for p in parts:
                groups.update(p.groups)
            self.policy = Policy([r for p in parts for r in p.rules], groups)
        return self.policy


def _parse_file(path: str) -> tuple[list[Rule], list[str], dict[str, bool]]:
    _, text, err = _Watched(path)._read()
    src = os.path.basename(path)
    return ([], [f"{src}: {err or 'unreadable'}"], {}) if text is None else parse(text, src)


def _parse_files(paths: list[str]) -> tuple[list[Rule], list[str], dict[str, bool]]:
    rules: list[Rule] = []
    errors: list[str] = []
    groups: dict[str, bool] = {}
    for p in paths:
        r, e, g = _parse_file(p)
        src = os.path.basename(p)
        rules += r
        errors += [x if x.startswith(src + ":") else f"{src}: {x}" for x in e]
        groups.update({k if len(paths) == 1 else f"{src}:{k}": v for k, v in g.items()})
    return rules, errors, groups


def _cli(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[0] == "--check":
        rules, errors, groups = _parse_files(argv[1:])
        for e in errors:
            print(f"ERROR {e}")
        for g, on in groups.items():
            src, _, name = g.rpartition(":")
            n = sum(1 for r in rules if r.group == name and (not src or r.source == src))
            print(f"  [{g}] {'on ' if on else 'off'}  {n} rules")
        print(f"{len(rules)} enabled rules, {len(errors)} errors")
        return 1 if errors else 0
    if len(argv) >= 4 and argv[0] == "--test":
        rules, errors, groups = _parse_files(argv[1:-2])
        argv = [argv[0], "", argv[-2], argv[-1]]
        if errors:
            print("\n".join(f"ERROR {e}" for e in errors))
            return 1
        ok, reason = Policy(rules, groups).check_url(argv[2], argv[3])
        if ok is None:
            print(f"ERROR {reason}")
            return 64
        print(f"{'ALLOW' if ok else 'DENY '} {reason}")
        return 0 if ok else 2
    if len(argv) >= 2 and argv[0] == "--temporary":
        rules, errors, groups = _parse_files(argv[1:])
        for r, left in Policy(rules, groups).temporary():
            print(f"{r.host} {r.describe()}\t{left}")
        return 0
    if len(argv) in (2, 3) and argv[0] == "--mode":
        mode, reason = read_mode(argv[1], ended_path=argv[2] if len(argv) == 3 else None)
        if mode == "log":
            until, _ = _until_from(*_Watched(until_path(argv[1]))._read()[1:])
            reason = "no end" if until == "never" else (
                f"ends in {max(1, round((int(until or 0) - time.time()) / 60))} min" if until else None)
        print(mode if reason is None else f"{mode}\t{reason}")
        return 0
    print(__doc__.split("CLI:", 1)[1].strip())
    return 64


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
