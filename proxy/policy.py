"""Strict egress policy: parser, matcher, live file reloaders, and a small CLI.

Policy file format (one rule per line, '#' starts a comment):

    [group-name]            # label for following rules; "[group-name] off" disables them
    HOST  METHODS  [PATH_GLOB ...]

HOST       exact hostname ("github.com" does NOT include subdomains),
           or "*.example.com" (any subdomain, not the apex)
METHODS    comma list (GET,HEAD,POST,PUT,PATCH,DELETE,OPTIONS) or "*" for any
PATH_GLOB  matched against the percent-decoded path without query string;
           "*" matches within one path segment, "**" across segments; default "/**"

A request is allowed when any enabled rule for its host matches its method and path.
Everything else is denied.

Two files are merged (rules are a union): policy/strict.policy (shipped, committed) and
policy/local.policy (optional, gitignored: your own hosts, `sandbox allow`). Each keeps its
own last good version; a missing local.policy just adds nothing. "[group] off" only
affects rules in the same file.

CLI:
    python3 policy.py --check FILE [FILE...]
    python3 policy.py --test FILE [FILE...] METHOD URL
    python3 policy.py --mode FILE     effective mode of a policy/mode file: prints "log" or
                                      "strict", or "strict<TAB>reason" when it fell back to
                                      strict (missing, unreadable, invalid UTF-8, empty,
                                      unrecognized value). Always exits 0.
"""
from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

VALID_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
MODES = ("log", "strict")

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

    def host_matches(self, host: str) -> bool:
        if self.host.startswith("*."):
            return host.endswith(self.host[1:])
        return host == self.host

    def describe(self) -> str:
        m = "*" if self.methods is None else ",".join(sorted(self.methods))
        return f"{m} {' '.join(self.globs)}"


def parse(text: str, source: str = "") -> tuple[list[Rule], list[str], dict[str, bool]]:
    """Returns (enabled rules, errors, {group: enabled})."""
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
        host, methods_s, globs = norm_host(parts[0]), parts[1], parts[2:] or ["/**"]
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
                              tuple(glob_to_regex(g) for g in globs), source))
    return rules, errors, groups


class Policy:
    def __init__(self, rules: list[Rule] | None = None, groups: dict[str, bool] | None = None):
        self.rules = rules or []
        self.groups = groups or {}

    def rules_for(self, host: str) -> list[Rule]:
        host = norm_host(host)
        return [r for r in self.rules if r.host_matches(host)]

    def host_known(self, host: str) -> bool:
        return bool(self.rules_for(host))

    def check(self, host: str, method: str, path: str) -> tuple[bool, str]:
        host, method = norm_host(host), method.upper()
        rules = self.rules_for(host)
        if not rules:
            return False, f"host {host} is not in the strict policy"
        p = norm_path(path)
        if p is None:
            # Query dropped: the reason is logged and a query may carry credentials.
            return False, f"suspicious path {path.partition('?')[0][:200]!r} (dot segments / backslash)"
        for r in rules:
            if r.methods is not None and method not in r.methods:
                continue
            if any(rx.match(p) for rx in r.regexes):
                return True, f"[{r.group}] {r.source + ' ' if r.source else ''}line {r.line}"
        allowed = "; ".join(r.describe() for r in rules)
        return False, f"{method} {p} not allowed for {host} (allowed: {allowed})"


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


def read_mode(path: str) -> tuple[str, str | None]:
    """The single parser for policy/mode, used by the proxy and (via --mode) the host.

    Returns (mode, reason). reason is None when the file says exactly "log" or "strict",
    optionally followed by one newline (what `sandbox mode` writes); anything else, including
    other case or extra whitespace, means "strict" and reason says why: missing, unreadable,
    invalid UTF-8, empty, or unrecognized value. Fail closed: only canonical "log" opens egress.
    """
    _, text, err = _Watched(path)._read()
    return _mode_from(text, err)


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
    exists, is readable, is valid UTF-8, and says "log". Missing, unreadable, invalid
    UTF-8, empty, or any other value -> "strict" (with the reason in .reason).

    A failed read is never cached, so the next get() tries again and recovers as soon as
    the file is fixed, even if the fix doesn't change the fingerprint.
    """

    def __init__(self, path: str):
        super().__init__(path)
        self.mode = "strict"
        self.reason: str | None = "not read yet"

    def get(self) -> str:
        if self._current_key() == self._key:
            return self.mode
        key, text, err = self._read()
        self.mode, self.reason = _mode_from(text, err)
        # Cache only a successful read (a missing file is a stable, known state too).
        self._key = key if (text is not None or key == self._MISSING) else object()
        return self.mode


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
        u = urlsplit(argv[3])
        if u.scheme != "https" or (u.port or 443) != 443:
            print("DENY  only https on port 443 is allowed in strict mode")
            return 2
        path = u.path + ("?" + u.query if u.query else "")
        ok, reason = Policy(rules, groups).check(u.hostname or "", argv[2], path)
        print(f"{'ALLOW' if ok else 'DENY '} {reason}")
        return 0 if ok else 2
    if len(argv) == 2 and argv[0] == "--mode":
        mode, reason = read_mode(argv[1])
        print(mode if reason is None else f"{mode}\t{reason}")
        return 0
    print(__doc__.split("CLI:", 1)[1].strip())
    return 64


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
