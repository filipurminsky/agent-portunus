"""Hold-and-approve: the host-written approve window, which refusals may be held, the
narrowest rule that would fix a refusal, and a small CLI for bin/sandbox. Stdlib only (no
mitmproxy), so it runs and tests on the host.

While `sandbox approve` runs on the host, it keeps policy/approve-window (one epoch second,
refreshed to now+30 every ~10 s, removed when it exits). While that window is open and the
mode is strict, the proxy holds a request that only a missing policy rule refuses (audit.py
Hold addon), logs a "held" record, and waits up to APPROVE_HOLD_SECONDS for the user to add a
rule. The proxy never writes policy/ (read-only mount), and the sandbox can't see it, so only
the host can open the window or add the rule. After the wait the normal evaluation runs again
from scratch: holding never skips a check.

CLI (bin/sandbox `denied --pick`, `approve`):
    python3 approve.py --pick [--policy-dir DIR] < audit.jsonl
        distinct recent refusals, newest first, one per line (tab-separated):
        F  COUNT  LAST_TS  RULE  HOST  EXAMPLE  REASON  NOTE    (a rule can fix it)
        U  COUNT  LAST_TS  -     HOST  EXAMPLE  REASON  NOTE    (no rule can fix it)
    python3 approve.py --propose [--policy-dir DIR] < records.jsonl
        for each "held" record: KIND  RULE  HOST  EXAMPLE  REASON  UNTIL  START  ID
        (KIND F: rule proposed, A: the current policy allows it already, U: no rule fixes it)
    python3 approve.py --check-rule 'HOST METHODS [GLOB...]'
        exit 0 if the line is one valid permanent rule (no until=), else print why, exit 1
With --policy-dir, a refusal the current policy (strict.policy + local.policy there) allows
by now is dropped (--pick) or marked A (--propose).
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import sys
import time
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import policy as pol  # noqa: E402

WINDOW_NAME = "approve-window"
# The watcher writes now+30; anything further ahead than this is invalid (closed), so a typo
# or a stale clock can't leave the window open for long.
WINDOW_MAX = 120
HOLD_DEFAULT, HOLD_MIN, HOLD_MAX = 30, 1, 120
HOLD_POLL = 0.5          # seconds between re-checks of the policy while a request is held
MAX_HOLDS, MAX_HOLDS_PER_HOST = 8, 3

# The only refusals a policy rule can fix (policy.Policy.check / audit.server_connect text).
_UNKNOWN_HOST = re.compile(r"^host \S+ is not in the strict policy")
_NOT_ALLOWED = re.compile(r"^[A-Z]+ /\S* not allowed for \S+ \(allowed: ")
_SAFE_SEGMENT = re.compile(r"[A-Za-z0-9._~@:+,=-]+")
_TELEMETRY = re.compile(
    r"(^|\.)(sentry\.io|statsig\.com|statsigapi\.net|featuregates\.org|segment\.(io|com)"
    r"|datadoghq\.(com|eu)|mixpanel\.com|amplitude\.com|posthog\.com|honeycomb\.io"
    r"|bugsnag\.com|rollbar\.com)$|^telemetry\.")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
MODE_HOST = "sandbox-mode.invalid"


class ApproveWindow:
    """policy/approve-window: one integer, the epoch second the window closes. Read on every
    call (no caching). Missing, unreadable, malformed, past, or more than WINDOW_MAX ahead
    means closed. Same shape as pins.LoginWindow."""

    def __init__(self, path: str):
        self.path = path

    def until(self, now: float | None = None) -> int | None:
        now = time.time() if now is None else now
        try:
            with open(self.path, "rb") as f:
                raw = f.read(64)
            text = raw.decode("ascii")
            text = text[:-1] if text.endswith("\n") else text
            if not re.fullmatch(r"[0-9]{1,12}", text):
                return None
            end = int(text)
        except (OSError, ValueError, UnicodeDecodeError):
            return None
        return end if now < end <= now + WINDOW_MAX else None

    def is_open(self, now: float | None = None) -> bool:
        return self.until(now) is not None


def hold_seconds(value: str | None) -> int:
    """APPROVE_HOLD_SECONDS: default 30, clamped to 1..120; anything invalid is the default."""
    if value is None or not re.fullmatch(r"[0-9]{1,6}", value.strip()):
        return HOLD_DEFAULT
    return min(HOLD_MAX, max(HOLD_MIN, int(value.strip())))


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def fixable_reason(reason: str | None) -> bool:
    """A strict refusal that a policy rule could lift: host unknown, or method/path not
    allowed on a known host. Everything else (ports, IP literals, private addresses, DNS,
    pinning, model API guard, domain fronting, suspicious paths, upload limits) is not."""
    return bool(reason) and bool(_UNKNOWN_HOST.match(reason) or _NOT_ALLOWED.match(reason))


def _hostname_ok(host: str) -> bool:
    h = pol.norm_host(host)
    return (not h.startswith("*.") and bool(pol._HOST_RE.fullmatch(h))
            and not h.rsplit(".", 1)[-1].isdigit())


def connect_holdable(mode: str, host: str, port: int | None, known: bool) -> bool:
    """server_connect: hold only "host X is not in the strict policy" for a hostname on 443."""
    return (mode == "strict" and port == 443 and not known and not is_ip(host)
            and _hostname_ok(host) and pol.norm_host(host) != MODE_HOST)


def request_holdable(mode: str, scheme: str, port: int | None, host: str, method: str,
                     identity_bad: bool, verdict: tuple[bool, str]) -> bool:
    """request: hold only a Policy.check refusal (host unknown or method/path not allowed) of
    an https request on 443 whose Host matches SNI and connection target. verdict is
    Policy.check's result alone: pinning and the model API guard run only on requests the
    policy allows, so they are never what is held (and run again after the hold)."""
    ok, reason = verdict
    return (mode == "strict" and scheme == "https" and port == 443 and not identity_bad
            and not is_ip(host) and _hostname_ok(host) and pol.norm_host(host) != MODE_HOST
            and method.upper() in pol.VALID_METHODS and not ok and fixable_reason(reason))


class HoldSlots:
    """Caps concurrent holds (each one is a waiting connection in the proxy): at most `total`
    at once, `per_host` per host. Beyond that a refusal is not held."""

    def __init__(self, total: int = MAX_HOLDS, per_host: int = MAX_HOLDS_PER_HOST):
        self.total, self.per_host = total, per_host
        self.by_host: dict[str, int] = {}

    def acquire(self, host: str) -> str | None:
        """None if a slot was taken, else why not (for the log)."""
        host = pol.norm_host(host)
        if sum(self.by_host.values()) >= self.total:
            return f"not held: {self.total} requests are held already"
        if self.by_host.get(host, 0) >= self.per_host:
            return f"not held: {self.per_host} requests to {host} are held already"
        self.by_host[host] = self.by_host.get(host, 0) + 1
        return None

    def release(self, host: str) -> None:
        host = pol.norm_host(host)
        n = self.by_host.get(host, 0) - 1
        if n > 0:
            self.by_host[host] = n
        else:
            self.by_host.pop(host, None)

    def __len__(self) -> int:
        return sum(self.by_host.values())


def path_glob(path: str) -> str | None:
    """The narrowest useful glob for a refused path: the path itself when it has at most two
    plain segments, else its first one or two plain segments + "/**". None for paths the
    policy refuses anyway (dot segments)."""
    p = pol.norm_path(path or "/")
    if p is None:
        return None
    segs = p.split("/")[1:]
    if segs == [""]:
        return "/"
    kept: list[str] = []
    for s in segs[:2]:
        if not _SAFE_SEGMENT.fullmatch(s):
            break
        kept.append(s)
    if len(kept) == len(segs):
        return p
    return "/" + "/".join(kept) + ("/**" if kept else "**")


def propose(host: str, port: int | None, method: str | None, path: str | None,
            reason: str | None) -> tuple[str | None, str]:
    """(rule, why): the narrowest rule that lifts this refusal, as "HOST METHODS [GLOB]", or
    (None, why no rule can). Unknown host -> HOST GET,HEAD (a write: that method and path);
    method/path refused on a known host -> HOST METHOD GLOB. Never "*" methods."""
    host = pol.norm_host(host or "")
    reason = reason or ""
    if not fixable_reason(reason):
        return None, "refused by a fixed rule (no allow rule changes it)"
    if is_ip(host) or not _hostname_ok(host) or host == MODE_HOST:
        return None, "not a hostname"
    if port not in (None, 443):
        return None, f"port {port} (only 443 in strict mode)"
    m = (method or "").upper() or None
    if m is not None and m not in pol.VALID_METHODS:
        return None, f"method {m} can't be allowed"
    methods = "GET,HEAD" if m in (None, "GET", "HEAD") else m
    glob = None
    if path is not None and not (_UNKNOWN_HOST.match(reason) and methods == "GET,HEAD"):
        glob = path_glob(path)
        if glob is None:
            return None, "suspicious path"
    rule = f"{host} {methods}" + (f" {glob}" if glob else "")
    _, errors, _ = pol.parse(rule)
    if errors:
        return None, "can't be written as a rule"
    return rule, "telemetry: blocked on purpose, usually not needed" if _TELEMETRY.search(host) else ""


def check_rule(line: str) -> str | None:
    """Why LINE is not one valid permanent rule (for `approve`'s edit), or None."""
    if _CTRL.search(line) or "#" in line:
        return "no control characters or '#'"
    parts = line.split()
    if len(parts) < 2:
        return "expected HOST METHODS [PATH_GLOB...]"
    if any(p.startswith("until=") for p in parts):
        return "no until= (choose the duration at the prompt)"
    if pol.norm_host(parts[0]).startswith("*.") or not _hostname_ok(parts[0]):
        return f"not a hostname: {parts[0]}"
    _, errors, _ = pol.parse(line)
    return errors[0].split(": ", 1)[-1] if errors else None


# --- reading the audit log ---------------------------------------------------------------

def clean(s, limit: int = 200) -> str:
    return _CTRL.sub("?", str(s if s is not None else ""))[:limit]


def _is_probe(host: str, port) -> bool:
    return pol.norm_host(host or "").split(":")[0] == "127.0.0.1" and str(port) == "1"


def refusal(rec: dict) -> dict | None:
    """One audit record -> {host, port, method, path, reason, ts} if it is a refusal (or, in
    log mode, a would-deny), else None."""
    t = rec.get("type")
    pv = rec.get("policy") if isinstance(rec.get("policy"), dict) else {}
    if t in ("blocked", "held"):
        host, port = rec.get("host"), rec.get("port")
        method, path, reason = rec.get("method"), rec.get("path"), rec.get("reason")
    elif t in ("http", "websocket") and str(pv.get("verdict", "")).endswith("deny"):
        u = urlsplit(str(rec.get("url") or ""))
        host = u.hostname or rec.get("host")
        try:
            port = u.port or (443 if u.scheme == "https" else 80 if u.scheme == "http" else None)
        except ValueError:
            port = None
        method = rec.get("method") if t == "http" else "GET"
        path, reason = u.path or "/", pv.get("reason")
    elif t == "tcp" and str(pv.get("verdict", "")).endswith("deny"):
        host, port, method, path, reason = rec.get("host"), rec.get("port"), None, None, pv.get("reason")
    else:
        return None
    if not isinstance(host, str) or not host or _is_probe(host, port):
        return None
    if isinstance(port, str) and port.isdigit():
        port = int(port)
    if not isinstance(port, int):
        port = None
    host = pol.norm_host(host)
    if host == MODE_HOST:
        return None
    return {"host": host, "port": port, "method": method if isinstance(method, str) else None,
            "path": path.split("?", 1)[0] if isinstance(path, str) else None,
            "reason": str(reason or ""), "ts": str(rec.get("ts") or "")}


def _example(r: dict) -> str:
    if r["method"] is None and r["path"] is None:
        return "connect" if r["port"] in (None, 443) else f"connect :{r['port']}"
    return f"{r['method'] or '-'} {r['path'] or '/'}"


def _allowed_now(policy: pol.Policy | None, host: str, rule: str, r: dict) -> bool:
    if policy is None:
        return False
    if r["method"] is None:
        return policy.host_known(host)
    return policy.check(host, r["method"], r["path"] or "/")[0]


def load_policy(policy_dir: str | None) -> pol.Policy | None:
    if not policy_dir:
        return None
    paths = [os.path.join(policy_dir, "strict.policy")]
    local = os.path.join(policy_dir, "local.policy")
    if os.path.exists(local):
        paths.append(local)
    rules, errors, groups = pol._parse_files(paths)
    return pol.Policy(rules, groups)


def _records(lines):
    for line in lines:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict):
            yield rec


def pick(lines, policy: pol.Policy | None = None, limit: int = 40) -> list[tuple]:
    """Distinct refusals, newest first: fixable ones grouped by proposed rule, the rest by
    host and reason. A host also refused for a non-public address or a DNS failure is not
    fixable (`allow` can't lift the address block)."""
    refs = [r for r in (refusal(x) for x in _records(lines)) if r]
    unreachable = {r["host"] for r in refs if re.search(r"non-public|dns failure|dns returned", r["reason"])}
    groups: dict[tuple, dict] = {}
    for r in refs:
        rule, why = propose(r["host"], r["port"], r["method"], r["path"], r["reason"])
        if rule and r["host"] in unreachable:
            rule, why = None, "resolves to a non-public address or not at all (no rule changes that)"
        if rule:
            if _allowed_now(policy, r["host"], rule, r):
                continue
            key = ("F", rule)
        else:
            short = re.sub(r" \(allowed:.*", "", r["reason"])
            key = ("U", r["host"], short)
            why = why if "fixed rule" not in why else ""
        g = groups.setdefault(key, {"n": 0, "last": r, "rule": rule, "note": why})
        g["n"] += 1
        if r["ts"] >= g["last"]["ts"]:
            g["last"] = r
    out = []
    for key, g in groups.items():
        r = g["last"]
        out.append((key[0], g["n"], r["ts"], g["rule"] or "-", r["host"], _example(r),
                    re.sub(r" \(allowed:.*", "", r["reason"]), g["note"] or ""))
    out.sort(key=lambda x: x[2], reverse=True)
    fix = [x for x in out if x[0] == "F"][:limit]
    unfix = [x for x in out if x[0] == "U"][:limit]
    return fix + unfix


def propose_held(rec: dict, policy: pol.Policy | None = None) -> tuple | None:
    r = refusal(rec)
    if r is None or rec.get("type") != "held":
        return None
    rule, why = propose(r["host"], r["port"], r["method"], r["path"], r["reason"])
    kind = "U" if rule is None else ("A" if _allowed_now(policy, r["host"], rule, r) else "F")
    until = rec.get("until") if isinstance(rec.get("until"), int) else 0
    start = rec.get("start") if isinstance(rec.get("start"), int) else 0
    hid = rec.get("id") if isinstance(rec.get("id"), str) else ""
    return (kind, rule or "-", r["host"], _example(r), r["reason"] if rule else why or r["reason"],
            until, start, hid)


def _tsv(row) -> str:
    return "\t".join(clean(x, 300) for x in row)


def _cli(argv: list[str]) -> int:
    policy_dir = None
    if "--policy-dir" in argv:
        i = argv.index("--policy-dir")
        if i + 1 >= len(argv):
            return 64
        policy_dir = argv[i + 1]
        argv = argv[:i] + argv[i + 2:]
    if argv == ["--pick"]:
        for row in pick(sys.stdin, load_policy(policy_dir)):
            print(_tsv(row))
        return 0
    if argv == ["--propose"]:
        policy = load_policy(policy_dir)
        for rec in _records(sys.stdin):
            row = propose_held(rec, policy)
            if row:
                print(_tsv(row))
        return 0
    if len(argv) == 2 and argv[0] == "--check-rule":
        why = check_rule(argv[1])
        if why:
            print(clean(why))
            return 1
        return 0
    print(__doc__.split("CLI", 1)[1].split("\n", 1)[1].rstrip())
    return 64


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
