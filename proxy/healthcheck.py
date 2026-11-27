"""Container healthcheck: healthy only if the audit addon is actually enforcing.

Sends a proxied plain-HTTP request to a loopback address. The addon must refuse it in
every mode:
  log    -> server_connect: "blocked by sandbox policy: non-public address ..." (502)
  strict -> request hook: "blocked by sandbox strict policy: ..." (403), or
            server_connect: "blocked by sandbox policy: IP literal ..." (502)
Without the addon mitmproxy would try 127.0.0.1:1 and answer with a plain connect
error, so the check fails. Nothing leaves the container.

The addon recognises this probe (loopback peer inside the proxy container, this
User-Agent, target 127.0.0.1:1) and refuses it like any other request, but doesn't log the
refusal, so the audit log isn't filled with one record per check.
"""
import socket
import sys

PROXY = ("127.0.0.1", 8080)
TARGET = "127.0.0.1:1"
MARKER = b"blocked by sandbox"


def main() -> int:
    req = (f"GET http://{TARGET}/ HTTP/1.1\r\nHost: {TARGET}\r\n"
           "User-Agent: sandbox-proxy-healthcheck\r\nConnection: close\r\n\r\n").encode()
    try:
        with socket.create_connection(PROXY, timeout=3) as s:
            s.settimeout(3)
            s.sendall(req)
            buf = b""
            while len(buf) < 65536:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
    except OSError as e:
        print(f"unhealthy: proxy unreachable: {e}")
        return 1
    status = buf.split(b"\r\n", 1)[0]
    parts = status.split()
    code = parts[1] if len(parts) > 1 else b""
    if code in (b"403", b"502") and MARKER in buf:
        print(f"healthy: {status.decode(errors='replace')}")
        return 0
    print(f"unhealthy: enforcement not observed: {status.decode(errors='replace')!r}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
