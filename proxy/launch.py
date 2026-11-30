"""Proxy entry point: drop root, load the audit addon, then run mitmdump.

Why not `mitmdump -s audit.py`: mitmproxy's script loader watches the file and on every
reload removes the old addon *before* importing the new one. A failed reload (syntax
error, half-written file) or a deleted file leaves the proxy forwarding with no policy,
no audit log and no non-public-IP block. Here the addon is imported up front and
registered directly on the master, so:

- there is no script watcher, nothing can unload the addon at runtime;
- any import error exits non-zero before the proxy listens;
- errors logged while the addon loads/configures make mitmproxy's ErrorCheck exit(1).

Started as root only to read the owner of the CA dir and switch to it (like the stock
image entrypoint, without rewriting /etc/passwd so the rootfs can stay read-only), but
never stays root: a root-owned CA dir maps to the image's `mitmproxy` user (uid 1000).
Needs only CAP_SETUID + CAP_SETGID; all capabilities are gone after setuid().
"""
import os
import pwd
import sys

CONFDIR = "/home/mitmproxy/.mitmproxy"
ADDON_DIR = os.path.dirname(os.path.abspath(__file__))


def drop_privileges() -> None:
    if os.getuid() != 0:
        return
    ref = os.path.join(CONFDIR, "mitmproxy-ca.pem")
    if not os.path.isfile(ref):
        ref = CONFDIR
    st = os.stat(ref)
    uid, gid = st.st_uid, st.st_gid
    if uid == 0:
        # Docker Desktop (macOS) shows bind mounts as root-owned but lets any uid use
        # them. Never run as root: fall back to the image's unprivileged user. On Linux
        # a root-owned ca/ then fails loudly (unreadable key) instead of running as root.
        pw = pwd.getpwnam("mitmproxy")
        uid, gid = pw.pw_uid, pw.pw_gid
    os.setgroups([])
    os.setgid(gid)
    os.setuid(uid)
    if os.getuid() == 0 or os.geteuid() == 0:
        sys.exit("launch.py: failed to drop root")


def main() -> None:
    # Refuse unsafe options before anything else (no privileges dropped, nothing opened).
    args = sys.argv[1:]
    if args[:1] == ["mitmdump"]:
        args = args[1:]
    if any(a in ("-s", "--scripts") or a.startswith(("--scripts=", "--set=scripts"))
           for a in args):
        sys.exit("launch.py: refusing -s/--scripts; the audit addon is built in")
    # A streamed request is forwarded upstream before the `request` hook (policy, pins,
    # model-API guard) runs; mitmproxy may even switch to streaming mid-body.
    if any("stream_large_bodies" in a for a in args):
        sys.exit("launch.py: refusing stream_large_bodies; requests must be buffered to be checked")
    # mitmdump's console dumper prints every flow's URL (query included) to stdout, i.e. to
    # `docker logs`, bypassing the audit log's redaction. The JSONL log is the record.
    if any(a in ("-v", "--verbose") or "flow_detail" in a or "flow-detail" in a for a in args):
        sys.exit("launch.py: refusing flow_detail/-v; flows must not be dumped to the console")
    args = args + ["--set=flow_detail=0"]

    drop_privileges()
    os.environ["HOME"] = "/home/mitmproxy"  # mitmproxy confdir is ~/.mitmproxy

    sys.path.insert(0, ADDON_DIR)
    # Any exception here propagates: traceback on stderr, exit 1, nothing listens.
    import audit
    addons = list(getattr(audit, "addons", []))
    if not addons:
        sys.exit("launch.py: audit.py defines no addons")

    from mitmproxy.tools import cmdline, dump, main as mmain

    class SandboxDumpMaster(dump.DumpMaster):
        def __init__(self, options, **kwargs):
            super().__init__(options, **kwargs)
            # After DumpMaster's ErrorCheck is installed, so errors in our load()
            # are counted as startup errors and abort the proxy.
            self.addons.add(*addons)

    def extra(a):  # same as mitmproxy.tools.main.mitmdump
        if a.filter_args:
            v = " ".join(a.filter_args)
            return dict(save_stream_filter=v, readfile_filter=v, dumper_filter=v)
        return {}

    mmain.run(SandboxDumpMaster, cmdline.mitmdump, args, extra)


if __name__ == "__main__":
    main()
