# Proxy image: mitmproxy with the audit/policy addon baked in (root-owned, read-only).
# Pinned by multi-arch index digest (12.3.1 as of 2026-11-27); must stay equal to MITM_IMAGE
# in bin/sandbox. To update: docker buildx imagetools inspect mitmproxy/mitmproxy:<tag>
FROM mitmproxy/mitmproxy:12.3.1@sha256:2711066c855659b5af8b1dbb84494ed3eff69b42ece439c60b4fe09a2db829d4

ENV PYTHONDONTWRITEBYTECODE=1

# All proxy/*.py (audit, policy, tests, launcher, healthcheck, helpers such as redact.py).
COPY --chown=root:root --chmod=0444 *.py /addon/
# /home/mitmproxy is 0700 for uid 1000; the proxy runs as the CA owner's uid instead.
RUN chmod 0555 /addon && chmod 0755 /home/mitmproxy \
 && python3 -I -c "import ast,glob; [ast.parse(open(f).read(), f) for f in glob.glob('/addon/*.py')]"

# launch.py drops root to the owner of ~/.mitmproxy (the ./ca mount), imports the addon
# (fatal on error) and runs mitmdump. No `-s`: nothing can live-reload/unload the addon.
ENTRYPOINT ["python3", "-I", "-B", "/addon/launch.py"]
CMD ["--listen-host=0.0.0.0", "--listen-port=8080"]

HEALTHCHECK --interval=60s --timeout=5s --start-period=30s --start-interval=1s --retries=3 \
  CMD ["python3", "-I", "-B", "/addon/healthcheck.py"]
