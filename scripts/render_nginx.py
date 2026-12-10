#!/usr/bin/env python3
"""Render an isolated HTTPS virtual host; writes only to stdout."""
import argparse
import re
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("domain")
parser.add_argument("certificate")
parser.add_argument("certificate_key")
parser.add_argument("--https-port", type=int, default=443)
parser.add_argument("--upstream-port", type=int, default=8787)
parser.add_argument("--tls-mode", choices=["legacy", "hybrid", "hybrid-required"], default="legacy")
args = parser.parse_args()
if not all(1 <= port <= 65535 for port in [args.https_port, args.upstream_port]):
    parser.error("ports must be in 1..65535")
if args.https_port == args.upstream_port:
    parser.error("HTTPS and loopback upstream ports must differ")
if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", args.domain) or "." not in args.domain:
    parser.error("invalid DNS domain")
for path in [args.certificate, args.certificate_key]:
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+", path):
        parser.error("certificate paths must be absolute and contain no nginx metacharacters")
template = Path(__file__).resolve().parents[1] / "deploy/nginx.conf.template"
groups = "X25519MLKEM768:SecP384r1MLKEM1024"
if args.tls_mode == "legacy":
    policy = "    ssl_protocols TLSv1.2 TLSv1.3;"
elif args.tls_mode == "hybrid":
    policy = ("    ssl_protocols TLSv1.2 TLSv1.3;\n"
              f"    ssl_ecdh_curve {groups}:X25519:prime256v1:secp384r1;")
else:
    policy = ("    ssl_protocols TLSv1.3;\n"
              f"    ssl_ecdh_curve {groups};\n"
              "    ssl_session_cache off;\n"
              "    ssl_session_tickets off;\n"
              "    ssl_early_data off;")
print(template.read_text(encoding="utf-8").replace("__DOMAIN__", args.domain)
      .replace("__CERTIFICATE__", args.certificate).replace("__CERTIFICATE_KEY__", args.certificate_key)
      .replace("__HTTPS_PORT__", str(args.https_port)).replace("__UPSTREAM_PORT__", str(args.upstream_port))
      .replace("__TLS_POLICY__", policy))
