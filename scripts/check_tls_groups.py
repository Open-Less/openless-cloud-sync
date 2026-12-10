#!/usr/bin/env python3
"""Verify actual TLS group selection with an OpenSSL 3.5+ client."""
import argparse
import re
import subprocess

HYBRID_GROUPS = ("X25519MLKEM768", "SecP384r1MLKEM1024")


def verify(host, port, mode, ca=None, openssl="openssl"):
    command = [openssl, "s_client", "-brief", "-connect", f"127.0.0.1:{port}",
               "-servername", host, "-verify_hostname", host, "-verify_return_error"]
    if ca is not None:
        command += ["-CAfile", str(ca)]

    def handshake(*arguments):
        result = subprocess.run(command + list(arguments), input="", capture_output=True,
                                text=True, timeout=10)
        return result.returncode, result.stdout + result.stderr

    for group in HYBRID_GROUPS:
        code, output = handshake("-tls1_3", "-groups", group)
        if code != 0 or not re.search(rf": {group}(?:\s|$)", output):
            raise RuntimeError(f"TLS 1.3 did not negotiate {group}: {output}")
    for version, group in [("-tls1_3", "X25519"), ("-tls1_2", "prime256v1")]:
        code, output = handshake(version, "-groups", group)
        if mode == "hybrid-required":
            if code == 0 or "alert" not in output.lower():
                raise RuntimeError(f"Expected strict TLS rejection of {version}/{group}: {output}")
        elif code != 0:
            raise RuntimeError(f"Expected compatibility with {version}/{group}: {output}")
    print(f"PASS: both hybrid groups negotiated; classical TLS checked in {mode}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host")
    parser.add_argument("port", type=int)
    parser.add_argument("mode", choices=["hybrid", "hybrid-required"])
    parser.add_argument("--ca")
    parser.add_argument("--openssl", default="openssl")
    args = parser.parse_args()
    verify(args.host, args.port, args.mode, args.ca, args.openssl)
