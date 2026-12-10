#!/usr/bin/env python3
"""Benchmark the release service over loopback with a fresh SQLite DB per run (Linux/macOS)."""
import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import resource
import secrets
import socket
import sqlite3
import statistics
import struct
import subprocess
import sys
import tempfile
import time
import uuid


def report(samples, body_bytes):
    ordered = sorted(samples)
    return {"median_ms": round(statistics.median(samples) * 1000, 2),
            "p95_ms": round(ordered[(95 * len(samples) + 99) // 100 - 1] * 1000, 2),
            "MiB_per_second": round(body_bytes * len(samples) / sum(samples) / (1 << 20), 2)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--version", type=int, choices=(1, 2), default=1)
    parser.add_argument("--blocks", type=int, choices=range(1, 257), default=256, metavar="1..256")
    parser.add_argument("--iterations", type=int, choices=range(2, 30), default=20, metavar="2..29")
    args = parser.parse_args()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    token = secrets.token_urlsafe(32)
    payload = secrets.token_bytes(65_536 * args.blocks + 16)
    sha256 = hashlib.sha256(payload).hexdigest()
    encoded = base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii")
    vault, key = uuid.uuid4(), uuid.uuid4()
    vault_path = f"/v{args.version}/me/vault"
    snapshot_path = vault_path + "/snapshot"
    media_type = "application/json" if args.version == 1 else "application/octet-stream"
    with tempfile.TemporaryDirectory(prefix="openless-bench-") as tmp:
        database = Path(tmp) / "bench.db"
        env = {**os.environ, "SYNC_BIND": f"127.0.0.1:{port}", "SYNC_DATABASE": str(database),
               "SYNC_GITHUB_CLIENT_ID": "benchmark_app", "SYNC_GITHUB_CLIENT_SECRET": "synthetic-benchmark-only-secret",
               "SYNC_ALLOW_LOCAL_HTTP": "true", "SYNC_ACCESS_MODE": "restricted", "SYNC_ALLOWED_GITHUB_IDS": "11"}
        with (Path(tmp) / "log").open("wb") as log:
            service = subprocess.Popen([str(args.binary.resolve())], env=env, stdout=log, stderr=log)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)

        def request(method, path, body=None, **headers):
            headers["Authorization"] = f"Bearer {token}"
            conn.request(method, path, body, headers)
            response = conn.getresponse()
            return response.status, response.headers, response.read()

        try:
            for _ in range(100):
                if service.poll() is not None:
                    raise RuntimeError((Path(tmp) / "log").read_text())
                try:
                    if request("GET", "/healthz")[0] == 200:
                        break
                except OSError:
                    conn.close()
                    time.sleep(0.05)
            else:
                raise RuntimeError("service startup timed out")
            with sqlite3.connect(database) as db:
                db.execute("INSERT INTO sessions VALUES(?,?,?)",
                           (hashlib.sha256(token.encode()).hexdigest(), "11", int(time.time()) + 900))
            puts, gets = [], []
            for base in range(args.iterations + 1):
                op = uuid.uuid4()
                if args.version == 1:
                    body = json.dumps({"protocolVersion": 1, "payloadSchemaVersion": 1, "ownerGithubId": "11",
                                       "vaultId": str(vault), "keyId": str(key), "baseRevision": str(base),
                                       "revision": str(base + 1), "operationId": str(op),
                                       "kind": "snapshot" if base else "create",
                                       "cryptoProfile": "argon2id-xchacha20poly1305-v1",
                                       "kdf": {"name": "argon2id", "version": 19, "memoryKiB": 65536,
                                               "iterations": 3, "parallelism": 4, "salt": "A" * 22},
                                       "aead": "xchacha20poly1305-ietf", "codec": "json-pad64k-v1",
                                       "nonce": base64.urlsafe_b64encode(base.to_bytes(24, "big")).decode(),
                                       "ciphertextSha256": sha256, "ciphertext": encoded}, separators=(",", ":")).encode()
                else:
                    body = struct.pack(">4sBQ16s16sQ16s32x", b"OLS2", int(base != 0), 11,
                                       vault.bytes, key.bytes, base, op.bytes) + payload
                status, headers, _ = request("GET", vault_path)
                assert status == 200
                start = time.perf_counter()
                status, _, receipt = request("PUT", snapshot_path, body, **{"Content-Type": media_type,
                                             "If-Match": headers["etag"], "Idempotency-Key": str(op)})
                put_time = time.perf_counter() - start
                assert status == 200 and json.loads(receipt)["ciphertextSha256"] == sha256, receipt
                status, headers, _ = request("GET", vault_path)
                assert status == 200
                start = time.perf_counter()
                status, _, received = request("GET", snapshot_path, **{"If-Match": headers["etag"]})
                get_time = time.perf_counter() - start
                assert status == 200 and received == body
                if base:
                    puts.append(put_time)
                    gets.append(get_time)
        finally:
            conn.close()
            service.terminate()
            service.wait(timeout=15)
        rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        rss_bytes = rss if sys.platform == "darwin" else rss * 1024
        print(json.dumps({"version": args.version, "wire_bytes": len(body), "iterations": args.iterations,
                          "service_peak_rss_MiB": round(rss_bytes / (1 << 20), 2),
                          "put": report(puts, len(payload)), "get": report(gets, len(payload))}))


if __name__ == "__main__":
    main()
