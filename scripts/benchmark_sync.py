#!/usr/bin/env python3
"""Compare release builds on real loopback HTTP and a fresh SQLite database per run."""
import argparse
import base64
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import re
import signal
import socket
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
import uuid


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def summary(times, size):
    return {"median_ms": round(1000 * statistics.median(times), 3),
            "p95_ms": round(1000 * sorted(times)[math.ceil(len(times) * .95) - 1], 3),
            "MiB_per_second": round(size * len(times) / sum(times) / 2**20, 2)}


def benchmark(binary, scenario, iterations, blocks):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="openless-bench-") as directory:
        path = Path(directory) / "sync.db"
        env = {**os.environ, "SYNC_DATABASE": str(path), "SYNC_BIND": f"127.0.0.1:{port}",
               "SYNC_ALLOW_LOCAL_HTTP": "true", "SYNC_GITHUB_CLIENT_ID": "bench_test_app",
               "SYNC_GITHUB_CLIENT_SECRET": "benchmark-synthetic-oauth-secret", "SYNC_ACCESS_MODE": "restricted",
               "SYNC_ALLOWED_GITHUB_IDS": "12345", "SYNC_SERVICE_USAGE_MODE": "enabled"}
        pidfile = Path(directory) / "server.pid"
        command = ["/usr/bin/time", "-l" if sys.platform == "darwin" else "-v", "sh", "-c",
                   'echo "$$" > "$1"; shift; exec "$@"', "sh", str(pidfile), str(binary.resolve())]
        process = subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                   text=True, start_new_session=True)
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        try:
            def request(method, route, body=None, tag=None, operation=None):
                headers = {"Authorization": "Bearer benchmark-only"}
                if tag:
                    headers["If-Match"] = tag
                if operation:
                    headers.update({"Idempotency-Key": operation, "Content-Type": "application/json"})
                connection.request(method, route, body=body, headers=headers)
                response = connection.getresponse()
                data = response.read()
                assert response.status == 200, (method, route, response.status, data[:500])
                return response.getheader("ETag"), data

            for _ in range(200):
                try:
                    request("GET", "/healthz")
                    break
                except OSError:
                    connection.close()
                    if process.poll() is not None:
                        raise RuntimeError(process.stderr.read())
                    time.sleep(.025)
            else:
                raise RuntimeError("benchmark service did not start")
            with sqlite3.connect(path) as db:
                db.execute("INSERT INTO sessions VALUES(?,?,?)",
                           (hashlib.sha256(b"benchmark-only").hexdigest(), "12345", int(time.time()) + 900))

            vault = "/v1/me/vault"
            route = vault if scenario == "vault" else vault + "/usage"
            header = dict(protocolVersion=1, payloadSchemaVersion=1, ownerGithubId="12345",
                          vaultId=str(uuid.uuid4()), keyId=str(uuid.uuid4()),
                          aead="xchacha20poly1305-ietf", codec="json-pad64k-v1")
            vault_only = dict(cryptoProfile="argon2id-xchacha20poly1305-v1",
                              kdf=dict(name="argon2id", version=19, memoryKiB=65536,
                                       iterations=3, parallelism=4, salt=b64(bytes(16))))

            def blob(blocks):
                raw = bytes([47]) * (65536 * blocks + 16)
                return dict(ciphertext=b64(raw), ciphertextSha256=hashlib.sha256(raw).hexdigest())

            def wire(revision, nonce, fields):
                op = str(uuid.uuid4())
                body = json.dumps(dict(header, baseRevision=str(revision - 1), revision=str(revision),
                                       nonce=b64(nonce.to_bytes(24, "big")), operationId=op, **fields),
                                  separators=(",", ":")).encode()
                return op, body

            if scenario == "usage":
                operation, body = wire(1, 0, dict(vault_only, kind="create", **blob(1)))
                request("PUT", vault + "/snapshot", body, request("GET", vault)[0], operation)
            data = blob(blocks)
            writes, reads = [], []
            tag, _ = request("GET", route)
            for i in range(1, iterations + 3):
                fields = data if scenario == "usage" else dict(vault_only, **data, kind="create" if i == 1 else "snapshot")
                operation, body = wire(i, i, fields)
                start = time.perf_counter()
                request("PUT", route + "/snapshot", body, tag, operation)
                latency = time.perf_counter() - start
                tag, _ = request("GET", route)
                start = time.perf_counter()
                _, received = request("GET", route + "/snapshot", tag=tag)
                download = time.perf_counter() - start
                assert received == body
                if i > 2:
                    writes.append(latency)
                    reads.append(download)
        finally:
            connection.close()
            if process.poll() is None:
                if pidfile.exists():
                    os.kill(int(pidfile.read_text()), signal.SIGTERM)
                else:
                    os.killpg(process.pid, signal.SIGTERM)
            _, timing = process.communicate(timeout=30)
        rss = (re.search(r"(\d+)\s+maximum resident set size", timing) if sys.platform == "darwin"
               else re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", timing))
        if not rss:
            raise RuntimeError(timing)
        return {"wire_bytes": len(body), "iterations": iterations, "upload": summary(writes, len(body)),
                "download": summary(reads, len(body)),
                "service_peak_RSS_MiB": round(int(rss[1]) / (2**20 if sys.platform == "darwin" else 1024), 2)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, nargs="+")
    parser.add_argument("--iterations", type=int, choices=range(1, 28), default=20)
    parser.add_argument("--rounds", type=int, default=3)
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be positive")
    for run in range(args.rounds):
        for binary in (args.binary if run % 2 == 0 else args.binary[::-1]):
            for scenario, blocks in [("vault", 1), ("vault", 256), ("usage", 16)]:
                print(json.dumps({"binary": str(binary), "round": run + 1, "scenario": scenario,
                                  "blocks": blocks, **benchmark(binary, scenario, args.iterations, blocks)}), flush=True)
