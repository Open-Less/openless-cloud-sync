#!/usr/bin/env python3
"""Exercise a real V2 service process with temporary synthetic data and no external calls."""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[1]


def b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def make_snapshot(owner: str, base_revision: str, revision: str, kind: str, vault_id: str, key_id: str, salt: bytes, nonce: bytes, parent_sha256=None) -> dict:
    ciphertext = bytes([nonce[0] ^ 0x2A]) * 65552
    snapshot = {
        "protocolVersion": 2,
        "payloadSchemaVersion": 1,
        "ownerGithubId": owner,
        "vaultId": vault_id,
        "keyId": key_id,
        "baseRevision": base_revision,
        "revision": revision,
        "operationId": str(uuid.uuid4()),
        "kind": kind,
        "cryptoProfile": "openless-hybrid-v2",
        "kdf": {
            "name": "argon2id",
            "version": 19,
            "memoryKiB": 65536,
            "iterations": 3,
            "parallelism": 4,
            "salt": b64(salt),
        },
        "aead": "xchacha20poly1305-ietf",
        "codec": "ol-json-pad64k-v2",
        "nonce": b64(nonce),
        "kemCiphertext": b64(bytes([7]) * 1120),
        "mlDsaSignature": b64(bytes([8]) * 3309),
        "ed25519Signature": b64(bytes([9]) * 64),
        "ciphertextSha256": hashlib.sha256(ciphertext).hexdigest(),
        "ciphertext": b64(ciphertext),
    }
    if parent_sha256 is not None:
        snapshot["parentSha256"] = parent_sha256
    return snapshot


def request(origin: str, path: str, token=None, method="GET", body=None, headers=None):
    wire = None if body is None else json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode()
    req_headers = {"Authorization": f"Bearer {token}"} if token is not None else {}
    if wire is not None:
        req_headers["Content-Type"] = "application/json"
    req_headers.update(headers or {})
    req = urllib.request.Request(origin + path, data=wire, headers=req_headers, method=method)
    try:
        response = urllib.request.urlopen(req, timeout=10)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        data = response.read()
        return response.status, response.headers, json.loads(data) if data else None


def start_process(executable: Path, env: dict, logfile: Path, origin: str) -> subprocess.Popen:
    output = logfile.open("ab")
    process = subprocess.Popen([str(executable)], env=env, stdout=output, stderr=subprocess.STDOUT)
    output.close()
    for _ in range(100):
        if process.poll() is not None:
            raise RuntimeError("service exited during startup")
        try:
            if request(origin, "/healthz")[0] == 200:
                return process
        except OSError:
            pass
        time.sleep(0.05)
    process.terminate()
    process.wait(timeout=10)
    raise RuntimeError("startup timeout")


def smoke_github_mode(executable: Path) -> None:
    port = free_port()
    token = secrets.token_urlsafe(32)
    legacy_token = secrets.token_urlsafe(32)
    origin = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryDirectory(prefix="openless-smoke-gh-") as temporary:
        root = Path(temporary)
        database = root / "sync-v2.db"
        logfile = root / "service.log"
        legacy = root / "sync.db"
        with sqlite3.connect(legacy) as db:
            db.executescript((ROOT / "migrations/001_initial.sql").read_text(encoding="utf-8"))
            db.execute("INSERT INTO sessions VALUES(?,?,?)", (hashlib.sha256(legacy_token.encode()).hexdigest(), "12345", int(time.time()) + 900))
            legacy_meta = {"protocolVersion": 1, "state": "empty", "ownerGithubId": "12345", "revision": "0", "vaultId": None, "keyId": None, "updatedAt": None, "payloadSchemaVersion": None, "ciphertextBytes": 0, "ciphertextSha256": None, "lastOperationId": None}
            db.execute("INSERT INTO vaults VALUES(?,?,?)", ("12345", json.dumps(legacy_meta), b"legacy-v1-blob"))
        env = {
            **os.environ,
            "SYNC_BIND": f"127.0.0.1:{port}",
            "SYNC_DATABASE": str(database),
            "SYNC_AUTH_MODE": "github",
            "SYNC_GITHUB_CLIENT_ID": "synthetic_test_app",
            "SYNC_GITHUB_CLIENT_SECRET": "synthetic-test-only-client-secret",
            "SYNC_ALLOW_LOCAL_HTTP": "true",
            "SYNC_ACCESS_MODE": "restricted",
            "SYNC_ALLOWED_GITHUB_IDS": "12345",
        }
        original = legacy.read_bytes()
        rejected = subprocess.run([str(executable)], env={**env, "SYNC_DATABASE": str(legacy)},
                                  capture_output=True, timeout=10)
        assert rejected.returncode != 0 and legacy.read_bytes() == original
        vault_id, key_id = str(uuid.uuid4()), str(uuid.uuid4())
        salt = bytes(range(16))
        rev1 = make_snapshot("12345", "0", "1", "create", vault_id, key_id, salt, bytes([1] * 24))
        rev2 = make_snapshot("12345", "1", "2", "snapshot", vault_id, key_id, salt, bytes([2] * 24), parent_sha256=rev1["ciphertextSha256"])

        process = start_process(executable, env, logfile, origin)
        try:
            status, _, caps = request(origin, "/v2/capabilities")
            assert status == 200 and caps["protocolVersion"] == 2 and caps["authMode"] == "github"
            assert request(origin, "/v1/capabilities")[0] == 404
            assert request(origin, "/v2/auth/token", token=token, method="POST")[0] == 404
            assert request(origin, "/v2/me/vault", token=legacy_token)[0] == 401
            with sqlite3.connect(database) as db:
                db.execute("INSERT INTO sessions_v2 VALUES(?,?,?,?)", (hashlib.sha256(token.encode()).hexdigest(), "12345", "github", int(time.time()) + 900))
            status, headers, meta0 = request(origin, "/v2/me/vault", token=token)
            assert status == 200 and meta0["state"] == "empty" and meta0["revision"] == "0"
            wire = json.dumps(rev1, ensure_ascii=False, separators=(",", ":")).encode()
            # Send a complete request, then deliberately discard its response.
            with socket.create_connection(("127.0.0.1", port), timeout=10) as connection:
                header = (
                    f"PUT /v2/me/vault/snapshot HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\n"
                    f"If-Match: {headers['ETag']}\r\nIdempotency-Key: {rev1['operationId']}\r\n"
                    f"Content-Type: application/json\r\nContent-Length: {len(wire)}\r\nConnection: close\r\n\r\n"
                )
                connection.sendall(header.encode() + wire)
                while connection.recv(65536):
                    pass
            status, _, receipt = request(origin, f"/v2/me/operations/{rev1['operationId']}", token=token)
            assert status == 200 and receipt["committedRevision"] == "1"
            status, replay_headers, replay = request(
                origin, "/v2/me/vault/snapshot", token=token, method="PUT", body=rev1,
                headers={"If-Match": headers["ETag"], "Idempotency-Key": rev1["operationId"]},
            )
            assert status == 200 and replay_headers["Idempotency-Replayed"] == "true" and replay == receipt
            status, headers1, _ = request(origin, "/v2/me/vault", token=token)
            assert status == 200
            status, _, receipt2 = request(
                origin, "/v2/me/vault/snapshot", token=token, method="PUT", body=rev2,
                headers={"If-Match": headers1["ETag"], "Idempotency-Key": rev2["operationId"]},
            )
            assert status == 200 and receipt2["committedRevision"] == "2"
            process.terminate()
            process.wait(timeout=15)
            process = start_process(executable, env, logfile, origin)
            status, headers2, meta2 = request(origin, "/v2/me/vault", token=token)
            assert status == 200 and meta2["revision"] == "2"
            status, snap_headers, latest = request(origin, "/v2/me/vault/snapshot", token=token, headers={"If-Match": headers2["ETag"]})
            assert status == 200 and snap_headers["ETag"] == headers2["ETag"] and latest == rev2
            status, parent_headers, parent = request(origin, "/v2/me/vault/revisions/1", token=token, headers={"If-Match": headers2["ETag"]})
            assert status == 200 and parent_headers["ETag"] == headers2["ETag"] and parent == rev1
            assert request(origin, "/v2/auth/session", token=token, method="DELETE")[0] == 204
            assert request(origin, "/v2/me/vault", token=token)[0] == 401
        finally:
            process.terminate()
            process.wait(timeout=15)
        assert legacy.read_bytes() == original
        with sqlite3.connect(legacy) as db:
            assert db.execute("SELECT snapshot FROM vaults WHERE owner='12345'").fetchone() == (b"legacy-v1-blob",)
            assert db.execute("SELECT count(*) FROM sessions").fetchone() == (1,)
        logs = logfile.read_text(encoding="utf-8")
        db_bytes = database.read_bytes()
        for forbidden in [token, legacy_token, rev1["ciphertext"], rev2["ciphertext"], "synthetic-test-only-client-secret"]:
            assert forbidden not in logs, "sensitive value in service log"
            if forbidden not in (rev1["ciphertext"], rev2["ciphertext"]):
                assert forbidden.encode() not in db_bytes, "credential persisted unexpectedly"


def smoke_token_mode(executable: Path) -> None:
    port = free_port()
    static_token = secrets.token_urlsafe(32)
    static_digest = hashlib.sha256(static_token.encode()).hexdigest()
    origin = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryDirectory(prefix="openless-smoke-tk-") as temporary:
        root = Path(temporary)
        database = root / "sync-v2-token.db"
        logfile = root / "service.log"
        env = {
            **os.environ,
            "SYNC_BIND": f"127.0.0.1:{port}",
            "SYNC_DATABASE": str(database),
            "SYNC_AUTH_MODE": "token",
            "SYNC_SELF_HOSTED_TOKEN_SHA256": static_digest,
            "SYNC_SELF_HOSTED_USER_ID": "777",
            "SYNC_SELF_HOSTED_LOGIN": "self-hosted-smoke",
            "SYNC_ALLOW_LOCAL_HTTP": "true",
        }
        process = start_process(executable, env, logfile, origin)
        try:
            status, _, caps = request(origin, "/v2/capabilities")
            assert status == 200 and caps["authMode"] == "token" and caps["githubClientId"] == "self-hosted"
            assert request(origin, "/v2/auth/github", token=static_token, method="POST")[0] == 404
            status, _, session = request(origin, "/v2/auth/token", token=static_token, method="POST")
            assert status == 200 and session["protocolVersion"] == 2 and session["account"]["githubId"] == "777"
            access_token = session["accessToken"]
            status, headers, meta = request(origin, "/v2/me/vault", token=access_token)
            assert status == 200 and meta["state"] == "empty"
            rev1 = make_snapshot("777", "0", "1", "create", str(uuid.uuid4()), str(uuid.uuid4()), bytes(range(16)), bytes([3] * 24))
            status, _, receipt = request(
                origin, "/v2/me/vault/snapshot", token=access_token, method="PUT", body=rev1,
                headers={"If-Match": headers["ETag"], "Idempotency-Key": rev1["operationId"]},
            )
            assert status == 200 and receipt["committedRevision"] == "1"
            assert request(origin, "/v2/auth/session", token=access_token, method="DELETE")[0] == 204
            assert request(origin, "/v2/me/vault", token=access_token)[0] == 401
        finally:
            process.terminate()
            process.wait(timeout=15)
        logs = logfile.read_text(encoding="utf-8")
        db_bytes = database.read_bytes()
        for forbidden in [static_token, static_digest, access_token]:
            assert forbidden not in logs, "sensitive token or digest in service log"
            assert forbidden.encode() not in db_bytes, "raw token or static digest persisted in database"


def main() -> None:
    executable = ROOT / "target/release/openless-cloud-sync"
    if not executable.exists():
        raise SystemExit("Build the release binary first")
    smoke_github_mode(executable)
    smoke_token_mode(executable)
    print("PASS: V2 real HTTP process (github + token modes), V1 isolation, delta chain, recovery, restart, redaction")


if __name__ == "__main__":
    main()
