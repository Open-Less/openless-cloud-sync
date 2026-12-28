#!/usr/bin/env python3
"""Stage the release and exercise it with disposable loopback-only credentials."""
import contextlib
import http.client
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import tarfile
import tempfile
import time
import xml.etree.ElementTree as XML

import check_nginx


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def request(port, method, path, expected, token=None, data=None, **headers):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        connection.request(method, path, data, headers)
        response = connection.getresponse()
        content = response.read()
        assert response.status == expected, (method, response.status, expected)
        return response.headers, content
    finally:
        connection.close()


@contextlib.contextmanager
def running(command, port, path, env=None, stderr=None):
    process = subprocess.Popen(command, env=env, stderr=stderr)
    try:
        for _ in range(100):
            assert process.poll() is None, "Process stopped before readiness"
            try:
                request(port, "GET", path, 200)
                break
            except OSError:
                time.sleep(0.05)
        else:
            raise RuntimeError("Loopback server did not start")
        yield
    finally:
        if process.poll() is None:
            process.terminate()
        process.wait(timeout=10)


def smoke(root):
    subprocess.run(["bash", "scripts/install_server.sh", "--stage", str(root)], check=True)
    dest = root / "opt/openless-webdav"
    binary = dest / "openless-cloud-sync"
    source = dest / "source.tar.gz"
    with tarfile.open(source) as archive:
        names = archive.getnames()
        assert "src/main.rs" in names and "Cargo.lock" in names
        assert not any(name.endswith((".env", ".sqlite", ".pyc")) for name in names)
    port = free_port()
    tenant = secrets.token_hex(16)
    token = secrets.token_urlsafe(32)
    database = root / "test.sqlite"
    env = dict(BIND_ADDR=f"127.0.0.1:{port}", DATABASE_PATH=str(database),
               STATIC_TOKEN=token, STATIC_TENANT_ID=tenant,
               SOURCE_ARCHIVE=str(source), SOURCE_REVISION="test-build",
               STORAGE_KEY_HEX=secrets.token_hex(32))
    assert subprocess.run([binary], env=env, timeout=5).returncode != 0
    env["AUTH_MODE"] = "static"
    for override in ({"BIND_ADDR": "0.0.0.0:8790"}, {"PUBLIC_ORIGIN": "http://localhost"},
                     {"STATIC_TOKEN": "short"}, {"AUTH_MODE": "unknown"}):
        assert subprocess.run([binary], env={**env, **override}, timeout=5).returncode != 0
    folder = f"/dav/{tenant}/folder-secret/"
    path = folder + "file-secret"
    data = b"smoke-secret-document"
    check_nginx.check()
    with (root / "audit").open("wb") as log, running([binary], port, "/healthz", env, log):
        request(port, "GET", "/", 404)
        request(port, "POST", "/auth/sync/github", 404)
        for route in ("revision", "license", "third-party-notices"):
            public = request(port, "GET", "/sync-meta/" + route, 200)[1]
            assert public and public == request(port, "GET", "/" + route, 200)[1]
        assert request(port, "GET", "/sync-meta/source.tar.gz", 200)[1] == source.read_bytes()
        proxy_port = free_port()
        nginx = check_nginx.config(root, proxy_port, port)
        with running(nginx, proxy_port, "/") if nginx else contextlib.nullcontext():
            endpoint = proxy_port if nginx else port
            if nginx:
                assert request(endpoint, "GET", "/", 200)[1] == b"Marketplace"
                request(endpoint, "GET", "/healthz", 404)
                request(endpoint, "GET", "/license", 404)
                request(endpoint, "GET", "/sync-meta/license", 200)
            request(endpoint, "GET", "/auth/sync/capabilities", 200)
            request(endpoint, "OPTIONS", folder, 401, "invalid")
            options, _ = request(endpoint, "OPTIONS", folder, 200, token)
            assert "DAV" not in options
            assert options["Allow"] == "OPTIONS, HEAD, GET, PUT, DELETE, MKCOL, PROPFIND"
            request(endpoint, "MKCOL", folder, 201, token)
            headers, _ = request(endpoint, "PUT", path, 201, token, data, **{"If-None-Match": "*"})
            tag = headers["ETag"]
            request(endpoint, "GET", path, 304, token, **{"If-None-Match": tag})
            request(endpoint, "PUT", path, 428, token, data)
            request(endpoint, "GET", path + "%2Fbad", 400, token)
            xml = request(endpoint, "PROPFIND", folder, 207, token, Depth="1")[1]
            assert len(XML.fromstring(xml).findall("{DAV:}response")) == 2
            subprocess.run([binary, "prune"], env=env, check=True)
            assert request(endpoint, "GET", path, 200, token)[1] == data
            request(endpoint, "DELETE", path, 204, token, **{"If-Match": tag})
            request(endpoint, "DELETE", folder, 204, token)
    lines = (root / "audit").read_bytes().splitlines()
    assert len(lines) >= 15
    assert all(re.fullmatch(rb"[1-5][0-9]{2} (dav|auth|health|other) [0-9]+", line) for line in lines)
    for file in [database, root / "audit", *(root / "logs").glob("*.log")]:
        for marker in (data, token.encode(), b"folder-secret", b"file-secret"):
            assert marker not in file.read_bytes()
    print("Staging, static auth, DAV, metadata, prune and privacy checks passed",
          "through nginx" if nginx else "directly (nginx unavailable)")


if __name__ == "__main__":
    os.chdir(check_nginx.ROOT)
    with tempfile.TemporaryDirectory(dir=check_nginx.ROOT / "target") as folder:
        smoke(Path(folder))
