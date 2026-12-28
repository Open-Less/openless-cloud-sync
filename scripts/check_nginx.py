#!/usr/bin/env python3
"""Check only the WebDAV mounts. Never read or reload the host configuration."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SNIPPET = (ROOT / "deploy/nginx-apic-sync.conf.template").read_text()
LIMITS = (ROOT / "deploy/nginx-webdav-limits.conf").read_text()


def check():
    locations = re.findall(r"^location \^~ (\S+) \{([^{}]+)\}", SNIPPET, re.M)
    assert [name for name, _ in locations] == ["/dav/", "/auth/sync/", "/sync-meta/"]
    assert len(re.findall(r"\blocation\s+", re.sub(r"#.*", "", SNIPPET))) == 3
    for name, block in locations:
        for line in ("access_log off;", "error_log /dev/null;", "proxy_buffering off;",
                     "proxy_request_buffering off;", "proxy_cache off;",
                     "proxy_pass http://127.0.0.1:8790;", "proxy_next_upstream off;"):
            assert line in block, (name, line)
        assert block.count("proxy_pass ") == 1
        assert "limit_req zone=" in block and "limit_req_status 429;" in block
    assert "/healthz" not in SNIPPET
    assert "client_max_body_size 16m;" in locations[0][1]


def config(directory, port, upstream):
    (directory / "logs").mkdir()
    (directory / "market").mkdir()
    (directory / "market/index.html").write_text("Marketplace")
    path = directory / "nginx.conf"
    rewritten = SNIPPET.replace("127.0.0.1:8790", f"127.0.0.1:{upstream}")
    path.write_text(f"""daemon off;
master_process off;
pid nginx.pid;
error_log logs/error.log;
events {{ worker_connections 256; }}
http {{
    access_log logs/access.log;
    client_body_temp_path client_body;
    proxy_temp_path proxy_body;
    fastcgi_temp_path fastcgi_body;
    scgi_temp_path scgi_body;
    uwsgi_temp_path uwsgi_body;
    {LIMITS}
    server {{
        listen 127.0.0.1:{port};
        server_name apic.openless.top;
        location / {{ root market; }}
        {rewritten}
    }}
}}
""")
    binary = os.environ.get("NGINX_BINARY") or shutil.which("nginx")
    if not binary:
        return None
    command = [binary, "-p", str(directory) + "/", "-c", str(path)]
    subprocess.run(command + ["-t"], check=True)
    return command


if __name__ == "__main__":
    check()
    (ROOT / "target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as folder:
        if config(Path(folder), 18081, 8790):
            print("nginx syntax and mount checks passed")
        else:
            print("Mount checks passed. nginx -t skipped because nginx is unavailable.")
