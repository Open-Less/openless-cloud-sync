"""Reject an installation that could take over the original service or bypass TLS."""
from pathlib import Path
import re
import sys

DATABASE = Path("/var/lib/openless-cloud-sync-v2/sync-v2.db")


def validate(lines, https_port, upstream_port):
    ports = {https_port, upstream_port}
    if len(ports) != 2 or not all(0 < port <= 65535 for port in ports):
        raise ValueError("Expected two distinct TCP ports")
    if ports.intersection({9443, 8788}):
        raise ValueError("Reserved V1 listener")
    values = {}
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        key, separator, value = line.partition("=")
        if not separator or not re.fullmatch(r"SYNC_[A-Z0-9_]+", key) or key in values:
            raise ValueError("Expected unique SYNC_ assignments")
        if any(char in value for char in ("'", '"', "\\", "\0")) or "REPLACE_WITH" in value:
            raise ValueError("Unexpected placeholder, quote or continuation in sync.env")
        values[key] = value
    if values.get("SYNC_BIND") != f"127.0.0.1:{upstream_port}":
        raise ValueError("SYNC_BIND must match the IPv4 loopback upstream")
    if values.get("SYNC_DATABASE") != str(DATABASE):
        raise ValueError("SYNC_DATABASE must use the isolated V2 database")
    if values.get("SYNC_ALLOW_LOCAL_HTTP", "false") != "false":
        raise ValueError("Production must require the trusted HTTPS proxy")


def main():
    env = Path(sys.argv[1])
    info = env.stat()
    if env.resolve() != env or info.st_uid != 0 or info.st_mode & 0o7777 != 0o600 or info.st_nlink != 1:
        raise ValueError("Expected a private root-owned sync.env with mode 0600")
    for location in (DATABASE, Path("/var/backups/openless-cloud-sync-v2"), Path("/opt/openless-cloud-sync-v2")):
        if location.resolve() != location or location.is_symlink():
            raise ValueError("Service paths may not be symlinks")
    if DATABASE.exists() and (not DATABASE.is_file() or DATABASE.stat().st_nlink != 1):
        raise ValueError("Expected a dedicated database file")
    validate(env.read_text(encoding="utf-8").splitlines(), int(sys.argv[2]), int(sys.argv[3]))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError):
        sys.exit("Unsafe V2 deployment configuration. Check paths, permissions, TLS and ports.")
