#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
unit=openless-cloud-sync-webdav
if [[ "${1:-}" = --stage && $# = 2 && "$2" = /* && "$2" != / ]]; then
    mkdir -p "$2"
    root=$(cd "$2" && pwd -P)
    [[ "$root" != / && -z "$(ls -A "$root")" ]] || { echo "Empty staging directory required" >&2; exit 2; }
    revision=local
elif [[ $# = 0 && $EUID = 0 ]]; then
    root=
    [[ -z "$(git status --porcelain --untracked-files=all)" ]] || { echo "Clean checkout required" >&2; exit 1; }
    revision=$(git rev-parse HEAD)
    [[ -s /etc/openless-webdav/sync.env ]] || { echo "Provision /etc/openless-webdav/sync.env first" >&2; exit 1; }
    chown root:root /etc/openless-webdav/sync.env
    chmod 600 /etc/openless-webdav/sync.env
    id openless-webdav >/dev/null 2>&1 || useradd --system --user-group --home-dir /var/lib/openless-webdav --shell /usr/sbin/nologin openless-webdav
    install -d -m 0700 -o openless-webdav -g openless-webdav /var/lib/openless-webdav
else
    echo "Run as root on a prepared host or use --stage ABSOLUTE_DIRECTORY" >&2
    exit 2
fi

dest=$root/opt/openless-webdav
units=$root/etc/systemd/system
snippets=$root/etc/nginx/snippets
install -d -m 0755 "$dest" "$units" "$snippets"
install -m 0755 target/release/openless-cloud-sync "$dest/openless-cloud-sync.new"
if [[ -z "$root" ]]; then
    git archive --format=tar.gz --prefix=openless-webdav/ HEAD > "$dest/source.tar.gz.new"
else
    tar -czf "$dest/source.tar.gz.new" Cargo.toml Cargo.lock clippy.toml src migrations scripts/*.py scripts/*.sh docs deploy LICENSE THIRD_PARTY_NOTICES.md README.md
fi
printf 'SOURCE_ARCHIVE=/opt/openless-webdav/source.tar.gz\nSOURCE_REVISION=%s\n' "$revision" > "$dest/release.env.new"
chmod 0644 "$dest/source.tar.gz.new" "$dest/release.env.new"
for file in source.tar.gz release.env openless-cloud-sync; do
    mv -f "$dest/$file.new" "$dest/$file"
done
install -m 0644 deploy/"$unit"*.service deploy/"$unit"*.timer "$units/"
install -m 0644 deploy/nginx-apic-sync.conf.template "$snippets/openless-webdav.conf"
install -m 0644 deploy/nginx-webdav-limits.conf "$snippets/openless-webdav-limits.conf"
if [[ -z "$root" ]]; then
    systemctl daemon-reload
    systemctl enable "$unit.service" "$unit-prune.timer"
    systemctl restart "$unit.service" "$unit-prune.timer"
    curl --noproxy '*' --retry 8 --retry-connrefused --retry-delay 1 --fail --silent http://127.0.0.1:8790/healthz
    echo "Local service ready. Follow docs/deployment.md for the two nginx includes."
fi
