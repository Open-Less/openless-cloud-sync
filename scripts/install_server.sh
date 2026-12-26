#!/usr/bin/env bash
# Install only the V2 instance. V1 units, listeners, secrets and storage stay online.
set -euo pipefail
umask 077
if [[ $EUID -ne 0 || $# -lt 3 || $# -gt 5 ]]; then
    echo 'Usage: sudo bash scripts/install_server.sh DOMAIN CERTIFICATE CERTIFICATE_KEY [HTTPS_PORT] [UPSTREAM_PORT]' >&2
    exit 2
fi
domain=$1
cert=$2
key=$3
https_port=${4:-9444}
upstream_port=${5:-8789}
name=openless-cloud-sync-v2
account=openless-sync-v2
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
root=/opt/$name
env_file=/etc/$name/sync.env
unit_dir=/etc/systemd/system
site=/etc/nginx/sites-available/$name
enabled=/etc/nginx/sites-enabled/$name
units=("$name.service" "$name-backup.service" "$name-backup.timer" "$name-prune.service" "$name-prune.timer")
enabled_units=("$name.service" "$name-backup.timer" "$name-prune.timer")
for tool in systemctl nginx python3 curl install sha256sum git flock; do command -v "$tool" >/dev/null; done
exec 9>"/run/lock/$name.lock"
flock -n 9 || { echo 'Another V2 installation is active' >&2; exit 1; }
for port in "$https_port" "$upstream_port"; do
    [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && (( port <= 65535 )) || exit 2
done
python3 "$source_dir/scripts/check_install.py" "$env_file" "$https_port" "$upstream_port"
[[ -z "$(git -C "$source_dir" status --porcelain)" ]] || { echo 'Expected a clean committed tree' >&2; exit 1; }
binary=$source_dir/target/release/openless-cloud-sync
[[ -s "$cert" && -s "$key" && -x "$binary" && ! -L "$binary" ]] || { echo 'Check TLS files and release binary' >&2; exit 1; }
[[ ! -L "$site" && ( ! -e "$enabled" || -L "$enabled" ) && ( ! -e "$root/current" || -L "$root/current" ) ]] || exit 1
previous=$(readlink "$root/current" || :)
[[ -z "$previous" || "$previous" == "$root/releases/"* ]] || exit 1
nginx -t
getent passwd "$account" >/dev/null || useradd --system --user-group --home-dir "/var/lib/$name" --shell /usr/sbin/nologin "$account"
[[ $(id -u "$account") != 0 && $(id -gn "$account") == "$account" ]] || exit 1
install -d -m 0700 -o "$account" -g "$account" "/var/lib/$name" "/var/backups/$name"
install -d -m 0755 "$root" "$root/releases"
revision=$(git -C "$source_dir" rev-parse HEAD)
release=$(mktemp -d "$root/releases/${revision:0:12}-XXXXXXXX")
chmod 0755 "$release"
install -m 0755 "$binary" "$release/openless-cloud-sync"
install -m 0644 "$source_dir/scripts/backup.py" "$source_dir/LICENSE" "$source_dir/THIRD_PARTY_NOTICES.md" "$release/"
install -m 0644 "$source_dir/deploy/service-index.html" "$release/index.html"
git -C "$source_dir" archive --format=tar.gz --output="$release/source.tar.gz" HEAD
printf '%s\n' "$revision" > "$release/REVISION"
chmod 0644 "$release/source.tar.gz" "$release/REVISION"
install -d -m 0700 "/var/backups/$name-config"
snapshot=$(mktemp -d "/var/backups/$name-config/$(date -u +%Y%m%dT%H%M%SZ)-XXXXXXXX")
install -m 0600 "$env_file" "$snapshot/sync.env"
printf '%s\n' "$previous" > "$snapshot/previous"
for unit in "${units[@]}"; do
    [[ ! -L "$unit_dir/$unit" ]] || exit 1
    if [[ -f "$unit_dir/$unit" ]]; then cp -p "$unit_dir/$unit" "$snapshot/$unit"; fi
done
if [[ -f "$site" ]]; then cp -p "$site" "$snapshot/site"; fi
if [[ -L "$enabled" ]]; then readlink "$enabled" > "$snapshot/enabled"; fi
for unit in "${enabled_units[@]}"; do
    if systemctl is-enabled --quiet "$unit" 2>/dev/null; then touch "$snapshot/$unit.enabled"; fi
    if systemctl is-active --quiet "$unit"; then touch "$snapshot/$unit.active"; fi
done
python3 "$source_dir/scripts/render_nginx.py" "$domain" "$cert" "$key" \
    --https-port "$https_port" --upstream-port "$upstream_port" > "$snapshot/site.new"
activate_release() {
    ln -sfn "$1" "$root/current.next"
    mv -Tf "$root/current.next" "$root/current"
}
rollback() {
    status=$?
    trap - EXIT
    if (( status == 0 )); then return; fi
    set +e
    echo "Activation failed. Restoring V2 configuration from $snapshot" >&2
    systemctl disable --now "${enabled_units[@]}" >/dev/null 2>&1
    systemctl stop "$name-backup.service" "$name-prune.service" >/dev/null 2>&1
    if [[ -n "$previous" ]]; then activate_release "$previous"; else rm -f "$root/current"; fi
    for unit in "${units[@]}"; do
        if [[ -f "$snapshot/$unit" ]]; then
            cp -p "$snapshot/$unit" "$unit_dir/$unit"
        else
            rm -f "$unit_dir/$unit"
        fi
    done
    if [[ -f "$snapshot/site" ]]; then cp -p "$snapshot/site" "$site"; else rm -f "$site"; fi
    if [[ -f "$snapshot/enabled" ]]; then ln -sfn "$(cat "$snapshot/enabled")" "$enabled"; else rm -f "$enabled"; fi
    systemctl daemon-reload
    for unit in "${enabled_units[@]}"; do
        if [[ -f "$snapshot/$unit.enabled" ]]; then systemctl enable "$unit"; fi
        if [[ -f "$snapshot/$unit.active" ]]; then systemctl start "$unit"; fi
    done
    nginx -t && systemctl reload nginx
    exit "$status"
}
trap rollback EXIT
install -m 0644 "$snapshot/site.new" "$site"
ln -sfn "$site" "$enabled"
nginx -t
for unit in "${units[@]}"; do install -m 0644 "$source_dir/deploy/$unit" "$unit_dir/$unit"; done
activate_release "$release"
systemctl daemon-reload
systemctl restart "$name.service"
check=(curl --noproxy '*' --fail --silent --show-error --retry 10 --retry-connrefused --retry-delay 1 --max-time 15)
"${check[@]}" "http://127.0.0.1:$upstream_port/healthz" >/dev/null
systemctl start "$name-backup.service"
systemctl enable "$name.service"
systemctl enable --now "$name-backup.timer" "$name-prune.timer"
systemctl reload nginx
origin="https://$domain:$https_port"
check+=(--resolve "$domain:$https_port:127.0.0.1")
"${check[@]}" "$origin/v2/capabilities" | python3 -c 'import json,sys; c=json.load(sys.stdin); sys.exit(0 if c.get("protocolVersion")==2 and c.get("cryptoProfile")=="openless-hybrid-v2" else 1)'
"${check[@]}" "$origin/revision" | cmp - "$release/REVISION"
"${check[@]}" "$origin/source.tar.gz" | cmp - "$release/source.tar.gz"
echo "Deployment healthy: $origin/v2/capabilities"
echo "Release: $release"
echo "Previous V2 configuration: $snapshot"
