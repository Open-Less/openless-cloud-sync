#!/usr/bin/env bash
# Exercise a real systemd installation on an ephemeral GitHub-hosted Ubuntu runner only.
set -euo pipefail
[[ "$EUID" == 0 && "${1:-}" == --disposable-runner && -e /run/systemd/system ]] || exit 2
name=openless-cloud-sync-v2
domain=sync.localhost
for entry in "/etc/$name" "/var/lib/$name" "/opt/$name" "/etc/nginx/sites-enabled/$name" /etc/nginx/sites-enabled/legacy-fixture; do
    [[ ! -e "$entry" && ! -L "$entry" ]] || exit 2
done
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
chmod 0755 "$dir"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$domain" \
    -addext "subjectAltName=DNS:$domain" -keyout "$dir/key" -out "$dir/cert" 2>/dev/null
export CURL_CA_BUNDLE="$dir/cert"
install -d -m 0700 "/etc/$name"
install -m 0600 /dev/null "/etc/$name/sync.env"
cat > "/etc/$name/sync.env" <<'ENV'
SYNC_AUTH_MODE=github
SYNC_BIND=127.0.0.1:8789
SYNC_DATABASE=/var/lib/openless-cloud-sync-v2/sync-v2.db
SYNC_GITHUB_CLIENT_ID=isolated_fixture
SYNC_GITHUB_CLIENT_SECRET=only_a_nonproduction_fixture_for_ci
SYNC_ACCESS_MODE=restricted
SYNC_ALLOW_LOCAL_HTTP=false
ENV
cat > /etc/nginx/sites-enabled/legacy-fixture <<CONF
map \$request_id \$openless_sync_request_id { default \$request_id; }
limit_conn_zone \$binary_remote_addr zone=openless_sync_per_ip:10m;
limit_conn_zone \$server_name zone=openless_sync_total:1m;
server {
    listen 127.0.0.1:9443 ssl;
    server_name $domain;
    ssl_certificate $dir/cert;
    ssl_certificate_key $dir/key;
    location = /v1/capabilities { return 200 "fixture-v1"; }
}
CONF
nginx -t
systemctl restart nginx
verify_legacy() {
    [[ "$(curl --noproxy '*' -fsS --resolve "$domain:9443:127.0.0.1" "https://$domain:9443/v1/capabilities")" == fixture-v1 ]]
}
verify_legacy
# A failed first activation must not leave a virtual host, unit link or running timer.
if bash scripts/install_server.sh wrong.localhost "$dir/cert" "$dir/key"; then
    echo "Unexpected success for a mismatched hostname on first install" >&2
    exit 1
fi
[[ ! -L "/opt/$name/current" && ! -L "/etc/nginx/sites-enabled/$name" ]]
[[ ! -e "/etc/nginx/sites-available/$name" && -s "/var/lib/$name/sync-v2.db" ]]
for unit in "$name.service" "$name-backup.timer" "$name-prune.timer"; do
    [[ ! -e "/etc/systemd/system/$unit" ]]
    if systemctl is-active --quiet "$unit" || systemctl is-enabled --quiet "$unit" 2>/dev/null; then
        echo "Unexpected active or enabled V2 unit after rollback" >&2
        exit 1
    fi
done
verify_legacy
bash scripts/install_server.sh "$domain" "$dir/cert" "$dir/key"
current=$(readlink "/opt/$name/current")
site=$(sha256sum "/etc/nginx/sites-available/$name")
verify_legacy
# Mismatched certificate hostname fails only after the proxy is live.
if bash scripts/install_server.sh wrong.localhost "$dir/cert" "$dir/key"; then
    echo "Unexpected success for a mismatched hostname" >&2
    exit 1
fi
[[ $(readlink "/opt/$name/current") == "$current" ]]
[[ $(sha256sum "/etc/nginx/sites-available/$name") == "$site" ]]
for unit in "$name" "$name-backup.timer" "$name-prune.timer"; do
    systemctl is-active --quiet "$unit"
    systemctl is-enabled --quiet "$unit"
done
verify_legacy
curl --noproxy '*' -fsS --retry 6 --retry-all-errors --retry-delay 1 \
    --resolve "$domain:9444:127.0.0.1" "https://$domain:9444/v2/capabilities" >/dev/null
echo "PASS: V1 coexistence, V2 service, backup, TLS failure and rollback"
