#!/usr/bin/env bash
# Run the development topology as a long-lived demo managed by systemd.
#
#   demo.sh install   write and enable /etc/systemd/system/netguardia-demo.service
#   demo.sh up        build containers and the veth topology (ExecStartPre)
#   demo.sh run       run net-guardia in the foreground (ExecStart)
#   demo.sh setup     complete first-run setup once the API answers (ExecStartPost)
#   demo.sh stop      SIGTERM net-guardia and wait for it to exit (ExecStop)
#   demo.sh down      stop the demo containers (ExecStopPost)
#
# The demo keeps its own database and keys under /var/lib/netguardia-demo and
# /etc/netguardia-demo, separate from the E2E gate's net-guardia.db. Running the
# E2E gate rebuilds the same containers, so stop the demo first.

set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
UNIT_NAME="netguardia-demo.service"
UNIT_PATH="/etc/systemd/system/$UNIT_NAME"
CONF_DIR="/etc/netguardia-demo"
ENV_FILE="$CONF_DIR/demo.env"
PASSWORD_FILE="$CONF_DIR/admin-password"
STATE_DIR="$ROOT_DIR/.demo"
RUN_LOG="/var/log/netguardia-demo/run.log"
NG_API="http://10.10.3.10:8080"
VETH_QUEUES="${VETH_QUEUES:-4}"
SETUP_TIMEOUT_SECS=1800
CONTAINERS=(netguardia router external internal)

info() {
    printf '[demo] %s\n' "$*"
}

fatal() {
    printf '[demo] ERROR: %s\n' "$*" >&2
    exit 1
}

require_root() {
    [[ "$(id -u)" -eq 0 ]] || fatal "must run as root"
}

random_secret() {
    head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32
}

ensure_secrets() {
    install -d -m 700 "$CONF_DIR"
    if [[ ! -s "$ENV_FILE" ]]; then
        umask 077
        {
            printf 'NETGUARDIA_DB_KEY=%s\n' "$(random_secret)"
            printf 'NETGUARDIA_SECRETS_KEY=%s\n' "$(random_secret)"
            printf 'NETGUARDIA_DB_PATH=/root/NetGuardia/.demo/net-guardia.db\n'
        } >"$ENV_FILE"
    fi
    if [[ ! -s "$PASSWORD_FILE" ]]; then
        umask 077
        printf 'Demo%s!\n' "$(random_secret)" >"$PASSWORD_FILE"
    fi
}

ng_exec() {
    podman exec netguardia bash -lc "$1"
}

cmd_install() {
    require_root
    ensure_secrets
    cat >"$UNIT_PATH" <<EOF
[Unit]
Description=NetGuardia demo (podman development topology)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStartPre=/usr/bin/bash $ROOT_DIR/deploy/scripts/demo.sh up
ExecStart=/usr/bin/bash $ROOT_DIR/deploy/scripts/demo.sh run
ExecStartPost=/usr/bin/bash $ROOT_DIR/deploy/scripts/demo.sh setup
ExecStop=/usr/bin/bash $ROOT_DIR/deploy/scripts/demo.sh stop
ExecStopPost=/usr/bin/bash $ROOT_DIR/deploy/scripts/demo.sh down
# The first start compiles a release build inside the container.
TimeoutStartSec=3600
TimeoutStopSec=90
Restart=on-failure
RestartSec=15

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable "$UNIT_NAME"
    info "installed $UNIT_PATH; start it with: systemctl start $UNIT_NAME"
}

cmd_up() {
    require_root
    ensure_secrets
    mkdir -p "$STATE_DIR"
    VETH_QUEUES="$VETH_QUEUES" bash "$ROOT_DIR/deploy/scripts/dev.sh"
    podman exec internal sh -c \
        "pkill -f 'python3 -m http.server 80' 2>/dev/null; cd /var/www/html && nohup python3 -m http.server 80 >/tmp/ng-http.log 2>&1 &"
}

cmd_run() {
    require_root
    install -d -m 750 "$(dirname "$RUN_LOG")"
    podman exec -i --env-file "$ENV_FILE" netguardia \
        cargo run --release --bin net-guardia 2>&1 | tee -a "$RUN_LOG"
}

cmd_setup() {
    require_root
    local deadline=$((SECONDS + SETUP_TIMEOUT_SECS))
    local status=""
    while (( SECONDS < deadline )); do
        if status="$(ng_exec "curl -fsS --max-time 2 '$NG_API/api/setup/status'" 2>/dev/null)"; then
            break
        fi
        sleep 3
    done
    [[ -n "$status" ]] || fatal "API did not come up within ${SETUP_TIMEOUT_SECS}s"
    if grep -q '"setup_complete":true' <<<"$status"; then
        info "setup already complete"
        return 0
    fi

    local token
    token="$(sed -n 's/.*Setup token: //p' "$RUN_LOG" | tail -n 1 | tr -d '[:space:]')"
    [[ -n "$token" ]] || fatal "setup token not found in $RUN_LOG"
    local password
    password="$(tr -d '\n' <"$PASSWORD_FILE")"
    ng_exec "curl -fsS --max-time 20 -X POST '$NG_API/api/setup/complete' \
        -H 'Content-Type: application/json' -H 'X-Setup-Token: $token' \
        -d '{\"ingress_interface\":\"ng-ext\",\"egress_interface\":\"ng-int\",\"admin_password\":\"$password\",\"http_port\":8080}'" \
        >/dev/null
    info "setup complete; admin password is in $PASSWORD_FILE"
}

cmd_stop() {
    require_root
    local pids
    pids="$(ng_exec "pgrep -x net-guardia" 2>/dev/null || true)"
    [[ -n "$pids" ]] || return 0
    ng_exec "kill -TERM $pids" || true
    local deadline=$((SECONDS + 60))
    while (( SECONDS < deadline )); do
        ng_exec "pgrep -x net-guardia" >/dev/null 2>&1 || return 0
        sleep 1
    done
    info "net-guardia did not exit within 60s"
}

cmd_down() {
    require_root
    podman stop --ignore -t 10 "${CONTAINERS[@]}" >/dev/null 2>&1 || true
}

case "${1:-}" in
    install) cmd_install ;;
    up) cmd_up ;;
    run) cmd_run ;;
    setup) cmd_setup ;;
    stop) cmd_stop ;;
    down) cmd_down ;;
    *) fatal "usage: $0 {install|up|run|setup|stop|down}" ;;
esac
