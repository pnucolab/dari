#!/bin/bash
# Install a systemd timer on the Docker host that runs auto-update.sh
# on the schedule given by AUTO_UPDATE_SCHEDULE in .env.
set -euo pipefail
DARI_DIR="$(cd "$(dirname "$0")" && pwd)"

if ! command -v jq >/dev/null; then
    echo "auto-update.sh needs jq on the Docker host (e.g. apt install jq)" >&2
    exit 1
fi

SCHEDULE=$(grep -E '^AUTO_UPDATE_SCHEDULE=' "$DARI_DIR/.env" | cut -d= -f2- || true)
SCHEDULE=${SCHEDULE:-"*-*-* 04:00:00"}

cat > /etc/systemd/system/dari-update.service <<UNIT
[Unit]
Description=Apply security updates to DARI containers
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
ExecStart=$DARI_DIR/auto-update.sh
UNIT

cat > /etc/systemd/system/dari-update.timer <<UNIT
[Unit]
Description=DARI security update check

[Timer]
OnCalendar=$SCHEDULE
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
UNIT

systemctl daemon-reload
systemctl enable --now dari-update.timer
systemctl list-timers dari-update.timer --no-pager
