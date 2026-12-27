#!/bin/sh
# Instaluje agenta Portier jako usługę systemd.
# Użycie: sh install.sh ADRES_SERWERA TOKEN [NAZWA_MASZYNY]
set -eu
t() { [ "${PORTIER_JEZYK:-}" = en ] && echo "$2" || echo "$1"; }
[ $# -ge 2 ] || { t "Użycie: sh install.sh ADRES_SERWERA TOKEN [NAZWA]" "Usage: sh install.sh SERVER_ADDRESS TOKEN [NAME]"; exit 1; }
[ "$(id -u)" = 0 ] || { t "Uruchom przez sudo" "Run with sudo"; exit 1; }
URL=$1; TOKEN=$2; NAME=${3:-$(hostname)}
case $(uname -m) in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) t "Nieobsługiwany procesor: $(uname -m)" "Unsupported processor: $(uname -m)"; exit 1 ;;
esac
TMP=$(mktemp)
curl -fsSL "$URL/dl/portier-linux-$ARCH" -o "$TMP"
install -m 755 "$TMP" /usr/local/bin/portier
rm -f "$TMP"
umask 077
cat > /etc/portier-agent.env <<EOF
PORTIER_URL="$URL"
PORTIER_TOKEN="$TOKEN"
PORTIER_NAME="$NAME"
EOF
cat > /etc/systemd/system/portier-agent.service <<EOF
[Unit]
Description=Portier agent
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=/etc/portier-agent.env
ExecStart=/usr/local/bin/portier agent
Restart=always
RestartSec=5
StateDirectory=portier-agent
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=true
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
chmod 644 /etc/systemd/system/portier-agent.service
systemctl daemon-reload
systemctl enable portier-agent
systemctl restart portier-agent
t "Gotowe. Podgląd: journalctl -u portier-agent -f" "Done. To follow the log: journalctl -u portier-agent -f"
