#!/bin/sh
# Installs or updates the dashboard on a Proxmox VE host. Run as root:  sh install.sh [address-you-open-in-the-browser]
set -eu
WHO=painel@pve APP=/opt/painel-pve ENV=/etc/painel-pve.env UNIT=/etc/systemd/system/painel-pve.service
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "Run this as root." >&2; exit 1; }
command -v pveum >/dev/null || { echo "This must run on a Proxmox VE host." >&2; exit 1; }

if [ ! -f "$ENV" ]; then
  HOST=${1:-$(hostname -I | cut -d' ' -f1)}
  [ -n "$HOST" ] || { echo "Usage: sh install.sh <address>" >&2; exit 1; }
  AUDIT=VM.Audit,VM.PowerMgmt,Sys.Audit,Datastore.Audit
  if ! pveum role list --output-format json | grep -q '"PainelPVE"'; then
    # VM.GuestAgent.Audit exists since Proxmox VE 9; before that, VM.Monitor
    pveum role add PainelPVE --privs "$AUDIT,VM.GuestAgent.Audit" 2>/dev/null || pveum role add PainelPVE --privs "$AUDIT,VM.Monitor"
  fi
  pveum user list --output-format json | grep -q '"painel@pve"' || pveum user add painel@pve --comment "Neon dashboard"
  if pveum user token list painel@pve --output-format json | grep -q '"web"'; then
    echo "The token painel@pve!web already exists, but $ENV doesn't. Restore that file, or delete the token and run this again:" >&2
    echo "  pveum user token remove painel@pve web" >&2; exit 1
  fi
  SECRET=$(pveum user token add painel@pve web --privsep 1 --output-format json | sed -n 's/.*"value" *: *"\([^"]*\)".*/\1/p')
  [ -n "$SECRET" ] || { echo "Couldn't create the API token." >&2; exit 1; }
  pveum acl modify / --users painel@pve --roles PainelPVE
  pveum acl modify / --tokens 'painel@pve!web' --roles PainelPVE
  ( umask 077; cat > "$ENV" <<EOT
PVE_TOKEN_ID=$WHO!web
PVE_TOKEN_SECRET=$SECRET
HOST=$HOST
PORT=8443
EOT
  )
fi

mkdir -p "$APP"
cp -R painel.py web lang "$APP/"
cp painel-pve.service "$UNIT"
systemctl daemon-reload
systemctl enable painel-pve
systemctl restart painel-pve
sleep 2
systemctl is-active painel-pve >/dev/null || { journalctl -u painel-pve -n 20 --no-pager; exit 1; }
HOST=$(sed -n 's/^HOST=//p' "$ENV") PORT=$(sed -n 's/^PORT=//p' "$ENV")
echo "Ready: https://$HOST:${PORT:-8443}"
