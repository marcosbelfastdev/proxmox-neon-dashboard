#!/bin/sh
# Proxmox Neon Dashboard: installs, updates, or removes it. In the Proxmox VE shell, as root:
#   bash -c "$(curl -fsSL https://raw.githubusercontent.com/marcosbelfastdev/proxmox-neon-dashboard/main/install.sh)"
# Without questions: YES=1 HOST=192.168.1.10 PORT=8443 sh install.sh
set -eu

REPO=marcosbelfastdev/proxmox-neon-dashboard
WHO=painel@pve APP=/opt/painel-pve ENV=/etc/painel-pve.env DATA=/var/lib/painel-pve
UNIT=/etc/systemd/system/painel-pve.service
TMP=

say() { printf '%s\n' "$*"; }
fail() { printf '\n%s\n' "$*" >&2; exit 1; }
# m "English" "Português"
m() { if [ "$L" = pt ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
# ask "question" "default" -> $ANSWER
ask() {
  ANSWER=
  if [ -z "${YES:-}" ]; then
    printf '%s [%s]: ' "$1" "$2" > /dev/tty
    IFS= read -r ANSWER < /dev/tty || fail "$(m 'Canceled.' 'Cancelado.')"
  fi
  ANSWER=${ANSWER:-$2}
}
yes() { case "$ANSWER" in [yYsS]*) return 0;; *) return 1;; esac; }

fetch() {   # the files next to this script, or the latest version from GitHub
  SRC=$(cd "$(dirname "$0")" 2>/dev/null && pwd || echo /)
  if [ -f "$SRC/painel.py" ] && [ -f "$SRC/install.sh" ]; then return; fi
  TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
  m 'Downloading…' 'Baixando…'; echo
  curl -fsSL "https://github.com/$REPO/archive/refs/heads/main.tar.gz" -o "$TMP/a.tgz" || fail "$(m "Couldn't download from GitHub." 'Não consegui baixar do GitHub.')"
  tar -xzf "$TMP/a.tgz" -C "$TMP"
  SRC=$(dirname "$(ls "$TMP"/*/painel.py)")
}

copy_and_start() {
  mkdir -p "$APP"
  cp -R "$SRC/painel.py" "$SRC/web" "$SRC/lang" "$APP/"
  cp "$SRC/painel-pve.service" "$UNIT"
  systemctl daemon-reload
  systemctl enable painel-pve >/dev/null 2>&1
  systemctl restart painel-pve
  HOST=$(sed -n 's/^HOST=//p' "$ENV") PORT=$(sed -n 's/^PORT=//p' "$ENV") BIND=$(sed -n 's/^BIND=//p' "$ENV")
  PORT=${PORT:-8443}; [ "$PORT" = 443 ] && URL="https://$HOST" || URL="https://$HOST:$PORT"
  m 'Starting…' 'Iniciando…'; echo
  n=0
  until curl -fsk -m 5 --resolve "$HOST:$PORT:${BIND:-127.0.0.1}" "https://$HOST:$PORT/saude" 2>/dev/null | grep -q true; do
    n=$((n + 1))
    if [ $n -ge 15 ]; then
      journalctl -u painel-pve -n 15 --no-pager >&2 || true
      fail "$(m 'It was installed, but it is not answering properly. The log is above.' 'Foi instalado, mas não está respondendo direito. O registro está acima.')"
    fi
    sleep 1
  done
  echo; say "✔ $(m 'Ready. Open' 'Pronto. Abra') $URL"
  say "  $(m 'Sign in with your Proxmox user, such as root. The browser may warn about the certificate the first time.' 'Entre com o seu usuário do Proxmox, como o root. O navegador pode avisar sobre o certificado na primeira vez.')"
}

install_new() {
  command -v python3 >/dev/null || fail "$(m 'python3 is missing.' 'Falta o python3.')"
  DEF=${HOST:-$(hostname -I 2>/dev/null | cut -d' ' -f1)}
  while :; do
    ask "$(m 'IP or name you will type in the browser' 'IP ou nome que você vai digitar no navegador')" "$DEF"
    HOST=$(printf '%s' "$ANSWER" | sed 's#^https\{0,1\}://##; s#[:/].*$##' | tr 'A-Z' 'a-z')
    printf '%s' "$HOST" | grep -Eq '^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$' && break
    [ -z "${YES:-}" ] || fail "HOST?"
    m 'That address is not valid.' 'Esse endereço não é válido.'; echo
  done
  DEF=${PORT:-8443}
  while :; do
    ask "$(m 'Port' 'Porta')" "$DEF"; PORT=$ANSWER
    if ! printf '%s' "$PORT" | grep -Eq '^[1-9][0-9]{0,4}$' || [ "$PORT" -gt 65535 ]; then MSG=$(m 'That port is not valid.' 'Essa porta não é válida.')
    elif ss -Hltn 2>/dev/null | awk '{print $4}' | grep -q ":$PORT\$"; then MSG=$(m 'That port is already in use.' 'Essa porta já está em uso.')
    else break; fi
    [ -z "${YES:-}" ] || fail "$MSG"
    say "$MSG"
  done
  echo
  m 'This will create a Proxmox role and user with an API token, and a service that runs as root on this host.' 'Isto vai criar um papel e um usuário no Proxmox com um token de API, e um serviço que roda como root neste host.'; echo
  ask "$(m 'Install now? (y/n)' 'Instalar agora? (s/n)')" "$(m y s)"; yes || fail "$(m 'Nothing was changed.' 'Nada foi alterado.')"
  fetch

  if pveum user token list $WHO --output-format json 2>/dev/null | grep -q '"web"'; then
    m "The API token $WHO!web is left over from an earlier install." "O token de API $WHO!web sobrou de uma instalação anterior."; echo
    ask "$(m 'Replace it? (y/n)' 'Trocar por um novo? (s/n)')" n; yes || fail "$(m 'Nothing was changed.' 'Nada foi alterado.')"
    pveum user token remove $WHO web
  fi
  AUDIT=VM.Audit,VM.PowerMgmt,Sys.Audit,Datastore.Audit
  if ! pveum role list --output-format json | grep -q '"PainelPVE"'; then
    # VM.GuestAgent.Audit exists since Proxmox VE 9; before that, VM.Monitor
    pveum role add PainelPVE --privs "$AUDIT,VM.GuestAgent.Audit" 2>/dev/null || pveum role add PainelPVE --privs "$AUDIT,VM.Monitor"
  fi
  pveum user list --output-format json | grep -q "\"$WHO\"" || pveum user add $WHO --comment "Neon dashboard"
  SECRET=$(pveum user token add $WHO web --privsep 1 --output-format json | sed -n 's/.*"value" *: *"\([^"]*\)".*/\1/p')
  [ -n "$SECRET" ] || fail "$(m "Couldn't create the API token." 'Não consegui criar o token de API.')"
  pveum acl modify / --users $WHO --roles PainelPVE
  pveum acl modify / --tokens "$WHO!web" --roles PainelPVE

  # the name in the certificate of the Proxmox API, when it isn't this node's name
  NODE=$(hostname -s) NAME=
  CERT=/etc/pve/local/pveproxy-ssl.pem
  if [ -f $CERT ] && ! openssl x509 -in $CERT -noout -checkhost "$NODE" | grep -q 'does match'; then
    NAME=$(openssl x509 -in $CERT -noout -ext subjectAltName | tr ',' '\n' | sed -n 's/^ *DNS://p' | head -1 | sed "s/^\*/$NODE/")
  fi
  ( umask 077; cat > "$ENV" <<EOT
PVE_TOKEN_ID=$WHO!web
PVE_TOKEN_SECRET=$SECRET
PVE_NAME=$NAME
HOST=$HOST
PORT=$PORT
EOT
  )
  copy_and_start
}

remove() {
  ask "$(m 'Remove the dashboard from this host? Your guests are not touched. (y/n)' 'Tirar o painel deste host? Suas máquinas não são tocadas. (s/n)')" n
  yes || fail "$(m 'Nothing was changed.' 'Nada foi alterado.')"
  systemctl disable --now painel-pve || true
  rm -rf "$APP"; rm -f "$ENV" "$UNIT"; systemctl daemon-reload
  pveum user delete $WHO || true
  pveum role delete PainelPVE || true
  say "✔ $(m "Removed. Your settings are still in $DATA; delete that folder if you don't want them." "Removido. Seus ajustes continuam em $DATA; apague essa pasta se não quiser guardá-los.")"
}

main() {
  L=en; case "${LANG:-}" in pt*) L=pt;; esac
  [ "$(id -u)" = 0 ] || fail "$(m 'Run this as root.' 'Rode como root.')"
  command -v pveum >/dev/null || fail "$(m 'This must run on a Proxmox VE host.' 'Isto precisa rodar num host Proxmox VE.')"
  if [ -z "${YES:-}" ]; then
    ( : < /dev/tty ) 2>/dev/null || fail "$(m 'No terminal to ask questions. Use: YES=1 HOST=<address> sh install.sh' 'Sem terminal para perguntar. Use: YES=1 HOST=<endereço> sh install.sh')"
    echo; say "== Proxmox Neon Dashboard =="; echo
    ask "Language / Idioma: 1 = English, 2 = Português" "$(m 1 2)"
    case "$ANSWER" in 2*|[pP]*) L=pt;; *) L=en;; esac
  fi
  if [ -f "$ENV" ]; then
    say "$(m 'The dashboard is already installed.' 'O painel já está instalado.')"
    ask "$(m '1 = update, 2 = remove, 3 = cancel' '1 = atualizar, 2 = desinstalar, 3 = cancelar')" 1
    case "$ANSWER" in 1) fetch; copy_and_start;; 2) remove;; *) fail "$(m 'Nothing was changed.' 'Nada foi alterado.')";; esac
  else
    install_new
  fi
}

main "$@"   # last line on purpose: a download cut in half does nothing
