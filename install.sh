#!/bin/sh
# Proxmox Neon Dashboard: installs, updates, or removes it. In the Proxmox VE shell, as root:
#   bash -c "$(curl -fsSL https://raw.githubusercontent.com/marcosbelfastdev/proxmox-neon-dashboard/main/install.sh)"
# Without questions: YES=1 HOST=192.168.1.10 PORT=8443 sh install.sh
# Plain text questions instead of menus: TEXT=1
set -eu

REPO=marcosbelfastdev/proxmox-neon-dashboard
WHO=painel@pve APP=/opt/painel-pve ENV=/etc/painel-pve.env DATA=/var/lib/painel-pve
UNIT=/etc/systemd/system/painel-pve.service
KEPT=$DATA/instalacao.env   # options of a removed install, without the token, for the next one
TMP= TUI= OLD=

say() { printf '%s\n' "$*"; }
fail() { printf '\n%s\n' "$*" >&2; exit 1; }
# m "English" "Português"
m() { if [ "$L" = pt ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
nothing() { fail "$(m 'Nothing was changed.' 'Nada foi alterado.')"; }

# Menus use whiptail, which comes with Proxmox. Without it, or in a very small terminal, the questions are plain text.
can_menu() {
  [ -z "${TEXT:-}" ] && command -v whiptail >/dev/null || return 1
  case "${TERM:-dumb}" in dumb|unknown) return 1;; esac
  set -- $(stty size < /dev/tty 2>/dev/null); [ "${1:-0}" -ge 20 ] && [ "${2:-0}" -ge 74 ]
}
# box <whiptail options>: what was typed or chosen goes to $ANSWER; Esc and Cancel return 1
box() {
  ANSWER=$(LC_ALL=C.UTF-8 whiptail --title 'Proxmox Neon Dashboard' --ok-button "$(m OK OK)" --cancel-button "$(m Cancel Cancelar)" \
    --yes-button "$(m Yes Sim)" --no-button "$(m No 'Não')" --output-fd 3 "$@" 3>&1 >/dev/tty 2>&1 </dev/tty)
}
say_box() { if [ -n "$TUI" ]; then box --msgbox "$1" 10 70 || :; else say "$1"; fi; }
# ask "question" "default" -> $ANSWER
ask() {
  ANSWER=
  if [ -n "$TUI" ]; then box --inputbox "$1" 11 70 -- "$2" || nothing
  elif [ -z "${YES:-}" ]; then
    printf '%s [%s]: ' "$1" "$2" > /dev/tty
    IFS= read -r ANSWER < /dev/tty || nothing
  fi
  ANSWER=${ANSWER:-$2}
}
# confirm "question" y|n: the second one is the default
confirm() {
  if [ -n "$TUI" ]; then
    if [ "$2" = y ]; then box --yesno "$1" 18 70; else box --defaultno --yesno "$1" 11 70; fi
    return
  fi
  [ -n "${YES:-}" ] || say "$1"
  if [ "$2" = y ]; then D=$(m y s); else D=n; fi
  ask "$(m '(y/n)' '(s/n)')" "$D"
  case "$ANSWER" in [yYsS]*) return 0;; *) return 1;; esac
}
# choose "question" default "option 1" "option 2" …: the number goes to $ANSWER
choose() {
  Q=$1 D=$2; shift 2; n=0 COUNT=$#
  if [ -n "$TUI" ]; then
    for o; do n=$((n + 1)); set -- "$@" "$n" "$o"; done
    shift "$COUNT"
    box --default-item "$D" --menu "$Q" $((COUNT + 9)) 70 "$COUNT" -- "$@" || nothing
    return
  fi
  if [ -z "${YES:-}" ]; then say "$Q"; for o; do n=$((n + 1)); say "  $n = $o"; done; fi
  while :; do
    ask "$(m Number 'Número')" "$D"
    case "$ANSWER" in *[!0-9]*|??*) ;; *) [ "$ANSWER" -ge 1 ] && [ "$ANSWER" -le "$COUNT" ] && return;; esac
  done
}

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
  if [ -f "$KEPT" ]; then
    OLD=$(sed -n '/^\(BIND\|TLS_CERT\|TLS_KEY\|ALLOWED_NETS\|PVE_NODE\|PVE_NAME\|NIC\|OPENID_PATH\|FRAME_ANCESTORS\|IP_TAG_PREFIX\|DATA_DIR\)=./p' "$KEPT")
    HOST=${HOST:-$(sed -n 's/^HOST=//p' "$KEPT")} PORT=${PORT:-$(sed -n 's/^PORT=//p' "$KEPT")}
  fi
  BIND=$(printf '%s\n' "$OLD" | sed -n 's/^BIND=//p')
  if [ -z "${YES:-}" ]; then
    set --; for x in ${HOST:-} $(hostname -I 2>/dev/null) $(hostname -f 2>/dev/null); do
      case " $* " in *" $x "*) ;; *) case "$x" in *:*|localhost*) ;; *) set -- "$@" "$x";; esac;; esac
      [ $# -lt 7 ] || break
    done
    choose "$(m 'Which address will you type in the browser? The dashboard only answers to this one.' 'Qual endereço você vai digitar no navegador? O painel só responde por ele.')" 1 "$@" "$(m 'Another IP or name' 'Outro IP ou nome')"
    if [ "$ANSWER" -le $# ]; then eval "HOST=\${$ANSWER}"; else HOST=; fi
  else
    HOST=${HOST:-$(hostname -I 2>/dev/null | cut -d' ' -f1)}
  fi
  while :; do
    [ -n "$HOST" ] || { ask "$(m 'IP or name you will type in the browser' 'IP ou nome que você vai digitar no navegador')" ''; HOST=$ANSWER; }
    HOST=$(printf '%s' "$HOST" | sed 's#^https\{0,1\}://##; s#[:/].*$##' | tr 'A-Z' 'a-z')
    printf '%s' "$HOST" | grep -Eq '^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$' && break
    [ -z "${YES:-}" ] || fail "HOST?"
    say_box "$(m 'That address is not valid.' 'Esse endereço não é válido.')"; HOST=
  done
  DEF=${PORT:-8443}
  while :; do
    ask "$(m 'Port of the dashboard. If you are not sure, keep this one.' 'Porta do painel. Na dúvida, deixe esta.')" "$DEF"; PORT=$ANSWER
    if ! printf '%s' "$PORT" | grep -Eq '^[1-9][0-9]{0,4}$' || [ "$PORT" -gt 65535 ]; then MSG=$(m 'That port is not valid.' 'Essa porta não é válida.')
    elif ss -Hltn 2>/dev/null | awk -v p="$PORT" -v b="$BIND" '{n=split($4,a,":"); h=substr($4,1,length($4)-length(a[n])-1); if(a[n]==p && (b=="" || b=="0.0.0.0" || h==b || h=="0.0.0.0" || h=="*" || h=="[::]")) f=1} END{exit !f}'; then MSG=$(m 'That port is already in use.' 'Essa porta já está em uso.')
    else break; fi
    [ -z "${YES:-}" ] || fail "$MSG"
    say_box "$MSG"
  done
  [ "$PORT" = 443 ] && URL="https://$HOST" || URL="https://$HOST:$PORT"
  NOTE=; [ -z "$OLD" ] || NOTE="

$(m 'Kept from the earlier install:' 'Mantido da instalação anterior:') $(printf '%s\n' "$OLD" | sed 's/=.*//' | tr '\n' ' ')"
  confirm "$(m 'Address:' 'Endereço:') $URL

$(m 'This will create:' 'Isto vai criar:')
- $(m "the role PainelPVE and the user $WHO, with an API token" "o papel PainelPVE e o usuário $WHO, com um token de API")
- $(m 'the service painel-pve, which runs as root on this host' 'o serviço painel-pve, que roda como root neste host')$NOTE

$(m 'Install now?' 'Instalar agora?')" y || nothing

  if pveum user token list $WHO --output-format json 2>/dev/null | grep -q '"web"'; then
    confirm "$(m "The API token $WHO!web is left over from an earlier install. Replace it?" "O token de API $WHO!web sobrou de uma instalação anterior. Trocar por um novo?")" n || nothing
    fetch
    pveum user token remove $WHO web
  else
    fetch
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
HOST=$HOST
PORT=$PORT
EOT
    if ! printf '%s\n' "$OLD" | grep -q '^PVE_NAME='; then echo "PVE_NAME=$NAME" >> "$ENV"; fi
    if [ -n "$OLD" ]; then printf '%s\n' "$OLD" >> "$ENV"; fi
  )
  copy_and_start
  rm -f "$KEPT"
}

remove() {
  confirm "$(m 'Remove the dashboard from this host? Your guests are not touched.' 'Tirar o painel deste host? Suas máquinas não são tocadas.')" n || nothing
  WIPE=
  if [ -z "${YES:-}" ] && confirm "$(m "Also delete your settings in $DATA? Themes, stacks, remote machines, and the dashboard's SSH key are lost for good." "Apagar também os seus ajustes em $DATA? Temas, stacks, máquinas remotas e a chave SSH do painel se perdem de vez.")" n; then WIPE=1; fi
  if [ -z "$WIPE" ]; then
    mkdir -p "$DATA"; ( umask 077; grep -v '^PVE_TOKEN_' "$ENV" > "$KEPT" || : )
  fi
  systemctl disable --now painel-pve || true
  rm -rf "$APP"; rm -f "$ENV" "$UNIT"; systemctl daemon-reload
  pveum user delete $WHO || true
  pveum role delete PainelPVE || true
  if [ -n "$WIPE" ]; then rm -rf "$DATA"; say "✔ $(m 'Removed, along with your settings.' 'Removido, junto com os seus ajustes.')"
  else say "✔ $(m "Removed. Your settings are still in $DATA and will be used if you install again." "Removido. Seus ajustes continuam em $DATA e valem se você instalar de novo.")"; fi
}

main() {
  L=en; case "${LANG:-}" in pt*) L=pt;; esac
  [ "$(id -u)" = 0 ] || fail "$(m 'Run this as root.' 'Rode como root.')"
  command -v pveum >/dev/null || fail "$(m 'This must run on a Proxmox VE host.' 'Isto precisa rodar num host Proxmox VE.')"
  if [ -z "${YES:-}" ]; then
    ( : < /dev/tty ) 2>/dev/null || fail "$(m 'No terminal to ask questions. Use: YES=1 HOST=<address> sh install.sh' 'Sem terminal para perguntar. Use: YES=1 HOST=<endereço> sh install.sh')"
    if can_menu; then TUI=1; else echo; say "== Proxmox Neon Dashboard =="; echo; fi
    choose 'Language / Idioma' "$(m 1 2)" English 'Português'
    [ "$ANSWER" = 2 ] && L=pt || L=en
  fi
  if [ -f "$ENV" ]; then
    choose "$(m 'The dashboard is already installed.' 'O painel já está instalado.')" 1 "$(m 'Update to the latest version' 'Atualizar para a versão mais nova')" "$(m Remove Desinstalar)" "$(m Cancel Cancelar)"
    case "$ANSWER" in 1) fetch; copy_and_start;; 2) remove;; *) nothing;; esac
  else
    install_new
  fi
}

main "$@"   # last line on purpose: a download cut in half does nothing
