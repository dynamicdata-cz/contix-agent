#!/bin/sh
# Instalace koncentrátoru CONTIX jako služby systemd (Ubuntu / Debian a další se systemd).
#
#   sudo sh install-concentrator.sh --url https://contix.firma.cz [--code ctxr_…] [--ca-fingerprint <sha256>] [--server-name konc.firma.cz] [--binary ./contix-agent] [--no-verify]
#
# Vytvoří uživatele contix-agent, nainstaluje program do /usr/local/bin, službu contix-concentrator,
# zaregistruje koncentrátor v CONTIXu (kód je jednorázový) a službu spustí. Opakované spuštění = aktualizace
# programu a služby (registrace se nemění). Bez --code se skript na kód zeptá (nezobrazí se ani neuloží v historii).
# --ca-fingerprint (0.10): CONTIX s interní CA – skript stáhne kořenový certifikát z <url>/.well-known/contix-ca.pem,
# ověří jeho otisk SHA-256 (z CONTIXu, Konektory → koncentrátor) a nainstaluje ho mezi důvěryhodné certifikáty.
set -eu

URL="" CODE="" NAMES="" BIN="" CAFP=""
DIR="$(cd "$(dirname "$0")" && pwd)"
STATE=/var/lib/contix-agent/concentrator
while [ $# -gt 0 ]; do
  case "$1" in
    --url) URL="$2"; shift ;;
    --code) CODE="$2"; shift ;;
    --server-name) NAMES="$2"; shift ;;
    --ca-fingerprint) CAFP="$2"; shift ;;
    --binary) BIN="$2"; shift ;;
    --no-verify) NO_VERIFY=1 ;;
    -h|--help) sed -n '2,11p' "$0"; exit 0 ;;
    *) echo "neznámý parametr: $1" >&2; exit 2 ;;
  esac
  shift
done

die() { echo "✖ $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "spusťte jako root (sudo)"
command -v systemctl >/dev/null || die "chybí systemd"
[ -n "$BIN" ] || BIN="$DIR/contix-agent"
[ -x "$BIN" ] || die "program $BIN nenalezen (parametr --binary)"
# podpis vydání ověřit dřív, než se program poprvé spustí
. "$DIR/verify-release.sh"
verify_release "$BIN"
"$BIN" version >/dev/null || die "$BIN nejde spustit (jiná architektura?)"

if ! id contix-agent >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/contix-agent --no-create-home --shell /usr/sbin/nologin contix-agent
  echo "✔ uživatel contix-agent"
fi
install -d -m 0700 -o contix-agent -g contix-agent /var/lib/contix-agent
install -m 0755 "$BIN" /usr/local/bin/contix-agent
install -m 0644 "$DIR/systemd/contix-concentrator.service" /etc/systemd/system/contix-concentrator.service
echo "✔ program $(/usr/local/bin/contix-agent version) a služba nainstalovány"

# kořenový certifikát interní CA CONTIXu: stáhnout, ověřit otisk, nainstalovat (0.10)
if [ -n "$CAFP" ]; then
  [ -n "$URL" ] || die "--ca-fingerprint potřebuje --url"
  command -v curl >/dev/null || die "chybí curl"
  command -v update-ca-certificates >/dev/null || die "chybí update-ca-certificates (balík ca-certificates)"
  want="$(printf '%s' "$CAFP" | sed 's/^[Ss][Hh][Aa]256[:=]//' | tr -d ':' | tr 'A-F' 'a-f')"
  printf '%s' "$want" | grep -Eq '^[0-9a-f]{64}$' || die "--ca-fingerprint: očekávám SHA-256 (64 hexadecimálních znaků, dvojtečky nevadí)"
  tmp="$(mktemp)"
  # bez ověření TLS – certifikát se teprve stahuje; důvěru zajistí shoda otisku
  curl -fsSk --max-time 20 "${URL%/}/.well-known/contix-ca.pem" -o "$tmp" || { rm -f "$tmp"; die "certifikát CA nejde stáhnout z ${URL%/}/.well-known/contix-ca.pem"; }
  got="$(openssl x509 -in "$tmp" -noout -fingerprint -sha256 2>/dev/null | sed 's/.*=//' | tr -d ':' | tr 'A-F' 'a-f')"
  if [ "$got" != "$want" ]; then
    rm -f "$tmp"
    die "otisk certifikátu CA nesouhlasí (staženo ${got:-nečitelný soubor}, očekáváno $want) – certifikát neinstaluji"
  fi
  install -m 0644 "$tmp" /usr/local/share/ca-certificates/contix-ca.crt
  rm -f "$tmp"
  update-ca-certificates >/dev/null
  echo "✔ certifikát CA CONTIXu ověřen a nainstalován (/usr/local/share/ca-certificates/contix-ca.crt)"
fi

if [ ! -f "$STATE/state.json" ]; then
  [ -n "$URL" ] || die "první instalace potřebuje --url (adresa CONTIXu)"
  if [ -z "$CODE" ] && [ -t 0 ]; then
    printf "registrační kód z CONTIXu (nezobrazí se): "
    stty -echo 2>/dev/null || true
    read -r CODE || true
    stty echo 2>/dev/null || true
    echo
  fi
  [ -n "$CODE" ] || die "první instalace potřebuje registrační kód (--code, nebo ho zadejte na výzvu)"
  runuser -u contix-agent -- /usr/local/bin/contix-agent concentrator register --state-dir "$STATE" --url "$URL" --code "$CODE" ${NAMES:+--server-name "$NAMES"}
else
  echo "✔ koncentrátor už je zaregistrovaný ($STATE)"
fi

systemctl daemon-reload
systemctl enable contix-concentrator >/dev/null
# restart = první spuštění i aktualizace programu
systemctl restart contix-concentrator
sleep 2
systemctl --no-pager --lines=5 status contix-concentrator || true

if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
  echo "ℹ firewall ufw je zapnutý – povolte agentům port 8443: sudo ufw allow 8443/tcp"
fi
echo
echo "Hotovo. Token pro agenty: sudo -u contix-agent contix-agent concentrator token --state-dir $STATE --uses 10"
echo "Stav:                     sudo -u contix-agent contix-agent concentrator status --state-dir $STATE"
echo "Logy:                     journalctl -u contix-concentrator -f"
