# Ověření programu proti podepsanému vydání (CRA, CONTIX ADR-182). Načítají ho instalační skripty:
#
#   . "$DIR/verify-release.sh"; verify_release "$BIN"
#
# Vedle programu musí být SHA256SUMS a SHA256SUMS.sig z vydání na GitHubu. Podpis Ed25519 se ověří veřejným klíčem
# vydavatele packaging/release.pub (OpenSSL 3), pak se SHA-256 programu musí shodovat s řádkem programu contix-agent-linux-<architektura>.
# NO_VERIFY=1 (parametr --no-verify) ověření přeskočí – jen pro vlastní sestavení, např. v laboratoři.

verify_release() {
  _bin="$1"
  _pub="$DIR/release.pub"
  if [ "${NO_VERIFY:-0}" = 1 ]; then
    echo "⚠ ověření podpisu přeskočeno (--no-verify) – instalujte tak jen vlastní sestavení"
    return 0
  fi
  [ -f "$_pub" ] || die "chybí veřejný klíč vydavatele $_pub (použijte packaging/ ze stejného vydání; vlastní sestavení: --no-verify)"
  _d="$(cd "$(dirname "$_bin")" && pwd)"
  [ -f "$_d/SHA256SUMS" ] && [ -f "$_d/SHA256SUMS.sig" ] ||
    die "vedle programu chybí SHA256SUMS a SHA256SUMS.sig z vydání (stáhněte je ze stejného vydání; vlastní sestavení: --no-verify)"
  command -v openssl >/dev/null || die "chybí openssl – podpis nejde ověřit (ověřte jinde a použijte --no-verify)"
  case "$(openssl version 2>/dev/null)" in
    "OpenSSL 0"* | "OpenSSL 1"* | LibreSSL*)
      die "podpis Ed25519 ověří až OpenSSL 3 ($(openssl version)); ověřte na jiném počítači a použijte --no-verify" ;;
  esac
  openssl pkeyutl -verify -pubin -inkey "$_pub" -rawin -in "$_d/SHA256SUMS" -sigfile "$_d/SHA256SUMS.sig" >/dev/null 2>&1 ||
    die "neplatný podpis SHA256SUMS – soubory nepocházejí z vydání DynamicData nebo byly změněny"
  _h="$(sha256sum "$_bin" | cut -d' ' -f1)"
  grep -Eq "^$_h  contix-agent-linux-[a-z0-9]+\$" "$_d/SHA256SUMS" ||
    die "program $_bin neodpovídá žádnému programu v podepsaném SHA256SUMS"
  _fp="$(openssl pkey -pubin -in "$_pub" -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1)"
  echo "✔ podpis vydání ověřen (klíč vydavatele SHA256:$_fp)"
}
