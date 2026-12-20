# CONTIX agent a koncentrátor

Agent a koncentrátor pro sběr stavu serverů do [CONTIXu](https://github.com/dynamicdata-cz/contix) z oddělených zón
(kancelář, DMZ, OT, izolované sítě). Architektura: CONTIX `docs/01_architecture/agenti-koncentratory.md`, ADR-177.

- **Agent** (Linux amd64/arm64, Windows amd64) jen čte stav hostitele a posílá podepsané zprávy. Nepřijímá příkazy
  a nemá žádný naslouchající port.
- **Koncentrátor** (stejný program, role `concentrator`) běží jeden na zónu: registrace agentů, mTLS, fronta
  na disku, filtry, předání odchozím spojením do CONTIXu nebo nadřazeného koncentrátoru.

## Windows

Agent pro Windows (Windows Server 2016+, Windows 10/11, amd64; CONTIX ADR-182 fáze B) je stejný program a protokol.
Stav čte jen přes API Windows a registr – nespouští PowerShell ani jiné programy:

- účty (bez hesel) a členství v Administrators, služby, naslouchající porty s procesem, nainstalovaný software,
  profily firewallu (pravidla jen jako počet a otisk), plánované úlohy (program bez argumentů), klíče OpenSSH;
- fakta pro hardening: SMBv1 a podepisování SMB, ochrana LSA, WDigest, LM hash a úroveň NTLM, RDP a NLA, UAC,
  politika hesel a uzamčení účtů, Guest a vestavěný Administrator, Defender (vypnutí, stáří signatur, jen počet
  výjimek), auditní politika, velikost bezpečnostního logu, autorun, LLMNR, Secure Boot, čekající restart
  a automatické aktualizace. Vyhodnocuje CONTIX (vlastní katalog kontrol s vazbou na DISA STIG a vyhlášku 409/410).

Zatím se nečte stav BitLockeru a seznam čekajících aktualizací (potřebují WMI / Windows Update Agent – další verze).
Kontejnery a `sshd -T` na Windows nejsou (prázdné moduly). Koncentrátor běží jen na Linuxu.

Instalace (PowerShell jako správce; k programu `contix-agent-windows-amd64.exe` patří `SHA256SUMS`, `SHA256SUMS.sig`
a složka `packaging\` ze stejného vydání):

```powershell
powershell -ExecutionPolicy Bypass -File packaging\install-agent.ps1 -Concentrator https://konc.firma.cz:8443 -Token ctxe_… -CaFingerprint <sha256>
```

Skript ověří SHA-256 programu proti `SHA256SUMS`, nainstaluje program do `C:\Program Files\CONTIX Agent`, stav
do `C:\ProgramData\contix-agent` (práva jen SYSTEM a Administrators), přihlásí agenta a spustí službu `contix-agent`
(LocalSystem, automatický start, restart po pádu). Log: `C:\ProgramData\contix-agent\agent.log`.
Podpis `SHA256SUMS.sig` (Ed25519) Windows bez doplňků neověří – ověřte ho na počítači s OpenSSL 3 (SECURITY.md).

## Stav

Fáze 1: protokol v1 (podpisy RFC 8785 + Ed25519) a **koncentrátor**. Fáze 2: **agent pro Linux** (zobrazení v CONTIXu následuje).

## Instalace koncentrátoru (systemd)

1. V CONTIXu: **Administrace → Konektory → Koncentrátory a agenti** → vytvořte koncentrátor (název, zóna)
   a zkopírujte **registrační kód** (zobrazí se jednou, platí 24 h).
2. Na serveru zóny (Ubuntu / Debian se systemd) zkopírujte program z vydání (`contix-agent-linux-amd64` nebo `-arm64`,
   můžete ho přejmenovat na `contix-agent`), vedle něj `SHA256SUMS` a `SHA256SUMS.sig` ze stejného vydání
   a složku `packaging/` a spusťte:

   ```sh
   sudo sh packaging/install-concentrator.sh --url https://contix.firma.cz --binary ./contix-agent
   ```

   Skript se na registrační kód zeptá (nezobrazí se a nezůstane v historii příkazů); `--code ctxr_…` jde zadat
   i přímo. Vytvoří uživatele `contix-agent`, službu `contix-concentrator` (bez práv roota, zápis jen do
   `/var/lib/contix-agent`), zaregistruje koncentrátor a spustí ho. Certifikát CONTIXu musí být pro server
   důvěryhodný. **CONTIX s interní CA** (od 0.10): přidejte `--ca-fingerprint <sha256>` – otisk ukáže CONTIX
   u registračního kódu. Skript stáhne kořenový certifikát z `<url>/.well-known/contix-ca.pem`, ověří jeho otisk
   a nainstaluje ho (`/usr/local/share/ca-certificates/contix-ca.crt`); nesouhlasí-li otisk, skončí bez instalace.
3. Agentům povolte port **8443/tcp**. Token pro agenty:
   `sudo -u contix-agent contix-agent concentrator token --state-dir /var/lib/contix-agent/concentrator --uses 10`

Stav: `sudo -u contix-agent contix-agent concentrator status --state-dir /var/lib/contix-agent/concentrator`,
logy: `journalctl -u contix-concentrator -f`.

### Jak koncentrátor funguje

- Do CONTIXu se přihlašuje vlastním klíčem Ed25519 a **podepisuje každý požadavek** (registrační kód jen jednou).
- Pro agenty má **vlastní CA zóny**: agent se přihlásí tokenem (`/v1/enroll`), dostane klientský certifikát a dál
  posílá zprávy jen přes **mTLS** (`/v1/batch`, TLS 1.3). Podpis každé zprávy ověří koncentrátor i CONTIX.
- Zprávy ukládá do **fronty na disku** (limit 2 GB, 7 dní) a předává je, dokud je CONTIX nepřijme – při výpadku
  CONTIXu nic neztratí. Každých 15 minut hlásí CONTIXu svůj stav (verze, fronta, poslední chyba).
- Nepřijímá a nevykonává žádné příkazy.

## Sestavení

```sh
make build    # bin/contix-agent
make test
make dist     # Linux amd64/arm64, SBOM (CycloneDX) a SHA256SUMS do dist/
make release  # na tagu vX.Y.Z: dist + podpis klíčem vydavatele + ověření
```

Sestavení je reprodukovatelné (`CGO_ENABLED=0`, `-trimpath`, bez build ID).

## Ověření vydání

Každé vydání (od 0.4.0) má SBOM ke každému programu a `SHA256SUMS` podepsané klíčem vydavatele DynamicData (Ed25519).
Instalační skripty podpis a SHA-256 programu ověří před prvním spuštěním programu a jinak instalaci odmítnou
(potřebují OpenSSL 3). Vlastní sestavení bez podpisu (laboratoř) nainstalujete s parametrem `--no-verify`.

Veřejný klíč: `packaging/release.pub`, otisk `SHA256:5528f59994eb3aea1cbac40c8bb96d15b092f3443f4dd636dd9d35c460fe22cc`. Ruční ověření a doba podpory: [SECURITY.md](SECURITY.md).

## Instalace agenta (Linux, systemd)

1. Na koncentrátoru vytvořte token (vypíše i hotový instalační příkaz s otiskem CA zóny):
   `sudo -u contix-agent contix-agent concentrator token --state-dir /var/lib/contix-agent/concentrator --uses 10`
2. Na server zkopírujte program z vydání (jako u koncentrátoru i s `SHA256SUMS` a `SHA256SUMS.sig`) a `packaging/`
   a spusťte (adresu koncentrátoru zadejte jménem nebo IP,
   které jsou v jeho certifikátu – jméno serveru a jeho IP adresy, případně `--server-name` při registraci):

   ```sh
   sudo sh packaging/install-agent.sh --concentrator https://192.0.2.10:8443 --token ctxe_… --ca-fingerprint <sha256> --binary ./contix-agent
   ```

3. V CONTIXu agenta schvalte (Administrace → Konektory → Agenti). Do schválení jsou jeho data v karanténě.

Co agent čte (jen čtení, `sudo contix-agent agent collect` ukáže přesně to, co by odeslal):

| Modul | Zdroj | Co se nikdy neposílá |
|---|---|---|
| systém | `/etc/os-release`, `/etc/machine-id`, `/proc`, MAC adresy fyzických síťových rozhraní (`/sys/class/net`, od 0.6.0) | – |
| porty | `/proc/net/*`, vlastník soketu z `/proc/<pid>/fd` | data spojení |
| služby | `systemctl list-units`, `list-unit-files` | – |
| balíčky | `/var/lib/dpkg/status`, `rpm -qa` | – |
| účty | `/etc/passwd`, `/etc/group`, stav pole v `/etc/shadow` | hash hesla |
| SSH klíče | `~/.ssh/authorized_keys` | klíč (jen otisk, typ, délka, komentář) |
| firewall | `nft list ruleset` / `iptables-save`, ufw | pravidla (jen otisk bez čítačů, počet, výchozí politika) |
| plánované úlohy | cron, systemd timery | příkaz (jen program a otisk řádku) |
| kontejnery (0.3) | API Dockeru / Podmanu přes lokální soket, jen čtení (GET) | proměnné prostředí, příkazy, štítky (kromě projektu a služby compose), obsah svazků |
| image, kontejnerový engine (0.3) | API enginu, `/etc/docker/daemon.json`, unit `docker.service` | – (jen vybraná nastavení: icc, userns, no-new-privileges, TCP soket, TLS, skupina docker) |
| aktualizace (0.3) | `apt-get -s upgrade` / `dnf -C list --upgrades`, `/run/reboot-required` – nejvýš jednou za hodinu, bez obnovy cache | – |
| SSH server (0.3) | `sshd -T` (vybraná nastavení vč. šifer, MAC a výměny klíčů) | cesty a obsah klíčů hostitele |
| KVM / libvirt (0.7) | `virsh -r` (spojení s libvirtem jen pro čtení): `nodeinfo`, `list`, `dumpxml`, `domstats`, `pool-list`, `pool-info`, `pool-dumpxml`, od 0.8 `snapshot-list`, od 0.9 `checkpoint-list` (zálohy virtnbdbackup); `/proc/meminfo`, `/proc/loadavg`, KSM; od 0.8 soubory obrazů v adresářích poolů (formát, velikosti, u qcow2 základní obraz z hlavičky) a obsazení jejich souborového systému (`statfs`). Konfigurace VM a snapshoty v modulu `kvm`, kapacitní metriky a obrazy ve zprávě hello (každých 5 min) | hesla konzolí (`dumpxml` bez `--security-info`), obsah disků (z obrazu se čte jen hlavička qcow2) |
| hardening (0.3) | od 0.9 nastavení libvirtu (`qemu.conf`, `libvirtd.conf`, `virtproxyd.conf`, sokety TCP/TLS, práva adresáře obrazů, skupina `libvirt`); `/proc/sys` (sysctl), `/proc/1/mountinfo`, práva citlivých souborů, AppArmor / SELinux, `login.defs`, pwquality, PAM, sudoers, modprobe, coredump, journald, rsyslog, pravidla auditd, heslo GRUBu | obsah souborů, hashe hesel, heslo GRUBu – posílají se jen hodnoty nastavení, práva a jména (např. účty bez hesla, pravidla sudo bez hesla) |

Agent posílá jen zjištěné hodnoty; jejich vyhodnocení (vlastní katalog kontrol CONTIX s vazbou na ANSSI BP-028, DISA STIG a vyhlášku 409/410) a vysvětlení dělá CONTIX,
takže se kontroly dají zpřesnit bez nové verze agenta.

Úplný snímek při startu a denně, kontrola změn každých 5 minut (posílají se jen rozdíly), stav každých 15 minut.
Zprávy čekají ve frontě na disku (256 MB, 7 dní), když koncentrátor není dostupný. Služba běží jako root jen
s oprávněními ke čtení (`CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE`, `CAP_NET_ADMIN`), systém vidí jen pro čtení
a zapisuje jen do `/var/lib/contix-agent-host`.

## Licence

AGPL-3.0, stejně jako CONTIX. Viz [LICENSE](LICENSE).
