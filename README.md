# CONTIX agent a koncentrátor

Agent a koncentrátor pro sběr stavu serverů do [CONTIXu](https://github.com/dynamicdata-cz/contix) z oddělených zón
(kancelář, DMZ, OT, izolované sítě). Architektura: CONTIX `docs/01_architecture/agenti-koncentratory.md`, ADR-177.

- **Agent** (Linux amd64/arm64) jen čte stav hostitele a posílá podepsané zprávy. Nepřijímá příkazy
  a nemá žádný naslouchající port.
- **Koncentrátor** (stejný program, role `concentrator`) běží jeden na zónu: registrace agentů, mTLS, fronta
  na disku, filtry, předání odchozím spojením do CONTIXu nebo nadřazeného koncentrátoru.

## Windows

Agent pro Windows je v přípravě (CONTIX ADR-182, fáze B) a zatím se nevydává. Kód se pro Windows přeloží, ale sběr
je jen pro Linux. Do té doby pokrývá Windows servery Wazuh SCA a konektory CONTIXu.

## Stav

Fáze 1: protokol v1 (podpisy RFC 8785 + Ed25519) a **koncentrátor**. Fáze 2: **agent pro Linux** (zobrazení v CONTIXu následuje).

## Instalace koncentrátoru (systemd)

1. V CONTIXu: **Administrace → Konektory → Koncentrátory a agenti** → vytvořte koncentrátor (název, zóna)
   a zkopírujte **registrační kód** (zobrazí se jednou, platí 24 h).
2. Na serveru zóny (Ubuntu / Debian se systemd) zkopírujte program z vydání (`contix-agent-linux-amd64` nebo `-arm64`,
   můžete ho přejmenovat na `contix-agent`), vedle něj `SHA256SUMS` a `SHA256SUMS.sig` ze stejného vydání
   a složku `packaging/` a spusťte:

   ```sh
   sudo sh packaging/install-concentrator.sh --url https://contix.firma.cz --code ctxr_… --binary ./contix-agent
   ```

   Skript vytvoří uživatele `contix-agent`, službu `contix-concentrator` (bez práv roota, zápis jen do
   `/var/lib/contix-agent`), zaregistruje koncentrátor a spustí ho. Certifikát CONTIXu musí být pro server
   důvěryhodný (interní CA → `/usr/local/share/ca-certificates/` + `update-ca-certificates`).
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
| systém | `/etc/os-release`, `/etc/machine-id`, `/proc` | – |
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
| hardening (0.3) | `/proc/sys` (sysctl), `/proc/1/mountinfo`, práva citlivých souborů, AppArmor / SELinux, `login.defs`, pwquality, PAM, sudoers, modprobe, coredump, journald, rsyslog, pravidla auditd, heslo GRUBu | obsah souborů, hashe hesel, heslo GRUBu – posílají se jen hodnoty nastavení, práva a jména (např. účty bez hesla, pravidla sudo bez hesla) |

Agent posílá jen zjištěné hodnoty; jejich vyhodnocení (CIS Benchmark, doporučení NÚKIB) a vysvětlení dělá CONTIX,
takže se kontroly dají zpřesnit bez nové verze agenta.

Úplný snímek při startu a denně, kontrola změn každých 5 minut (posílají se jen rozdíly), stav každých 15 minut.
Zprávy čekají ve frontě na disku (256 MB, 7 dní), když koncentrátor není dostupný. Služba běží jako root jen
s oprávněními ke čtení (`CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE`, `CAP_NET_ADMIN`), systém vidí jen pro čtení
a zapisuje jen do `/var/lib/contix-agent-host`.

## Licence

AGPL-3.0, stejně jako CONTIX. Viz [LICENSE](LICENSE).
