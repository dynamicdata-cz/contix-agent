# Změny

## 0.10.0

- `packaging/install-concentrator.sh --ca-fingerprint <sha256>` (CONTIX v1.216): u CONTIXu s interní CA skript
  stáhne kořenový certifikát z `<url>/.well-known/contix-ca.pem`, ověří jeho otisk SHA-256 (CONTIX ho ukazuje
  u registračního kódu koncentrátoru; dvojtečky a velikost písmen nevadí) a nainstaluje ho mezi důvěryhodné
  certifikáty. Nesouhlasí-li otisk, skončí s chybou a nic neinstaluje. Ruční kopírování certifikátu odpadá.
- Bez `--code` se skript na registrační kód zeptá (bez zobrazení); kód tak nezůstane v historii příkazů ani ve výpisu.
- Program koncentrátoru a agenta se proti 0.9.0 nemění.

## 0.9.0

- **Pokrytí VM zálohami** (CONTIX v1.213): u každého VM seznam checkpointů libvirtu (`virsh -r checkpoint-list`:
  název, čas vytvoření, nejvýš 30 nejnovějších). virtnbdbackup vytváří checkpoint při každé plné i přírůstkové
  záloze, CONTIX z nich pozná poslední zálohu VM.
- **Hardening KVM:** na hostiteli s `/etc/libvirt` fakta z `qemu.conf` (bezpečnostní ovladač, uživatel QEMU,
  kde naslouchají konzole VNC/SPICE, TLS pro VNC) a z `libvirtd.conf` / `virtproxyd.conf` (vzdálený přístup TCP/TLS
  a jeho ověřování, práva soketů), zapnutá aktivace soketů TCP/TLS v systemd, práva adresáře
  `/var/lib/libvirt/images` a počet obrazů čitelných pro všechny, členové skupiny `libvirt`. Jen hodnoty nastavení,
  žádná hesla ani klíče.
- U obrazů disků v poolech i práva souboru (`mode`).

## 0.8.0

- **KVM – snapshoty a obrazy disků** (CONTIX v1.211): u každého VM seznam snapshotů (`virsh -r snapshot-list`:
  název, čas vytvoření, stav VM). U poolů typu adresář (`dir`, `fs`, `netfs`) seznam souborů obrazů v cílovém adresáři
  (bez podadresářů): cesta, formát (qcow2, raw, iso), virtuální a skutečně obsazená velikost, čas změny a u qcow2
  základní obraz (backing file) – čte se jen hlavička obrazu, nikdy data hosta. Posílá se ve zprávě hello (nejvýš 1000 obrazů).
  CONTIX z toho pozná disky nepřipojené k žádnému VM, ISO obrazy a tenké disky, které mohou přerůst úložiště.
- **Skutečné obsazení poolů typu adresář:** místo hodnot z `pool-info` (libvirt je obnoví až při `pool-refresh`, který
  spojení jen pro čtení nesmí) agent čte obsazení souborového systému (`statfs`). Trend a odhad zaplnění úložiště
  v CONTIXu tak odpovídají skutečnosti.
- `packaging/install-agent.ps1`: při aktualizaci počká na skončení procesu staré verze (služba hlásí „Stopped“ dřív,
  než proces uvolní program, a kopírování pak selhalo s „being used by another process“).

## 0.7.0

- **KVM / libvirt** (CONTIX ADR-286, modul Virtualizace a kapacita): na hostiteli s libvirtem agent čte přes
  `virsh -r` (spojení jen pro čtení, bez práv roota) hardware hostitele, konfiguraci VM (vCPU, paměť, MAC adresy,
  disky, konzole VNC/SPICE a kde naslouchají, QEMU guest agent, AppArmor/SELinux, autostart) a úložné pooly – modul `kvm`.
  Agent žádný VM nespouští, nezastavuje ani nemění. Hostitel bez libvirtu má modul prázdný.
- **Kapacitní metriky ve zprávě hello:** paměť a swap hostitele, zátěž, KSM; u každého VM stav, čas CPU, paměť
  (balloon, RSS, volná paměť hosta, swap) a obsazení disků; obsazení poolů. Metriky se neporovnávají jako změny.
  Hello chodí **každých 5 minut** (dřív 15). Nový druh zprávy záměrně nevznikl – starší CONTIX pole ignoruje.

## 0.6.0

- **MAC adresy fyzických síťových rozhraní** v údajích o hostiteli (`host.macs`): na Linuxu rozhraní se zařízením
  v `/sys/class/net` (síťová karta, i virtio ve VM) – bez bridgů, veth, tunelů a sítí Dockeru; na Windows zapnutá
  rozhraní s hardwarovou adresou. CONTIX podle nich páruje server se stejným zařízením z jiných zdrojů (Wazuh, sken sítě).
- Výpis `concentrator token`: instalační příkaz používá název programu z vydání (`--binary ./contix-agent-linux-amd64`,
  u ARM `-arm64`; Windows `-Binary .\contix-agent-windows-amd64.exe`).

## 0.5.0

- **Agent pro Windows** (Windows Server 2016+, Windows 10/11, amd64; CONTIX ADR-182 fáze B): stejný program
  a protokol, sběr jen přes API Windows a registr (bez PowerShellu a jiných programů) – účty a správci, služby,
  naslouchající porty, software, firewall, plánované úlohy, klíče OpenSSH, čekající restart a automatické aktualizace
  a fakta pro hardening (SMB, LSA, NTLM, RDP, UAC, hesla a uzamčení účtů, Defender, auditní politika, log, autorun,
  LLMNR, Secure Boot). Služba Windows (`agent service`), log `agent.log` ve složce stavu.
- `packaging/install-agent.ps1`: instalace a aktualizace na Windows – ověření SHA-256 programu, práva složky stavu,
  přihlášení agenta, služba s automatickým restartem.
- Vydání obsahuje `contix-agent-windows-amd64.exe` a jeho SBOM.
- Verze programu se zobrazuje bez „v“ (`0.5.0`), jako u starších vydání.
- Windows po ověření na řadiči domény: sokety UDP v dynamickém rozsahu (49152+, např. tisíce soketů serveru DNS)
  se neposílají; na řadiči domény se z účtů posílají jen vestavěné a správcovské (doménové účty patří konektoru AD)
  a fakt `os.role` (workstation / server / domain_controller).
- Identita hostitele na Windows při přihlášení: `MachineGuid` z registru (místo `/etc/machine-id`).
- README: vyhodnocení dělá CONTIX podle vlastního katalogu kontrol s vazbou na ANSSI BP-028 a DISA STIG
  (CONTIX ADR-279, ADR-280), ne podle CIS Benchmark.

## 0.4.0

- Vydání neobsahuje sestavení pro Windows – sběr pro Windows zatím není (README, CONTIX ADR-182 fáze B).
- **Podepsaná vydání (CRA)**: nástroj vydání `cmd/contix-release` – klíč vydavatele (Ed25519), SBOM ve formátu
  CycloneDX 1.5 ke každému programu, `SHA256SUMS` a jeho podpis `SHA256SUMS.sig`; `make release` na tagu.
  Podpis jde ověřit i samotným OpenSSL 3.
- **Instalační skripty ověřují podpis** a SHA-256 programu dřív, než program spustí; s neplatným nebo chybějícím
  podpisem instalaci odmítnou. Vlastní sestavení: `--no-verify`.
- `SECURITY.md`: doba podpory (bezpečnostní opravy 5 let od vydání verze), postup ověření vydání. Opraveno tvrzení
  o automatických aktualizacích – agent ani koncentrátor se samy neaktualizují.

## 0.3.0

- **Kontejnery**: Docker i Podman přes lokální soket enginu (jen čtení, metoda GET) – kontejnery s bezpečnostním nastavením
  (uživatel, privileged, read-only kořen, no-new-privileges, oprávnění jádra, síť / PID / IPC hostitele, AppArmor,
  seccomp, zařízení, porty, připojené svazky, limity paměti / CPU / procesů, healthcheck, restart, projekt compose),
  image a nastavení enginu (verze, rootless, userns, icc, TCP soket bez TLS, členové skupiny docker). Proměnné prostředí
  a příkazy se neposílají.
- **Aktualizace a restart**: čekající (bezpečnostní) aktualizace z apt / dnf, automatické aktualizace, potřeba restartu;
  kontrola nejvýš jednou za hodinu z lokální cache (agent ji neobnovuje).
- **SSH server**: efektivní nastavení ze `sshd -T` včetně šifer, MAC a algoritmů výměny klíčů.
- **Hardening**: hodnoty pro kontroly podle CIS Benchmark a NÚKIB – sysctl, volby připojení /tmp, /var/tmp, /dev/shm…,
  práva citlivých souborů, AppArmor / SELinux, politika hesel (login.defs, pwquality, PAM), sudo bez hesla, účty bez
  hesla, core dumpy, nepotřebné moduly jádra (USB úložiště, cramfs, dccp, sctp…), heslo zavaděče, journald, vzdálený
  syslog, pravidla auditd, banner. Vyhodnocuje CONTIX 1.85+.

## 0.2.2

- Kostra repozitáře: program `contix-agent` (role agent / koncentrátor), obálka protokolu v1.
- Protokol v1: kanonický JSON podle RFC 8785, podpis a ověření zpráv Ed25519 (ověření nad přijatými bajty, odmítnutí duplicitních klíčů a neznámých polí), sdílený testovací vektor.
- Identita: generování podpisového klíče, uložení PKCS#8 s právy 0600 bez přepsání, otisk `SHA256:`.
- Koncentrátor: `concentrator register | run | token | status`; registrace jednorázovým kódem, podepsané požadavky
  do CONTIXu, CA zóny (certifikát serveru, klientské certifikáty agentů), přihlášení agentů tokenem, mTLS příjem
  dávek s ověřením podpisu, fronta na disku, opakované předávání, hlášení stavu; služba systemd a instalační skript.
- Koncentrátor posílá agentům i certifikát CA zóny (pinning podle otisku); `concentrator token` vypíše instalační příkaz agenta.
- Agent pro Linux: `agent enroll | run | status | collect`; přihlášení tokenem s ověřením CA koncentrátoru podle otisku,
  moduly porty, služby, balíčky, účty, SSH klíče, firewall, plánované úlohy (bez hesel, klíčů a příkazů), snímek, změny,
  stav, fronta na disku, mTLS; služba systemd s oprávněními jen ke čtení a instalační skript.
- Agent zapíše do logu první úspěšné doručení po startu nebo po výpadku (`messages delivered to concentrator`, počet a zbytek fronty).
