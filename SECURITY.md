# Bezpečnostní politika

Agent a koncentrátor jsou produkty s digitálními prvky podle nařízení (EU) 2024/2847 (CRA); výrobcem je
DynamicData, s.r.o.

## Hlášení zranitelnosti

Zranitelnosti **nehlaste veřejně**. Použijte soukromé hlášení na GitHubu: záložka **Security → Report a vulnerability**
v repozitáři `dynamicdata-cz/contix-agent`. Uveďte verzi (`contix-agent version`), roli (agent / koncentrátor), OS,
popis, kroky k reprodukci a dopad.

Přijetí potvrdíme do 5 pracovních dnů; kritické a vysoké zranitelnosti opravujeme přednostně opravnou verzí.
Opravu oznamujeme v poznámkách k vydání (CHANGELOG) a v bezpečnostním upozornění na GitHubu.

## Doba podpory

Každá vydaná verze dostává bezpečnostní opravy **5 let od svého vydání**. Oprava vychází jako nová verze;
doporučujeme vždy přejít na nejnovější verzi. CONTIX u agentů a koncentrátorů ukazuje zastaralou verzi.

## Ověření vydání

Od verze 0.4.0 má každé vydání na GitHubu:

- programy `contix-agent-linux-amd64`, `contix-agent-linux-arm64` a od 0.5.0 `contix-agent-windows-amd64.exe`,
- SBOM ve formátu CycloneDX 1.5 ke každému programu (`*.cdx.json`),
- `SHA256SUMS` se SHA-256 všech souborů a jeho podpis `SHA256SUMS.sig` (Ed25519) klíčem vydavatele.

Veřejný klíč vydavatele je v repozitáři v `packaging/release.pub`, jeho otisk v README. Instalační skripty
(`packaging/install-agent.sh`, `install-concentrator.sh`) podpis i SHA-256 programu ověří dřív, než program spustí,
a s neplatným nebo chybějícím podpisem instalaci odmítnou. Instalační skript pro Windows (`install-agent.ps1`)
ověří SHA-256 programu proti `SHA256SUMS`; podpis Ed25519 Windows bez doplňků neověří – ověřte ho ručně
na počítači s OpenSSL 3. Ručně (OpenSSL 3):

```sh
openssl pkeyutl -verify -pubin -inkey packaging/release.pub -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
sha256sum -c SHA256SUMS
```

Agent ani koncentrátor se samy neaktualizují – aktualizace je nová instalace stejným skriptem, který podpis ověří.
Sestavení je reprodukovatelné (`make dist` na tagu dává stejné programy).
