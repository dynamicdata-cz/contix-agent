# Instalace agenta CONTIX jako služby Windows (Windows Server 2016+, Windows 10/11). Spusťte PowerShell jako správce:
#
#   powershell -ExecutionPolicy Bypass -File packaging\install-agent.ps1 -Concentrator https://konc.firma.cz:8443 -Token ctxe_… -CaFingerprint <sha256> [-Binary .\contix-agent-windows-amd64.exe] [-NoVerify]
#
# Token a otisk CA vypíše na koncentrátoru: sudo -u contix-agent contix-agent concentrator token --state-dir /var/lib/contix-agent/concentrator
# Opakované spuštění = aktualizace programu a služby (přihlášení agenta se nemění).
# Odinstalace: Stop-Service contix-agent; sc.exe delete contix-agent; smazat "C:\Program Files\CONTIX Agent" a C:\ProgramData\contix-agent.
param(
  [string]$Concentrator = "",
  [string]$Token = "",
  [string]$CaFingerprint = "",
  [string]$Binary = "",
  [switch]$NoVerify
)
$ErrorActionPreference = "Stop"
function Die([string]$m) { Write-Host "✖ $m" -ForegroundColor Red; exit 1 }
function Ok([string]$m) { Write-Host "✔ $m" -ForegroundColor Green }

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Die "spusťte PowerShell jako správce" }
if (-not [Environment]::Is64BitOperatingSystem) { Die "agent je jen pro 64bitová Windows" }

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Binary) {
  foreach ($c in @((Join-Path (Split-Path $Here -Parent) "contix-agent-windows-amd64.exe"), (Join-Path $Here "contix-agent-windows-amd64.exe"))) {
    if (Test-Path $c) { $Binary = $c; break }
  }
}
if (-not $Binary -or -not (Test-Path $Binary)) { Die "program contix-agent-windows-amd64.exe nenalezen (parametr -Binary)" }
$Binary = (Resolve-Path $Binary).Path

# kontrolní součet ověřit dřív, než se program poprvé spustí
if ($NoVerify) {
  Write-Host "⚠ ověření přeskočeno (-NoVerify) – instalujte tak jen vlastní sestavení" -ForegroundColor Yellow
} else {
  $sums = Join-Path (Split-Path $Binary -Parent) "SHA256SUMS"
  if (-not (Test-Path $sums) -or -not (Test-Path "$sums.sig")) { Die "vedle programu chybí SHA256SUMS a SHA256SUMS.sig ze stejného vydání (vlastní sestavení: -NoVerify)" }
  $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $Binary).Hash.ToLower()
  $match = Get-Content -LiteralPath $sums | Where-Object { $_ -match ("^" + $h + "  contix-agent-windows-[a-z0-9]+\.exe$") }
  if (-not $match) { Die "program neodpovídá žádnému programu pro Windows v SHA256SUMS" }
  Ok "SHA-256 programu odpovídá SHA256SUMS"
  Write-Host "  Podpis SHA256SUMS.sig (Ed25519) Windows bez doplňků neověří – ověřte ho na počítači s OpenSSL 3 (SECURITY.md)." -ForegroundColor Yellow
}

$InstallDir = Join-Path $env:ProgramFiles "CONTIX Agent"
$StateDir = Join-Path $env:ProgramData "contix-agent"
$Exe = Join-Path $InstallDir "contix-agent.exe"

$svc = Get-Service -Name contix-agent -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne "Stopped") {
  Stop-Service -Name contix-agent -Force
  $svc.WaitForStatus("Stopped", (New-TimeSpan -Seconds 30))
}
# služba hlásí Stopped dřív, než proces skončí – počkat na uvolnění programu, jinak Copy-Item selže („being used by another process“)
$running = Get-Process -Name contix-agent -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $Exe }
if ($running) {
  $running | Wait-Process -Timeout 20 -ErrorAction SilentlyContinue
  Get-Process -Name contix-agent -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $Exe } | Stop-Process -Force
  Start-Sleep -Seconds 2
}
New-Item -ItemType Directory -Force -Path $InstallDir, $StateDir | Out-Null
Copy-Item -LiteralPath $Binary -Destination $Exe -Force
# stav agenta (klíče, certifikáty, fronta) jen pro SYSTEM a Administrators, bez dědění
& icacls.exe $StateDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { Die "nastavení práv složky $StateDir selhalo" }
$ver = & $Exe version
if ($LASTEXITCODE -ne 0) { Die "$Exe nejde spustit" }
Ok "program $ver nainstalován do $InstallDir"

if (-not (Test-Path (Join-Path $StateDir "state.json"))) {
  if (-not $Concentrator -or -not $Token -or -not $CaFingerprint) { Die "první instalace potřebuje -Concentrator, -Token a -CaFingerprint" }
  & $Exe agent enroll --state-dir $StateDir --concentrator $Concentrator --token $Token --ca-fingerprint $CaFingerprint
  if ($LASTEXITCODE -ne 0) { Die "přihlášení ke koncentrátoru selhalo" }
} else {
  Ok "agent už je přihlášený ($StateDir)"
}

# služba pod účtem LocalSystem (auditní politika a politika hesel jinému účtu nejsou dostupné); agent jen čte
$binPath = "`"$Exe`" agent service --state-dir `"$StateDir`""
if (-not $svc) {
  New-Service -Name contix-agent -DisplayName "CONTIX Agent" -BinaryPathName $binPath -StartupType Automatic `
    -Description "CONTIX agent – jen čte stav počítače a posílá podepsané zprávy koncentrátoru zóny." | Out-Null
} else {
  Set-Service -Name contix-agent -StartupType Automatic  # cesta programu se nemění
}
& sc.exe failure contix-agent reset= 86400 actions= restart/60000/restart/60000/restart/300000 | Out-Null
Start-Service -Name contix-agent
Start-Sleep -Seconds 5
$st = (Get-Service -Name contix-agent).Status
if ($st -ne "Running") { Die "služba contix-agent neběží ($st) – viz $StateDir\agent.log" }
Ok "služba contix-agent běží"
Write-Host ""
Write-Host "Hotovo. V CONTIXu (Administrace → Konektory → Koncentrátory a agenti) agenta schvalte – do schválení jsou data v karanténě."
Write-Host "Co agent posílá: & `"$Exe`" agent collect | more"
Write-Host "Stav:            & `"$Exe`" agent status --state-dir `"$StateDir`""
Write-Host "Log:             Get-Content `"$StateDir\agent.log`" -Tail 20 -Wait"
