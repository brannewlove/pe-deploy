# ==============================================================================
# PE-Deploy Release Build & Distribution Packaging Script
# ==============================================================================
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

$ShimSrc = Join-Path $PSScriptRoot "rustc_gnu_shim.c"
$ShimPath = Join-Path $PSScriptRoot "rustc_gnu_shim.exe"
if ((Test-Path $ShimSrc) -and -not (Test-Path $ShimPath)) {
    $gcc = Get-Command gcc -ErrorAction SilentlyContinue
    if ($gcc) {
        & $gcc.Source -O2 -municode $ShimSrc -o $ShimPath
    }
}
if (Test-Path $ShimPath) {
    $env:RUSTC = $ShimPath
}

$MsvcCargo = "$env:USERPROFILE\.rustup\toolchains\stable-x86_64-pc-windows-msvc\bin\cargo.exe"
$CargoBin = if (Test-Path $MsvcCargo) { $MsvcCargo } else { "cargo" }

Write-Host "[BUILD] Compiling pe-agent.exe and pe-master.exe (Release)..." -ForegroundColor Cyan
& $CargoBin build --release --workspace

$DistDir = Join-Path $Root "dist"
$WinPeDir = Join-Path $DistDir "winpe-agent"
$MasterDir = Join-Path $DistDir "master-pc"
$TermuxDir = Join-Path $DistDir "termux-relay"

New-Item -ItemType Directory -Force -Path $WinPeDir, $MasterDir, $TermuxDir | Out-Null

# 1. WinPE Agent package
Copy-Item -Force (Join-Path $Root "target\release\pe-agent.exe") $WinPeDir
Copy-Item -Force (Join-Path $Root "scripts\start_pe_agent.bat") $WinPeDir

# 2. Master PC package
Copy-Item -Force (Join-Path $Root "target\release\pe-master.exe") $MasterDir
Copy-Item -Force (Join-Path $Root "scripts\start_master.bat") $MasterDir

# 3. Termux Relay Server package
New-Item -ItemType Directory -Force -Path (Join-Path $TermuxDir "relay-server"), (Join-Path $TermuxDir "scripts") | Out-Null
Copy-Item -Force (Join-Path $Root "relay-server\relay-server.mjs") (Join-Path $TermuxDir "relay-server\")
Copy-Item -Force (Join-Path $Root "scripts\start-termux.sh") (Join-Path $TermuxDir "scripts\")

Write-Host "`n[CHECK] Verifying WinPE DLL dependencies of pe-agent.exe:" -ForegroundColor Cyan
$objdump = Get-Command objdump -ErrorAction SilentlyContinue
if ($objdump) {
    & $objdump.Source -p (Join-Path $WinPeDir "pe-agent.exe") | Select-String "DLL Name:"
} else {
    Write-Host "  (objdump not in PATH; skipped DLL table print)"
}

Write-Host "`n[DONE] Distribution packages created in: $DistDir" -ForegroundColor Green
Get-ChildItem -Recurse $DistDir | Where-Object { -not $_.PSIsContainer } | Select-Object FullName, Length | Format-Table -AutoSize
