# Launch a 3-node local PQChain post-quantum testnet with live Block Explorer UIs.
# Usage: .\scripts\start-testnet.ps1

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Push-Location $Root

Write-Host "Building pqchain (release)..." -ForegroundColor Cyan
cargo build --release
if ($LASTEXITCODE -ne 0) { Pop-Location; exit 1 }

$Bin = Join-Path $Root "target\release\pqchain.exe"
$Data = Join-Path $Root "data\testnet"
New-Item -ItemType Directory -Force -Path $Data | Out-Null

# Create default wallets across all 3 NIST PQ schemes on Node 1 if not already present.
if (-not (Test-Path (Join-Path $Data "node1\wallets\alice.json"))) {
    & $Bin wallet new --name alice --scheme ml-dsa-65 --data-dir (Join-Path $Data "node1")
}
if (-not (Test-Path (Join-Path $Data "node1\wallets\bob.json"))) {
    & $Bin wallet new --name bob --scheme slh-dsa-128f --data-dir (Join-Path $Data "node1")
}
if (-not (Test-Path (Join-Path $Data "node1\wallets\vault.json"))) {
    & $Bin wallet new --name vault --scheme slh-dsa-128s --data-dir (Join-Path $Data "node1")
}

Write-Host "`nLaunching 3 post-quantum nodes (ML-KEM-768 encrypted P2P mesh)..." -ForegroundColor Green

$p1 = Start-Process -FilePath $Bin -ArgumentList @(
    "node",
    "--data-dir", (Join-Path $Data "node1"),
    "--p2p", "127.0.0.1:19001",
    "--rpc", "127.0.0.1:8081",
    "--difficulty", "14",
    "--fixed-difficulty",
    "--enable-dev-wallet"
) -PassThru

Start-Sleep -Milliseconds 700

$p2 = Start-Process -FilePath $Bin -ArgumentList @(
    "node",
    "--data-dir", (Join-Path $Data "node2"),
    "--p2p", "127.0.0.1:19002",
    "--rpc", "127.0.0.1:8082",
    "--peer", "127.0.0.1:19001",
    "--difficulty", "14",
    "--fixed-difficulty",
    "--enable-dev-wallet"
) -PassThru

Start-Sleep -Milliseconds 500

$p3 = Start-Process -FilePath $Bin -ArgumentList @(
    "node",
    "--data-dir", (Join-Path $Data "node3"),
    "--p2p", "127.0.0.1:19003",
    "--rpc", "127.0.0.1:8083",
    "--peer", "127.0.0.1:19002",
    "--peer", "127.0.0.1:19001",
    "--difficulty", "14",
    "--fixed-difficulty",
    "--enable-dev-wallet"
) -PassThru

Write-Host ""
Write-Host "Waiting for nodes to come online..." -ForegroundColor Gray
for ($i = 0; $i -lt 20; $i++) {
    try {
        $null = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:8081/api/status" -TimeoutSec 1
        break
    } catch {
        Start-Sleep -Milliseconds 300
    }
}

Write-Host "PQChain 3-Node Testnet is LIVE:" -ForegroundColor Cyan
Write-Host "  Official Launch Site : http://127.0.0.1:8081/launch"
Write-Host "  WASM Browser Wallet  : http://127.0.0.1:8081/wallet"
Write-Host "  Technical Whitepaper : http://127.0.0.1:8081/whitepaper"
Write-Host "  Node 1 Explorer      : http://127.0.0.1:8081  (P2P 127.0.0.1:19001, PID $($p1.Id))"
Write-Host "  Node 2 Explorer      : http://127.0.0.1:8082  (P2P 127.0.0.1:19002, PID $($p2.Id))"
Write-Host "  Node 3 Explorer      : http://127.0.0.1:8083  (P2P 127.0.0.1:19003, PID $($p3.Id))"
Write-Host ""
Write-Host "KEEP THIS WINDOW OPEN while browsing the sites above!" -ForegroundColor Green
Write-Host "Press Enter ONLY when you are ready to shut down all 3 nodes..." -ForegroundColor Yellow
Start-Process "http://127.0.0.1:8081/launch"
Read-Host

foreach ($p in @($p1, $p2, $p3)) {
    if ($p -and -not $p.HasExited) {
        Stop-Process -Id $p.Id -Force
    }
}
Pop-Location
Write-Host "All PQChain testnet nodes stopped." -ForegroundColor Gray
