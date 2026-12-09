#!/usr/bin/env bash
# Turnkey Ubuntu/Debian Cloud VPS Setup for a PQChain Public Seed Node + Auto-HTTPS
# Usage (run on your VPS inside the pqchain/ directory):
#   chmod +x deploy/setup-vps.sh
#   sudo ./deploy/setup-vps.sh

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> [1/4] Checking Docker & Compose..."
if ! command -v docker >/dev/null 2>&1; then
  curl -fsSL https://get.docker.com | sh
  systemctl enable --now docker
fi

echo "==> [2/4] Configuring UFW firewall (SSH 22, HTTP/S 80/443, PQChain ML-KEM P2P 19001)..."
if command -v ufw >/dev/null 2>&1; then
  ufw allow 22/tcp
  ufw allow 80/tcp
  ufw allow 443/tcp
  ufw allow 19001/tcp
  ufw allow 3333/tcp
  ufw --force enable
fi

echo "==> [3/4] Checking deploy/.env..."
if [ ! -f deploy/.env ]; then
  cp deploy/.env.example deploy/.env
  echo "Created deploy/.env from template. Edit deploy/.env to set PQCHAIN_DOMAIN, PQCHAIN_BOOTSTRAP_PEERS, and optional PQCHAIN_TREASURY_ADDRESS."
  echo "Defaulting PQCHAIN_DOMAIN=:80 for immediate IP-based testing."
  sed -i 's/^PQCHAIN_DOMAIN=.*/PQCHAIN_DOMAIN=:80/' deploy/.env
fi

echo "==> [4/4] Pulling prebuilt image & launching PQChain Seed Node + Caddy HTTPS..."
docker compose --env-file deploy/.env -f deploy/docker-compose.vps.yml pull
docker compose --env-file deploy/.env -f deploy/docker-compose.vps.yml up -d

echo ""
echo "PQChain Public Seed Node is running!"
echo "  Check logs : docker compose -f deploy/docker-compose.vps.yml logs -f pqchain-seed"
echo "  Status API : curl -s http://127.0.0.1/api/status | head -c 400"
echo "  Launch Site: http(s)://<YOUR_DOMAIN_OR_IP>/launch"
echo "  WASM Wallet: http(s)://<YOUR_DOMAIN_OR_IP>/wallet"
echo "  Whitepaper : http(s)://<YOUR_DOMAIN_OR_IP>/whitepaper"
echo "  Rosetta API: http(s)://<YOUR_DOMAIN_OR_IP>/rosetta/network/list"
