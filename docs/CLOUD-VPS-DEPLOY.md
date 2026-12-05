# Deploying a Public PQChain Testnet Across Cloud VPS Servers

This guide walks through deploying a **3-region public PQChain testnet** (e.g. Hetzner EU, DigitalOcean US, Vultr Asia) with consensus-enforced emission/treasury rules, **ML-KEM-768** encrypted P2P peering, automatic **Let's Encrypt HTTPS**, the **Launch Site**, **WASM Browser Wallet**, **Block Explorer**, and **Mesh/Rosetta Exchange API**.

---

## 1. Choose Your Emission & Treasury Rules Before Genesis

Because genesis hashes commit to `network_name`, `initial_block_reward`, `halving_interval`, and `treasury` parameters, **every seed node must use identical emission & treasury values**!

### Optional: Create a Cross-Family 2-of-3 Multisig Treasury Vault
Before deploying, generate three offline wallets (`founder1` ML-DSA-65, `founder2` SLH-DSA-128f, `coldvault` SLH-DSA-128s) and create a **PQScript 2-of-3 Multisig** treasury address:
```powershell
pqchain wallet new --name founder1  --scheme ml-dsa-65    --data-dir ./treasury-keys
pqchain wallet new --name founder2  --scheme slh-dsa-128f --data-dir ./treasury-keys
pqchain wallet new --name coldvault --scheme slh-dsa-128s --data-dir ./treasury-keys
pqchain contract multisig --threshold 2 --wallets founder1,founder2,coldvault --data-dir ./treasury-keys
```
Copy the resulting `pq1...` (version `0x04`) multisig address into `PQCHAIN_TREASURY_ADDRESS` with `PQCHAIN_TREASURY_BPS=1000` (10% of block subsidy, automatically sunsetting at `PQCHAIN_TREASURY_SUNSET=420000`, while miners always keep 100% of transaction fees).

You can also pre-verify your exact deterministic genesis hash locally:
```powershell
pqchain init-network --name testnet --out ./config/testnet.json --treasury-address <PQ1_MULTISIG_ADDR> --treasury-bps 1000 --treasury-sunset 420000
```

---

## 2. Provision 3 Small Cloud VPS Servers

Recommended minimum specs per seed node: **2 vCPU · 2 GB RAM · 40 GB SSD · Ubuntu 24.04** (~\$5–\$8/month each on Hetzner, DigitalOcean, or Vultr).

Point DNS A-records to each VPS:
* `seed1.yourdomain.com` → Seed 1 IP (Europe)
* `seed2.yourdomain.com` → Seed 2 IP (US East)
* `seed3.yourdomain.com` → Seed 3 IP (Singapore)

---

## 3. Deploy Seed 1 (Primary Bootstrap Node)

Copy the `pqchain/` repository to Seed 1 and configure `deploy/.env`:
```bash
cp deploy/.env.example deploy/.env
nano deploy/.env
```
Set:
```env
PQCHAIN_DOMAIN=seed1.yourdomain.com
PQCHAIN_NETWORK=testnet
PQCHAIN_BOOTSTRAP_PEERS=
PQCHAIN_DIFFICULTY=16
PQCHAIN_TARGET_BLOCK_TIME=60
PQCHAIN_INITIAL_REWARD_PQC=50
PQCHAIN_HALVING_INTERVAL=210000
PQCHAIN_TREASURY_ADDRESS=<YOUR_PQ1_TREASURY_OR_EMPTY>
PQCHAIN_TREASURY_BPS=1000
PQCHAIN_TREASURY_SUNSET=420000
```
Launch with one command:
```bash
chmod +x deploy/setup-vps.sh
sudo ./deploy/setup-vps.sh
```

---

## 4. Deploy Seed 2 & Seed 3 (Multi-Region ML-KEM-768 Mesh)

On Seed 2 (`seed2.yourdomain.com`), use the **exact same emission & treasury values**, and set:
```env
PQCHAIN_DOMAIN=seed2.yourdomain.com
PQCHAIN_BOOTSTRAP_PEERS=seed1.yourdomain.com:19001
```
On Seed 3 (`seed3.yourdomain.com`), set:
```env
PQCHAIN_DOMAIN=seed3.yourdomain.com
PQCHAIN_BOOTSTRAP_PEERS=seed1.yourdomain.com:19001,seed2.yourdomain.com:19001
```
Run `sudo ./deploy/setup-vps.sh` on both.

---

## 5. Verify Your Live Public Testnet

* **HTTPS Launch Site:** `https://seed1.yourdomain.com/launch`
* **Non-Custodial WASM Wallet:** `https://seed1.yourdomain.com/wallet`
* **Whitepaper (PDF-Ready):** `https://seed1.yourdomain.com/whitepaper`
* **Block Explorer:** `https://seed1.yourdomain.com/`
* **Verify ML-KEM-768 Mesh Peering:**
  ```bash
  curl -s https://seed1.yourdomain.com/api/peers
  ```
* **Verify Emission, Treasury & Rosetta Status:**
  ```bash
  curl -s https://seed1.yourdomain.com/api/status
  curl -s -X POST https://seed1.yourdomain.com/rosetta/network/list -H "Content-Type: application/json" -d '{}'
  ```
