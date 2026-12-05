# PQChain Tokenomics & Economic Model (`PQC`)

## 1. Core Monetary Parameters

| Parameter | Mainnet Target Specification | Local Devnet / Testnet Default |
|---|---|---|
| **Ticker / Asset** | **PQC** (Quantum Coin) | PQC (Testnet) |
| **Smallest Unit** | `1 PQC = 100,000,000 quanta` (8 decimals) | Same |
| **Hard Supply Cap** | **21,000,000 PQC** (fixed, verifiable in code) | Same |
| **Initial Block Subsidy** | **50 PQC** per block | 50 PQC |
| **Halving Interval** | Every **210,000 blocks** (~4 years at 10-min target) | 210,000 blocks |
| **Target Block Time** | **10 minutes** (or configurable 60s variant) | 10 seconds |
| **Difficulty Retargeting** | 256-bit compact target (`nBits`), ×4 / ÷4 clamped retarget | Every 10 blocks |
| **Coinbase Maturity** | **100 confirmations** before spending coinbase rewards | 100 blocks |
| **Premine** | **0% hidden premine** | 0% |

---

## 2. Emission Schedule (21,000,000 PQC Hard Cap)

| Halving Epoch | Block Range | Subsidy / Block | Coins Minted in Epoch | Cumulative Supply | % of Max Supply |
|---|---|---:|---:|---:|---:|
| **Epoch 0 (Years 0–4)** | 1 – 210,000 | 50.0000 PQC | 10,500,000 PQC | 10,500,000 PQC | 50.00% |
| **Epoch 1 (Years 4–8)** | 210,001 – 420,000 | 25.0000 PQC | 5,250,000 PQC | 15,750,000 PQC | 75.00% |
| **Epoch 2 (Years 8–12)** | 420,001 – 630,000 | 12.5000 PQC | 2,625,000 PQC | 18,375,000 PQC | 87.50% |
| **Epoch 3 (Years 12–16)** | 630,001 – 840,000 | 6.2500 PQC | 1,312,500 PQC | 19,687,500 PQC | 93.75% |
| **Epoch 4 (Years 16–20)** | 840,001 – 1,050,000 | 3.1250 PQC | 656,250 PQC | 20,343,750 PQC | 96.88% |
| **Epochs 5+ (Years 20+)** | 1,050,001+ | Halves to 0 | 656,250 PQC | **21,000,000 PQC** | **100.00%** |

---

## 3. Sustainable Founder & Ecosystem Funding Models

To ensure PQChain funds ongoing development, independent security audits, seed infrastructure, and exchange/DEX liquidity without losing community trust, PQChain supports two transparent governance options prior to mainnet genesis:

### Option A — Recommended: 90% Miner / 10% On-Chain Protocol Treasury (First 2 Epochs Only)
* **90%** of every block subsidy goes directly to the PoW miner (`45 PQC` in Epoch 0).
* **10%** of the block subsidy (`5 PQC` in Epoch 0, automatically sunsetting after Epoch 1 / Year 8) routes at consensus level to a **public PQScript 2-of-3 Cross-Family Multisig + CLTV Timelocked Treasury**:
  * **40%** Core engineering, audits & security bug bounties
  * **35%** DEX liquidity & cross-chain HTLC bridge market-making (`wPQC`)
  * **25%** Public seed nodes, explorer/RPC infrastructure & developer grants
* **Why investors and exchanges respect this model:** Zero upfront lump-sum premine, 100% on-chain auditable treasury flows, automatic sunset, and time-locked release enforced directly by **PQScript**.

#### Public Testnet Treasury Custody & Verification Disclosure
* **Active Testnet Rule:** The public Protocol v4 testnet runs the **10% / sunset height 420,000** treasury split so the treasury code path matches the published tokenomics and is exercised in live consensus.
* **Vault Structure:** A **2-of-3 cross-family PQScript P2PQSH multisig** combining one `ml-dsa-65` key (FIPS 204), one `slh-dsa-128f` key (FIPS 205), and one `slh-dsa-128s` key (FIPS 205). The vault's canonical redeem script will be published alongside `config/testnet.json` so anyone can independently recompute `SHA3-256("PQCHAIN_SCRIPT_V3" || canonical_script_json)` and verify the Bech32m `pq1...` treasury address is genuinely 2-of-3.
* **Key Custody Transparency:** On the public testnet (where coins carry **zero monetary value**), all three encrypted vault keys are controlled by the project founder and separated across distinct storage devices when the public testnet genesis is initialized, to practice the operational ceremony. Before any audited mainnet genesis block is created, the final treasury split (Option A vs. Option B) will be decided and—if Option A is chosen—keys will be distributed to independent third-party signers.

### Option B — 100% Pure Fair-Launch PoW + Commercial Infrastructure Revenue
* **100%** of block rewards go to miners (maximum regulatory simplicity as a pure PoW commodity).
* Founder revenue comes from off-chain/layer-2 businesses built on PQChain:
  * Managed Post-Quantum RPC & Indexer SaaS
  * Enterprise ML-DSA + SLH-DSA Institutional Custody Vaults
  * Flagship Browser Wallet & Cross-Chain Swap Interface Fees (0.1–0.3%)

---

## 4. Fee Market & Post-Quantum Witness Economics

Because post-quantum witness sizes differ dramatically across signature schemes (`3,309 B` for ML-DSA-65 vs `7,856 B` for SLH-DSA-128s vs `17,088 B` for SLH-DSA-128f):

* **Witness Discount Model (SegWit-Inspired):** Non-witness transaction bytes (inputs/outputs that permanently affect the UTXO set) carry weight `4x`, whereas prunable PQ witness bytes carry weight `1x`—since historical witnesses can be pruned by 85%–97% after confirmation.
* **Result:** Users opting into conservative hash-based `SLH-DSA` vaults pay fair marginal bandwidth fees without being priced out of post-quantum security, while miners earn sustainable transaction fees as block subsidies halve over time.

---

## 5. Liquidity & Listing Strategy

1. **Phase 1 — Public Testnet & Faucet:** Open-source release, public explorer, browser wallet, and community mining benchmarks.
2. **Phase 2 — Audited Mainnet + Wrapped DEX Liquidity (`wPQC`):** Bridge native `PQC` 1:1 via SHA3-256 HTLCs / multisig custody to Base/Ethereum/Solana DEX pools so price discovery, CoinGecko/CoinMarketCap tracking, and organic volume start immediately.
3. **Phase 3 — Native L1 Exchange & Hardware Wallet Integrations:** Expose standardized deposit/withdrawal & Rosetta/Mesh APIs for Tier-2 and Tier-1 CEXs and hardware signers.
