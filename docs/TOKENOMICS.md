# PQChain Tokenomics & Economic Model (`PQC`)

## 1. Core Monetary Parameters

| Parameter | Mainnet Target Specification | Public Testnet Configuration |
|---|---|---|
| **Ticker / Asset** | **PQC** (Quantum Coin) | PQC (Testnet) |
| **Smallest Unit** | `1 PQC = 100,000,000 quanta` (8 decimals) | Same |
| **Hard Supply Cap** | **21,000,000 PQC** (fixed, verifiable in code) | Same |
| **Initial Block Subsidy** | **50 PQC** per block | 50 PQC |
| **Halving Interval** | Every **210,000 blocks** (~4 years at 10-min target) | 210,000 blocks |
| **Target Block Time** | **10 minutes** (or configurable 60s variant) | 60 seconds |
| **Difficulty Retargeting** | 256-bit compact target (`nBits`), ×4 / ÷4 clamped retarget | Every 10 blocks |
| **Coinbase Maturity** | **100 confirmations** before spending coinbase rewards | 100 blocks |
| **Premine** | **0%** | 0% |
| **Founder/dev fund** | to be decided after legal review, fully disclosed and vested before mainnet. | Testnet treasury only |

---

## 2. Issuance and testnet treasury

The [public configuration](../config/testnet.json) sets the initial subsidy to 5,000,000,000 quanta. At height h, [block_subsidy](../src/chain.rs) halves it once per completed 210,000 blocks, rounding down to whole quanta. The 21 million figure is an upper bound.

| Testnet heights | Subsidy (PQC) | Miner before fees | Treasury |
|---|---:|---:|---:|
| 1 to 209,999 | 50 | 45 | 5 |
| 210,000 to 419,999 | 25 | 22.5 | 2.5 |
| 420,000 | 12.5 | 11.25 | 1.25 |
| 420,001 to 629,999 | 12.5 | 12.5 | 0 |

Fees go to miners. The 1,000 basis point split tests treasury payouts. The founder controls all three testnet vault keys. Testnet PQC has no monetary value. Neither the vault nor participant balances migrate. There is no paid testnet program, conversion or airdrop. See [how to contribute](../README.md#what-do-i-get-for-mining).

## 3. Mainnet plan and launch requirements

Start with a fresh genesis and no presale or premine. The final subsidy split remains undecided. The testnet split sets no mainnet entitlement. Publish the final distribution rules before launch. Development funding can come from grants and optional paid services. No grants are assumed.

Before launch:

1. Freeze a release candidate and commission an independent review against the [consensus specification](CONSENSUS-SPEC.md) and [threat model](THREAT-MODEL.md). Include issuance, wallet recovery, mining, peer networking and cryptographic integration.
2. Publish the reviewed commit, scope, findings and fixes. Require independent retesting of critical and high findings and resolve them before launch.
3. Complete legal review of distribution and public communications. Publish reproducible build instructions, checksums, network identifiers, genesis inputs and UTC start time in advance. Have independent operators reproduce the genesis hash and verify the published distribution rules, no spendable genesis allocations and no imported testnet state before mining opens.

## 4. Fee Market & Post-Quantum Witness Economics

Because post-quantum witness sizes differ dramatically across signature schemes (`3,309 B` for ML-DSA-65 vs `7,856 B` for SLH-DSA-128s vs `17,088 B` for SLH-DSA-128f):

* **Witness Discount Model (SegWit-Inspired):** Non-witness transaction bytes (inputs/outputs that permanently affect the UTXO set) carry weight `4x`, whereas prunable PQ witness bytes carry weight `1x`—since historical witnesses can be pruned by 85%–97% after confirmation.
* **Result:** Users opting into conservative hash-based `SLH-DSA` vaults pay fair marginal bandwidth fees without being priced out of post-quantum security, while miners earn sustainable transaction fees as block subsidies halve over time.
