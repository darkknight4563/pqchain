# PQChain — Crypto-Agile Post-Quantum UTXO Blockchain

[![CI](https://github.com/darkknight4563/pqchain/actions/workflows/ci.yml/badge.svg)](https://github.com/darkknight4563/pqchain/actions/workflows/ci.yml)

**PQChain** is a working, multi-node **crypto-agile** post-quantum blockchain written in pure safe Rust. It provides defense-in-depth across two completely independent mathematical hardness families—**module lattices (ML-DSA-65)** and **stateless hash trees (SLH-DSA / SPHINCS+)**—plus mutually authenticated, post-quantum encrypted P2P networking (**ML-KEM-768 + ML-DSA-65 + ChaCha20-Poly1305**).

## Cryptographic Stack

| Layer | Algorithm | Standard | Footprint & Security Notes |
|---|---|---|---|
| **Signatures (v`0x01`)** | **ML-DSA-65** (Dilithium3) | NIST FIPS 204 | Module-lattice (`1,952 B` pk, `3,309 B` sig). Fast everyday transactions. |
| **Signatures (v`0x02`)** | **SLH-DSA-SHAKE-128f** (SPHINCS+ fast) | NIST FIPS 205 | Stateless hash-based (`32 B` pk, `17,088 B` sig). Zero lattice assumptions. |
| **Signatures (v`0x03`)** | **SLH-DSA-SHAKE-128s** (SPHINCS+ small) | NIST FIPS 205 | Stateless hash-based (`32 B` pk, `7,856 B` sig). Compact cold-storage vaults. |
| **P2P Transport Encryption** | **ML-KEM-768** + **ChaCha20-Poly1305** | NIST FIPS 203 | Ephemeral post-quantum key encapsulation on every TCP peer link. |
| **Addresses (P2PQPKH)** | **Versioned Bech32m `pq1...`** | NIST FIPS 202 + BIP-350 | Encodes `[1B scheme version || 32B SHA3-256(scheme || pk)]`; prevents cross-scheme downgrade attacks. |
| **Tx & Merkle Hashing** | **SHA3-256** (domain-separated) | NIST FIPS 202 | SegWit-style split between `txid` and `wtxid` prevents signature malleability. |
| **Proof-of-Work** | **BLAKE3-256** | BLAKE3 | Fast 256-bit quantum-resistant PoW with automatic difficulty retargeting & longest-chain reorgs. |

## Quick Start

### 1. Run Tests & Multi-Scheme Crypto Benchmarks
```powershell
cargo test --release
cargo run --release -- bench
```

### 2. Launch a 3-Node Crypto-Agile Testnet + Live Explorer UI
```powershell
.\scripts\start-testnet.ps1
```
Pre-creates wallets across all three NIST PQ schemes (`alice` ML-DSA-65, `bob` SLH-DSA-128f, `vault` SLH-DSA-128s) and launches live Block Explorers at:
- Node 1: `http://127.0.0.1:8081`
- Node 2: `http://127.0.0.1:8082`
- Node 3: `http://127.0.0.1:8083`

### 3. CLI Crypto-Agility Workflow
```powershell
# Create wallets across lattice and hash-based NIST standards
pqchain wallet new --name alice --scheme ml-dsa-65    --data-dir ./data/node1
pqchain wallet new --name bob   --scheme slh-dsa-128f --data-dir ./data/node1
pqchain wallet new --name vault --scheme slh-dsa-128s --data-dir ./data/node1

# Transfer seamlessly across signature families (e.g. ML-DSA-65 -> SLH-DSA-128f -> SLH-DSA-128s)
pqchain send --from alice --to <BOB_SLH_128F_ADDR> --amount 15 --data-dir ./data/node1 --node http://127.0.0.1:8081
pqchain send --from bob   --to <VAULT_SLH_128S_ADDR> --amount 6 --data-dir ./data/node1 --node http://127.0.0.1:8081

# Prune historical 3.3KB-17KB PQ witness payloads (keeping last 2 blocks full) and verify SPV inclusion
pqchain prune --keep-recent 2 --node http://127.0.0.1:8081
pqchain spv-proof --txid <CONFIRMED_TXID> --node http://127.0.0.1:8081

# Build PQScript (P2PQSH v0x04) post-quantum smart contract addresses
pqchain contract multisig --threshold 2 --wallets alice,bob,vault --data-dir ./data/node1
pqchain contract timelock --owner alice --unlock-height 10 --data-dir ./data/node1
pqchain contract htlc --sender alice --recipient bob --secret "quantum-swap-42" --refund-height 15 --data-dir ./data/node1
```

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in PQChain by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
