# PQChain — Crypto-Agile Post-Quantum UTXO Blockchain

[![CI](https://github.com/darkknight4563/pqchain/actions/workflows/ci.yml/badge.svg)](https://github.com/darkknight4563/pqchain/actions/workflows/ci.yml)

**PQChain** is a working, multi-node **crypto-agile** post-quantum blockchain written in pure safe Rust. It provides defense-in-depth across two completely independent mathematical hardness families—**module lattices (ML-DSA-65)** and **stateless hash trees (SLH-DSA / SPHINCS+)**—plus mutually authenticated, post-quantum encrypted P2P networking (**ML-KEM-768 + ML-DSA-65 + ChaCha20-Poly1305**).

## What do I get for mining?

**Testnet PQC has no monetary value.** The chain can reset. Mined coins, faucet balances and mining history will not carry over to mainnet. There is no conversion, airdrop, paid bounty or right to future tokens. Electricity and hardware costs are yours.

**Why participate?** Test a miner against other implementations, measure how your node recovers after downtime, or help fix sync failures. Submit a [test report](https://github.com/darkknight4563/pqchain/issues/new?template=testnet.yml) or a pull request. We credit verified contributions in release notes under your chosen handle if you opt in. Hashrate, blocks found and wallet count earn no extra credit.

**Mainnet plan.** Start from a fresh genesis with no presale or premine. Founder/dev fund: to be decided after legal review, fully disclosed and vested before mainnet. The final subsidy split remains undecided. Launch requires an independent audit, remediation and public release of the configuration and start time. No launch date is set.

**Public testnet only.** Through height 420,000 inclusive, 10% of the subsidy exercises the treasury code. At the initial 50 PQC subsidy, the miner receives 45 testnet PQC plus fees. See [issuance and launch policy](docs/TOKENOMICS.md).

## Join & Mine the Public Testnet (Docker — No Rust Required)

Works identically on **Windows, macOS, and Linux** using the prebuilt `ghcr.io/darkknight4563/pqchain:latest` image. Public seeds: `seed1.pqchain.net:19001` (Helsinki) and `seed2.pqchain.net:19001` (Ashburn, VA). Protocol v4 genesis hash: `000ce409c9f9ced67902560182d72cafa779e07c1b51c056d04e525d81dd5888`.

### 1. Create a persistent post-quantum wallet (with 24-word BIP-39 recovery phrase)
```bash
docker run --rm --pull=always -v pqchain-miner-data:/data \
  ghcr.io/darkknight4563/pqchain:latest \
  wallet new --name miner --scheme ml-dsa-65 --data-dir /data
```
*(Prints your `pq1...` address AND your 24-word BIP-39 recovery phrase. The exact same 24 words restore the identical `pq1...` address via `pqchain wallet restore` or in the browser wallet at https://pqchain.net/wallet.)*

Made your wallet with an older image (no 24-word phrase was shown)? It still works. Back it up as a portable, password-encrypted file:
```bash
docker run --rm -it -v pqchain-miner-data:/data ghcr.io/darkknight4563/pqchain:latest \
  wallet export --name miner --data-dir /data --out /data/miner-backup.json
# later, on any machine:  pqchain wallet import --file miner-backup.json
```
To restore from 24 words, run `wallet restore --name miner --data-dir /data` with `docker run -it` and type the phrase at the hidden prompt.

### 2. Sync & mine blocks against `seed1` and `seed2`
```bash
docker run -d --name pqchain-miner --restart unless-stopped \
  -v pqchain-miner-data:/data \
  -p 19001:19001 -p 127.0.0.1:8081:8081 \
  ghcr.io/darkknight4563/pqchain:latest \
  node --config /etc/pqchain/testnet.json \
       --data-dir /data \
       --p2p 0.0.0.0:19001 \
       --rpc 0.0.0.0:8081 \
       --bootstrap-peers seed1.pqchain.net:19001,seed2.pqchain.net:19001 \
       --mine <YOUR_PQ1_ADDRESS>
```

### 3. Check your balance & see your node live on the explorer
```bash
# Check your local node's synced height, node_id, and peer count
curl -s http://127.0.0.1:8081/api/status

# Check your address balance & UTXOs (coinbase rewards mature after 100 blocks)
docker exec pqchain-miner pqchain balance --address <YOUR_PQ1_ADDRESS> --node http://127.0.0.1:8081
```
- **Live Launch Dashboard & External Peers:** https://pqchain.net
- **Live Block Explorer (seed1):** https://seed1.pqchain.net
- **Non-Custodial Browser Wallet & Testnet Faucet:** https://pqchain.net/wallet

### 4. Multi-Core Standalone Miner (Solo Stratum v1 & `getblocktemplate`)
Mine across **all CPU cores** (`--threads 0`) directly against the public Solo Stratum v1 server (`seed1.pqchain.net:3333`) or any PQChain node without syncing a separate node. Every block you find credits the miner share in testnet PQC **directly to your own `pq1...` address on-chain** (zero custody):
```bash
# Fastest: multi-core Solo Stratum v1 mining (testnet credits to your pq1... address)
docker run --rm --init --pull=always ghcr.io/darkknight4563/pqchain:latest \
  miner --address <YOUR_PQ1_ADDRESS> --stratum stratum+tcp://seed1.pqchain.net:3333 --worker rig1 --threads 0

# Or multi-core remote mining via HTTP getblocktemplate / submitblock
docker run --rm --init --pull=always ghcr.io/darkknight4563/pqchain:latest \
  miner --address <YOUR_PQ1_ADDRESS> --node https://seed1.pqchain.net --threads 0

# Or enable multi-core mining on your full node (--mine-threads 0 = all CPU cores)
# and/or host a Solo Stratum v1 TCP server on port 3333:
pqchain node --config /etc/pqchain/testnet.json \
  --mine <YOUR_PQ1_ADDRESS> --mine-threads 0 \
  --stratum 0.0.0.0:3333 --stratum-address <POOL_PQ1_ADDRESS> --stratum-share-diff 22
```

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
