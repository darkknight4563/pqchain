# PQChain Technical Whitepaper (Protocol v4.0 — Testnet, Unaudited)

**A Crypto-Agile, Post-Quantum UTXO Blockchain with ML-DSA-65, SLH-DSA (SPHINCS+), Authenticated ML-KEM-768 P2P, 256-Bit Compact-Target PoW, Historical Witness Pruning, SPV Proofs, and the Hardened PQScript Contract VM**

---

## 1. Abstract

Modern public blockchains rely overwhelmingly on elliptic-curve cryptography (ECDSA over secp256k1, Ed25519) and classical key exchange (ECDH / RSA) for transaction authorization and peer-to-peer transport security. A cryptographically relevant quantum computer (CRQC) running Shor's algorithm breaks both RSA and elliptic-curve discrete logarithms in polynomial time, allowing an adversary to derive private keys from exposed public keys, forge transactions, and retroactively decrypt recorded network traffic ("harvest now, decrypt later").

**PQChain** is a clean-slate post-quantum Layer-1 UTXO Proof-of-Work blockchain implemented in pure safe Rust (zero `unsafe` core cryptographic code, zero C dependencies). Rather than betting the entire network's survival on a single post-quantum assumption, PQChain implements **native protocol-level cryptographic agility** across two independent NIST-standardized mathematical families:

1. **Module-Lattice Signatures:** **ML-DSA-65** (NIST FIPS 204 / Dilithium3) for fast, high-throughput daily transactions.
2. **Stateless Hash-Based Signatures:** **SLH-DSA-SHAKE-128f** and **SLH-DSA-SHAKE-128s** (NIST FIPS 205 / SPHINCS+) requiring zero lattice assumptions, serving as both cold-storage vaults and an immediate fallback if lattice assumptions were ever weakened.
3. **Authenticated Post-Quantum P2P Transport:** Ephemeral **ML-KEM-768** (NIST FIPS 203 / Kyber768) key encapsulation paired with **ChaCha20-Poly1305** AEAD encryption and mutual **ML-DSA-65** node identity authentication on every TCP peer link.
4. **Quantum-Resistant Hashing & 256-Bit Compact-Target PoW:** Domain-separated **SHA3-256** (NIST FIPS 202) for addresses, transaction IDs, sighashes, and Merkle trees, paired with **BLAKE3-256** (`PQCHAIN_POW_HEADER_V4`) over Bitcoin-style `nBits` compact targets and `U256` cumulative work.
5. **Scalability & Programmability:** SegWit-style witness separation enabling **85%–97% historical witness pruning**, compact **~226–292 byte SHA3-256 SPV Merkle proofs**, ACID embedded **`redb`** storage, headers-first delta sync, and **PQScript**, a cost-bounded deterministic stack VM supporting cross-family M-of-N multisig, CLTV timelocks, and SHA3-256 HTLCs.

Protocol v4 is frozen for public testnet and independent security audit (normative rules `C-01`–`C-17` in [CONSENSUS-SPEC.md](CONSENSUS-SPEC.md), threat analysis in [THREAT-MODEL.md](THREAT-MODEL.md)), verified by **31/31 integration tests**.

---

## 2. Quantum & Network Threat Model

| Attack Vector | Threat Class | Vulnerable Classical Primitives | PQChain v4 Mitigation |
|---|---|---|---|
| **Private Key Recovery** | Shor's Algorithm | RSA-2048/4096, ECDSA, Ed25519, Schnorr | **ML-DSA-65 (FIPS 204)** & **SLH-DSA (FIPS 205)** |
| **Exposed Unspent Public Keys** | Shor's Algorithm | P2PK / reused addresses | **P2PQPKH**: 32-byte SHA3-256 pubkey hash keeps public keys hidden until spent |
| **P2P Eavesdropping & MITM** | HNDL + Active MITM | TLS-RSA / ECDHE / unauthenticated KEM | Ephemeral **ML-KEM-768** + **ChaCha20-Poly1305** + mutual **ML-DSA-65** transcript auth + `--pin-peer` |
| **Hash Collision / Preimage** | Grover's / BHT Algorithm | 160-bit hashes (RIPEMD-160 / SHA-1) | Full **256-bit SHA3-256** & **BLAKE3-256** (128-bit PQ security) |
| **Offline Signer Fee Manipulation** | Classical Wallet Attack | Sighash omitting spent amounts | **BIP-143/341-style `PQCHAIN_TX_SIGHASH_V3`** commits every spent UTXO's amount, scheme, and hash |
| **Single-Family Cryptanalytic Break** | Classical or Quantum Breakthrough | Lattice-only chains | **Versioned Crypto-Agility**: seamless migration to hash-based **SLH-DSA** + cross-family multisig |

---

## 3. Cryptographic Architecture & Versioned Addresses

Every UTXO output in PQChain explicitly binds its value to both a **1-byte cryptographic scheme version** and a **32-byte SHA3-256 hash**:

```text
address_payload = [ scheme_version (1 byte) || recipient_hash (32 bytes) ]
address         = Bech32m("pq", address_payload)   # canonical lowercase round-trip enforced
```

For signature-locked outputs (P2PQPKH):
```text
recipient_hash = SHA3-256("PQCHAIN_ADDR_V2" || scheme_version || public_key)
```

For smart contract outputs (P2PQSH):
```text
recipient_hash = SHA3-256("PQCHAIN_SCRIPT_V3" || canonical_script_bytes)
```

### Supported Locking Schemes

| Version | Slug | Standard | Security Family | PK Size | Sig Size | Verify Cost | Primary Role |
|---|---|---|---|---:|---:|---:|---|
| `0x01` | `ml-dsa-65` | NIST FIPS 204 | Module-Lattice (MLWE/MSIS) | 1,952 B | 3,309 B | 100 | Everyday fast transactions |
| `0x02` | `slh-dsa-128f` | NIST FIPS 205 | Stateless Hash-Based (SHAKE256) | 32 B | 17,088 B | 1,500 | Fast lattice-independent fallback |
| `0x03` | `slh-dsa-128s` | NIST FIPS 205 | Stateless Hash-Based (SHAKE256) | 32 B | 7,856 B | 500 | Compact cold-storage vaults |
| `0x04` | `pq-script` | PQChain v4 | Programmable Stack VM | 32 B Hash | Witness Stack | Per-op | Cross-family multisig, CLTV, HTLCs |

### BIP-143/341-Style Sighash v3 & Anti-Downgrade Binding
Every transaction's canonical `sighash` (`PQCHAIN_TX_SIGHASH_V3`, signed under `pqchain-tx-sig-v3`) commits to `version`, every input's `(prev_out, scheme)` **and** every spent UTXO's `(amount, scheme, recipient_hash)`, every output's `(amount, scheme, recipient_hash)`, `lock_time`, and `input_index`. Consensus rejects legacy v2 signatures and rejects any transaction where `input.scheme != utxo.output.scheme`, preventing fee-manipulation attacks on offline signers and cross-scheme downgrade attacks.

---

## 4. Protocol v4 Consensus Rules

See [CONSENSUS-SPEC.md](CONSENSUS-SPEC.md) for the complete normative table (`C-01`–`C-17`). Key Protocol v4 invariants:

* **256-Bit Compact Target (`nBits`) & Cumulative Work:** Canonical 128-byte headers are hashed with `BLAKE3-256("PQCHAIN_POW_HEADER_V4" || header_bytes)`. Valid blocks satisfy `U256(pow_hash) <= U256::from_compact(compact_target)`. Retargeting clamps epoch adjustment ratios to `[1/4, 4]` within `[8, 64]` bit bounds; fork choice picks the chain with highest cumulative `U256` work `sum(floor(2^256 / (target + 1)))`.
* **Timestamp Bounds:** `timestamp > median_time_past(last 11 blocks)` (MTP-11) and `timestamp <= node_unix_time + 7_200` (+2 hours).
* **Coinbase Maturity:** `COINBASE_MATURITY = 100` confirmations required before spending coinbase outputs.
* **Block Weight, Transaction Cap & Fee Market:** `MAX_BLOCK_WEIGHT = 4,000,000` WU (`4 * base + 1 * witness`), `MAX_TX_RAW_BYTES = 128 KiB`, `MIN_RELAY_FEE_QUANTA_PER_KW = 1,000` quanta/kWU, and an 8 MiB fee-rate-evicting mempool.

---

## 5. Witness Separation, Historical Pruning & SPV Proofs

Post-quantum signatures are 50x–260x larger than classical 64-byte Ed25519 signatures. PQChain mitigates storage growth at the protocol layer:

1. **SegWit-Style `txid` / `wtxid` Split:**
   * `txid = SHA3-256("PQCHAIN_TXID_V2" || non-witness fields)` — immutable, immune to signature malleability, committed in `header.merkle_root`.
   * `wtxid = SHA3-256("PQCHAIN_WTXID_V2" || txid || witness fields)` — commits all public keys, signatures, redeem scripts, and witness stacks into `header.witness_root`.
2. **Historical Witness Pruning:**
   * Deeply confirmed blocks strip `public_key`, `signature`, `redeem_script`, and `script_witness` bytes while preserving `txid`, `pruned_wtxid`, UTXO state, and header commitments—achieving **85%–97%** smaller historical block storage.
   * **Strict P2P Trust Boundary (`C-17`):** Untrusted network blocks and forks strictly reject pruned witnesses; only local already-validated storage reloads accept pruned historical blocks.
3. **Domain-Separated SHA3-256 SPV Proofs:**
   * Light clients verify inclusion using leaf separator `0x00` and internal node separator `0x01` plus header BLAKE3-256 PoW verification in **~226–292 bytes**, even from witness-pruned blocks.

---

## 6. PQScript Deterministic Smart Contract VM

PQScript is a non-Turing-complete stack-based VM bounded to `128` stack items, `20,000 B` max item size, `256` opcodes, `64 KiB` max script size, and `10,000` execution cost units per script (signature checks charged by cryptographic cost: ML-DSA-65 = `100`, SLH-DSA-128s = `500`, SLH-DSA-128f = `1,500`). Protocol v4 enforces **strict clean-stack** (`stack == [[0x01]]`), minimal integer encoding, and `MINIMALIF` boolean encoding.

### Core Contract Primitives
* **Cross-Family M-of-N Multisig (`OP_CHECKPQMULTISIG`):** Combines keys from independent post-quantum families (e.g., 2-of-3 across `ML-DSA-65` + `SLH-DSA-128f` + `SLH-DSA-128s`), enforcing distinct signer indices.
* **Absolute Height Timelocks (`OP_CHECKLOCKTIMEVERIFY`):** Enforces `block_height >= min_height && tx.lock_time >= min_height`, powering vesting schedules, treasury locks, and refund timeouts.
* **SHA3-256 Hashed Time-Locked Contracts (`OP_IF / OP_SHA3_256 / OP_EQUALVERIFY / OP_ELSE / OP_CHECKLOCKTIMEVERIFY / OP_ENDIF`):** Enables trustless atomic swaps and cross-chain bridges, with full client-side HTLC creation and claim signing built into the WASM browser wallet.

---

## 7. P2P Networking, Storage, Wallets & Exchange Integration

* **Authenticated P2P Transport:** Every TCP peer link performs an ephemeral **ML-KEM-768** handshake (`ek = 1,184 B`, `ct = 1,088 B`), derives directional 256-bit ChaCha20-Poly1305 AEAD keys, and completes mutual **ML-DSA-65** identity authentication over the ML-KEM transcript (`PQCHAIN_P2P_HANDSHAKE_V1`), with persistent encrypted node keys and `--pin-peer` support.
* **Discovery, Sync & DoS Hardening:** `GetPeers`/`Peers` gossip (max 32/msg, 512-entry persisted address book), headers-first IBD (`GetHeaders`/`Headers`, max 500) + block-locator delta sync (`GetBlocksByHash`/`Blocks`, max 32), 8 MiB wire frame cap, sliding-window rate limits, and automated IP banning at misbehavior score `>= 100`.
* **Storage & Indexing:** Embedded pure-Rust ACID KV store (**`redb`** in `chain.redb`) with O(log N) height, txid, and address indices supporting full historical balance lookups.
* **Non-Custodial Wallets:** CLI wallets encrypt secret keys with **Argon2id v19 + ChaCha20-Poly1305**; the **292 KB** browser WASM wallet supports standard **BIP-39** 12/24-word mnemonics (`PQCHAIN_HD_MASTER_V2`) and client-side P2PQPKH + HTLC signing.
* **Exchange & Automation APIs:** 19 **Rosetta / Mesh v1.4.13** endpoints (Data + Construction + Indexer with `historical_balance_lookup: true`), bearer-protected admin RPC, rate-limited testnet faucet, and SSRF-hardened, reorg-safe HMAC-SHA3-256 webhooks.

---

## 8. Measured Performance Benchmarks

Measured on a single consumer x86_64 CPU core using the compiled pure-Rust release build (`pqchain.exe bench --iterations 12`, zero `unsafe` cryptographic code):

| Primitive | Standard | PK / EK | Sig / CT | KeyGen | Sign / KEX | Verify |
|---|---|---:|---:|---:|---:|---:|
| **ML-DSA-65** | NIST FIPS 204 | 1,952 B | 3,309 B | 0.343 ms | 0.759 ms | **0.122 ms** (~8,200/s) |
| **SLH-DSA-SHAKE-128f** | NIST FIPS 205 | 32 B | 17,088 B | 2.841 ms | 67.094 ms | **4.144 ms** |
| **SLH-DSA-SHAKE-128s** | NIST FIPS 205 | 32 B | 7,856 B | 185.56 ms | 1,482.1 ms | **1.188 ms** |
| **ML-KEM-768 Handshake** | NIST FIPS 203 | 1,184 B | 1,088 B | — | **0.151 ms** (full KEX) | — |
| **BLAKE3-256 PoW** | BLAKE3 | — | — | — | **5.61 MH/s** (1 thread) | — |

---

## 9. Security & Audit Readiness

Protocol v4 ships with:
1. Frozen normative consensus specification ([CONSENSUS-SPEC.md](CONSENSUS-SPEC.md)) and threat model ([THREAT-MODEL.md](THREAT-MODEL.md)).
2. Four `cargo-fuzz` targets covering transaction/block deserialization, PQScript VM, P2P framing, and Bech32m address decoding.
3. Reproducible GitHub Actions CI across Linux (`fmt`, `clippy -D warnings`, release tests, WASM), Windows (`gnullvm`), and `rosetta-cli` conformance.
4. Remaining pre-mainnet milestone: independent third-party cryptographic and consensus security audit.
