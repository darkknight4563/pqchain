# PQChain Protocol v4 — Threat Model & Security Architecture

**Version:** Protocol v4 (Testnet — Pre-Audit Freeze)
**Date:** 2026-12-05
**Repository:** `pqchain` (Pure Safe Rust, zero `unsafe` in core node, zero C dependencies)

---

## 1. System Overview & Assets

PQChain is a crypto-agile, post-quantum UTXO Proof-of-Work Layer-1 blockchain designed to remain secure against both classical adversaries and Cryptographically Relevant Quantum Computers (CRQCs).

### Protected Assets
1. **Ledger Integrity & Monetary Supply:** Hard cap of 21,000,000 PQC (`2,100,000,000,000,000` quanta), exact halving schedule, optional capped protocol treasury (≤ 2,500 bps with consensus sunset), and double-spend prevention.
2. **UTXO Ownership & Signing Keys:** User ML-DSA-65 / SLH-DSA-128f / SLH-DSA-128s secret keys, BIP-39 recovery mnemonics, and PQScript (P2PQSH) contract funds.
3. **Node Identity & P2P Transport Confidentiality:** Persistent ML-DSA-65 node identity keys (`node_identity.json`) and forward-secret ML-KEM-768 + ChaCha20-Poly1305 peer channels.
4. **Node Operator Availability & Host Isolation:** Resistance to memory/CPU/bandwidth DoS, unauthorized RPC control, and outbound SSRF against internal/cloud metadata services.
5. **Exchange Accounting Integrity:** Exact Rosetta / Mesh v1.4.13 balance reconciliation and authenticated, reorg-safe webhook notifications.

---

## 2. Trust Boundaries

```
+-------------------------------------------------------------------+
|  UNTRUSTED EXTERNAL NETWORK                                       |
|  - Remote P2P peers (arbitrary TCP frames, forks, spam txs)       |
|  - Public RPC callers (launch site, WASM browser wallet, Rosetta) |
|  - External webhook target URLs (potential SSRF / DNS rebinding)  |
+-------------------+---------------------------+-------------------+
                    |                           |
         ML-KEM-768 + ML-DSA-65          HTTP RPC / Rosetta
         Transcript Auth + AEAD          (Public Read + Bearer Admin)
                    |                           |
+-------------------v---------------------------v-------------------+
|  PQCHAIN NODE PROCESS (`pqchain`, pure safe Rust)                 |
|  - Consensus & UTXO Engine (`chain.rs`, `types.rs`, `script.rs`)  |
|  - Embedded ACID KV Store (`chain.redb` via `redb`)               |
|  - Encrypted Node Identity (`node_identity.json`)                 |
|  - Webhook Dispatcher (`webhooks.rs` + DNS/IP SSRF guard)         |
+-------------------------------------------------------------------+
                    |
          Client-Side Air-Gap Boundary (Private keys NEVER cross)
                    |
+-------------------v-----------------------------------------------+
|  NON-CUSTODIAL BROWSER WASM WALLET / CLI / EXCHANGE HSM           |
|  - `pqchain_wallet.wasm` (BIP-39 + ML-DSA-65 + SLH-DSA + zeroize) |
|  - WebCrypto AES-256-GCM + PBKDF2-SHA256 localStorage vault       |
|  - CLI Argon2id + ChaCha20-Poly1305 encrypted wallet files        |
+-------------------------------------------------------------------+
```

---

## 3. Domain-Separation Registry

Every hash and signature primitive uses a unique, versioned domain-separation string to prevent cross-protocol, cross-version, and cross-purpose replay attacks:

| Purpose | Primitive | Domain / Context String | Location |
|---|---|---|---|
| Address commitment (`pq1...`) | SHA3-256 | `PQCHAIN_ADDR_V2` | `src/crypto.rs`, `wasm-wallet/src/lib.rs` |
| P2PQSH script commitment (`0x04`) | SHA3-256 | `PQCHAIN_SCRIPT_V3` | `src/script.rs`, `wasm-wallet/src/lib.rs` |
| Transaction ID (`txid`) | SHA3-256 | `PQCHAIN_TXID_V2` | `src/types.rs` |
| Witness TXID (`wtxid`) | SHA3-256 | `PQCHAIN_WTXID_V2` | `src/types.rs` |
| Merkle leaf / internal node | SHA3-256 | `0x00` / `0x01` prefix | `src/types.rs`, `src/spv.rs` |
| Protocol v4 BIP-143/341 sighash | SHA3-256 | `PQCHAIN_TX_SIGHASH_V3` | `src/types.rs`, `wasm-wallet/src/lib.rs` |
| Protocol v4 TX signature context | FIPS 204/205 ctx | `pqchain-tx-sig-v3` | `src/crypto.rs`, `wasm-wallet/src/lib.rs` |
| Protocol v4 PoW header hash | BLAKE3-256 | `PQCHAIN_POW_HEADER_V4` | `src/types.rs` |
| P2P directional transport keys | SHA3-256 | `PQCHAIN_P2P_INIT_TO_RESP_V1` / `PQCHAIN_P2P_RESP_TO_INIT_V1` | `src/crypto.rs` |
| P2P node identifier | SHA3-256 | `PQCHAIN_NODE_ID_V1` | `src/crypto.rs` |
| P2P handshake transcript hash | SHA3-256 | `PQCHAIN_P2P_HANDSHAKE_V1` | `src/crypto.rs` |
| P2P handshake signature context | FIPS 204 ctx | `pqchain-p2p-handshake-v1` | `src/crypto.rs` |
| Node identity encryption KDF | SHA3-256 iter | `PQCHAIN_NODE_KEY_KDF_V1` | `src/crypto.rs` |
| BIP-39 → HD-PQ master/account | SHA3-256 | `PQCHAIN_HD_MASTER_V2` / `PQCHAIN_HD_ACCOUNT_V2` / `PQCHAIN_HD_DRBG_V1` | `wasm-wallet/src/lib.rs` |
| Webhook payload authentication | HMAC-SHA3-256 | `"{timestamp}.{raw_body}"` | `src/webhooks.rs` |

---

## 4. Threat Matrix & Implemented Mitigations

| # | Threat / Attack Vector | Severity | Mitigation Implemented | Verification Test |
|---|---|---|---|---|
| **T1** | **CRQC / Shor's algorithm** breaks ECDSA/RSA/ECDH | Critical | Zero classical public-key crypto: FIPS 204 ML-DSA-65, FIPS 205 SLH-DSA-128f/128s, FIPS 203 ML-KEM-768, SHA3-256, BLAKE3-256. Unspent pubkeys stay hidden behind 32 B SHA3-256 hashes (P2PQPKH). | `all_pq_schemes_sign_verify_and_tamper_rejection` |
| **T2** | **Cryptanalytic break of module lattices** (ML-DSA / ML-KEM) | High | Native crypto-agility: users hold or migrate funds directly into stateless hash-based SLH-DSA (`0x02`/`0x03`) or cross-family 2-of-3 PQScript multisigs (`0x04`). | `utxo_cross_scheme_lifecycle_and_downgrade_rejection`, `pqscript_cross_family_2_of_3_multisig` |
| **T3** | **Cross-scheme signature downgrade** (spending SLH-DSA UTXO with ML-DSA) | Critical | Address version byte commits to scheme (`PQCHAIN_ADDR_V2`); consensus enforces `input.scheme == utxo.output.scheme`; v3 sighash commits to both input and spent schemes. | `utxo_cross_scheme_lifecycle_and_downgrade_rejection`, `p2_5_bip143_sighash_v3_and_legacy_v2_signature_rejection` |
| **T4** | **Active MITM on P2P ML-KEM-768 KEX** | Critical | Immediately inside the AEAD tunnel, both peers exchange ML-DSA-65 identity keys and sign `PQCHAIN_P2P_HANDSHAKE_V1` over `(ek, ct, genesis_hash, PROTOCOL_VERSION, initiator_id, responder_id)` with role tags; optional `--pin-peer`. | `p0_1_authenticated_p2p_handshake_mitm_bad_sig_and_pinning` |
| **T5** | **Harvest-Now-Decrypt-Later (HNDL)** on P2P traffic | High | Ephemeral per-session ML-KEM-768 keypairs (forward secrecy) + directional ChaCha20-Poly1305 AEAD keys + monotonic 64-bit nonces. | `ml_kem_768_p2p_transport_encryption` |
| **T6** | **Unauthorized remote RPC / hot-wallet theft / CORS CSRF** | Critical | Mutating routes (`/api/mine`, `/api/prune`, `/api/peers/connect`, `/api/faucet`, `POST/DELETE /api/webhooks*`) fail closed (`401`) without constant-time `Authorization: Bearer`; hot-wallet routes (`/api/wallets*`, `/api/contracts*`) disabled by default (`--enable-dev-wallet`); CORS strictly scoped to public read/broadcast routes. | `p0_2_rpc_lockdown_bearer_auth_dev_wallet_and_cors` |
| **T7** | **Mempool / Block / P2P DoS & Memory Exhaustion** | High | `MAX_TX_RAW_BYTES` (128 KiB), `MAX_BLOCK_WEIGHT` (4M WU, 4× base / 1× witness), `MIN_RELAY_FEE_QUANTA_PER_KW` (1,000), `DEFAULT_MAX_MEMPOOL_BYTES` (8 MiB) with lowest-feerate eviction, `MAX_FRAME_BYTES` (8 MiB), headers-first IBD (`MAX_HEADERS_PER_MSG = 500`, `MAX_BLOCKS_PER_BATCH = 32`), per-peer sliding-window rate limits, misbehavior scoring ≥ 100 → temporary IP ban. | `p0_3_dos_limits_weight_feerate_mempool_eviction_and_peer_ban`, `p3_3_headers_first_ibd_and_block_locator_delta_sync` |
| **T8** | **Webhook SSRF & DNS Rebinding** (e.g. cloud metadata `169.254.169.254`) | High | DNS resolution + IP blocklist (loopback, RFC1918, link-local, ULA, CGNAT, unspecified, reserved, IPv4-mapped IPv6) enforced at **both** registration and delivery time; HTTP redirects disabled (`Policy::none()`). | `p0_4_webhook_ssrf_protection` |
| **T9** | **Malicious full node lying about spent UTXO value to offline/WASM signer** | High | Protocol v4 BIP-143/341-style sighash (`PQCHAIN_TX_SIGHASH_V3` + `pqchain-tx-sig-v3`) commits to every spent UTXO's `amount`, `scheme`, and `recipient_hash`; legacy v2 signatures are rejected. | `p2_5_bip143_sighash_v3_and_legacy_v2_signature_rejection` |
| **T10** | **Timestamp manipulation & selfish mining difficulty gaming** | High | Strict 11-block Median-Time-Past (`timestamp > MTP`) lower bound + `+2h` wall-clock future drift cap + smooth 256-bit compact target (`nBits`) with ×4/÷4 timespan clamp + exact `U256` cumulative work `floor(2^256 / (target+1))`. | `p2_2_median_time_past_and_future_drift_bounds`, `p2_3_compact_target_nbits_retarget_and_u256_cumulative_work` |
| **T11** | **Unconfirmed coinbase spending across reorgs** | Medium | `COINBASE_MATURITY = 100` confirmations enforced in both mempool and consensus. | `p2_1_coinbase_maturity_100_blocks_enforcement` |
| **T12** | **PQScript witness malleability & verification CPU DoS** | High | Strict clean-stack (`stack == [[0x01]]`), minimal unsigned integer encoding (no trailing `0x00`), `MINIMALIF` booleans (`[]` or `[0x01]`), `MAX_STACK_ITEM_BYTES = 20_000`, explicit opcode cost accounting (`MAX_SCRIPT_COST = 10_000`). | `p4_3_pqscript_clean_stack_minimal_encoding_and_opcode_costs` |
| **T13** | **Private key exposure on disk / in WASM memory** | High | CLI wallets encrypted at rest with Argon2id v19 + ChaCha20-Poly1305; node identity encrypted at rest; `zeroize` on secret keys/seeds in Rust and WASM (`pq_wipe_result()`); browser vault uses WebCrypto AES-256-GCM + PBKDF2-SHA256 (250k rounds). | `p4_1_encrypted_cli_wallet_argon2id_and_wrong_password_rejection` |
| **T14** | **Pruned history forged by untrusted peers** | High | Untrusted peers are strictly validated with `allow_pruned = false`; pruned witnesses are accepted only from locally persisted storage. | `witness_pruning_storage_savings_persistence_and_untrusted_rejection` |
| **T15** | **Missed or duplicated exchange deposit finality across reorgs** | High | Persisted `webhook_finality.json` deduplicates `(sub_id, txid) → canonical_block_hash` and sweeps newly confirmed blocks after `chain.reorg`. | `p3_4_webhook_reorg_finality_no_missed_or_duplicated_events` |

---

## 5. Residual Risks, Non-Goals & Independent Auditor Focus Areas

1. **Unaudited Cryptography & Consensus:** PQChain is testnet software. Before mainnet launch, an independent security audit should specifically review:
   - `fips203`/`fips204`/`fips205` integration and constant-time properties (`src/crypto.rs`, `wasm-wallet/src/lib.rs`).
   - `U256` compact target arithmetic, boundary rounding, and ×4/÷4 retarget edge cases (`src/types.rs`, `src/chain.rs`).
   - P2P handshake state machine, timeout handling, and eclipse-resistance / peer diversity (`src/p2p.rs`, `src/node.rs`).
   - `PQScript` VM opcode edge cases and fuzzing coverage (`src/script.rs`, `fuzz/`).
2. **JavaScript String Retention in Browser:** While WASM linear memory buffers and input arrays are explicitly zeroized via `zeroize` / `fill(0)` / `pq_wipe_result()`, JavaScript strings are immutable and garbage-collected by the browser engine. High-value mainnet custody should use a hardware/air-gapped offline signer via Rosetta Construction API.
3. **51% PoW Majority & Eclipse Attacks:** Like all PoW chains, consensus finality is probabilistic and relies on honest majority hashpower and diverse peer connectivity (mitigated operationally via multi-region seed nodes and `--pin-peer`).
4. **Long-Horizon Fuzzing:** The four `cargo-fuzz` harnesses in `fuzz/` should be executed continuously on Linux CI/dedicated fuzzing workers (10+ minutes per target) with a committed regression corpus prior to mainnet freeze.
