# PQChain — Technical Status & Next-Steps Handoff

**Date:** 2026-12-05 · **Repo:** `C:\Users\emadi\Downloads\Mithra\pqchain` · **Protocol:** v4 (testnet, unaudited)
**Audience:** an AI coding agent (Antigravity) taking over implementation. Read this file top to bottom before changing code.

---

## 1. Ground rules for the agent

1. **Pure safe Rust, no C.** No `unsafe`, no crates that compile C (`blake3` stays on `features = ["pure"]`). The Windows build is pinned via `rust-toolchain.toml` + `.cargo/config.toml` to `stable-x86_64-pc-windows-gnullvm` + `rust-lld`; Docker builds exclude those via `.dockerignore`. Do not change that.
2. **Every consensus-rule change bumps the protocol version and regenerates genesis.** We are pre-mainnet, so resetting the testnet chain is acceptable; silently changing rules on an existing chain is not.
3. **Keep the test suite green and add a test per feature.** Current: 31/31 integration tests in `tests/pqchain_tests.rs`. New consensus rules need both an "accepts valid" and a "rejects invalid" test.
4. **Keep domain-separation strings unique and versioned** (`pqchain-tx-sig-v2`, `PQCHAIN_ADDR_V2`, `PQCHAIN_SCRIPT_V3`, `PQCHAIN_POW_HEADER_V2`). A new signing/hashing purpose gets a new string.
5. **Do not break the launch-site element-ID contract.** `site/index.html` is driven by JS that looks up elements by ID (`liveHeight`, `liveTip`, `liveSupply`, `liveUtxos`, `livePeers`, `liveDiff`, `livePruned`, `livePrunedSub`, `liveTxCount`, `liveDiffBits`, `rpcBaseInput`, `nodeConnLabel`, `scenarioTable`, `benchTableBody`, `emissionSvg`, …). If `/api/status` field names change, update `pollLiveNode()` in the same commit.
6. **Public numbers must stay true.** The website and the X account (@0Ariobarza32466, display name PQChain) quote the figures in §3. If a change alters any of them (sizes, timings, pruning ratio, test count), update `site/index.html`, `site/whitepaper.html` and `docs/*.md` together.
7. **Embedded assets need a rebuild.** `src/api.rs` serves `web/index.html`, `site/*.html` and the wallet WASM through `include_str!`/`include_bytes!`. After editing them: stop running nodes (`Get-Process pqchain | Stop-Process -Force`), then `cargo build --release`.

---

## 2. Repository map (≈10.4k lines)

| Path | Lines | Responsibility |
|---|---:|---|
| `src/chain.rs` | 1,051 | Chain state, block/tx validation, UTXO set, difficulty retarget, cumulative-work fork choice (`try_replace_chain`), emission + treasury (`TreasuryConfig`, cap 2,500 bps), mempool |
| `src/rosetta.rs` | 1,235 | Coinbase Mesh / Rosetta v1.4.13 Data + Construction + Indexer API (19 endpoints) |
| `src/api.rs` | 875 | Axum HTTP RPC + embedded explorer, launch site, whitepaper, WASM wallet |
| `src/main.rs` | 698 | CLI (`node`, `init-network`, `wallet`, `balance`, `send`, `mine`, `status`, `spv-proof`, `prune`, `contract`, `bench`) |
| `src/crypto.rs` | 659 | ML-DSA-65, SLH-DSA-128f/128s, ML-KEM-768, SHA3/BLAKE3 hashing, Bech32m addresses, benchmarks |
| `src/webhooks.rs` | 565 | HMAC-SHA3-256 signed webhooks, retry, delivery log (`webhooks.json`) |
| `src/script.rs` | 539 | PQScript VM (P2PQSH, version byte `0x04`) + templates |
| `src/types.rs` | 521 | Core types: tx, inputs/outputs, block, header, `Hash256`, txid/wtxid, sighash |
| `src/p2p.rs` | 342 | Tokio TCP, ML-KEM-768 + ChaCha20-Poly1305 framing, `Hello`/`GetChain`/`Chain`/`NewBlock`/`NewTx` |
| `src/wallet.rs` | 335 | CLI wallet (plaintext JSON on disk — see gaps) |
| `src/node.rs` | 281 | Node runtime, JSON persistence (`chain.json`), background miner with cancel flag |
| `src/spv.rs` | 162 | SPV proof generation / verification |
| `wasm-wallet/src/lib.rs` | 789 | `wasm32-unknown-unknown` non-custodial wallet (no wasm-bindgen) |
| `tests/pqchain_tests.rs` | 1,530 | 13 integration tests |
| `site/` | — | Launch site (`index.html`), wallet page, whitepaper, wallet WASM; also deployed to Cloudflare Workers |
| `web/index.html` | — | Block explorer + PQScript workbench |
| `worker/index.js`, `wrangler.jsonc` | — | Cloudflare Worker serving `site/` at `pqchain.aemasi10.workers.dev` |
| `deploy/` | — | VPS docker-compose + Caddy auto-HTTPS + `setup-vps.sh` |
| `scripts/start-testnet.ps1` | 93 | Builds release and launches a 3-node local mesh (HTTP 8081–8083, P2P 19001–19003) |
| `docs/` | — | `WHITEPAPER.md`, `TOKENOMICS.md`, `EXCHANGE-INTEGRATION.md`, `CLOUD-VPS-DEPLOY.md` |

Key dependencies: `fips203/204/205 0.4`, `sha3 0.10`, `blake3 1.5 (pure)`, `chacha20poly1305 0.10`, `zeroize 1.8`, `tokio 1.44`, `axum 0.8`, `bech32 0.11`, `serde_json`, `clap 4.5`, `reqwest 0.12`.

---

## 3. What is implemented and working

### 3.1 Cryptography (`src/crypto.rs`)
| Version byte | Scheme | Standard | Public key | Signature | Measured (1 thread, release) |
|---|---|---|---:|---:|---|
| `0x01` | ML-DSA-65 | FIPS 204 (lattice) | 1,952 B | 3,309 B | keygen 0.343 ms · sign 0.759 ms · verify 0.122 ms |
| `0x02` | SLH-DSA-SHAKE-128f | FIPS 205 (hash) | 32 B | 17,088 B | keygen 2.84 ms · sign 67.1 ms · verify 4.14 ms |
| `0x03` | SLH-DSA-SHAKE-128s | FIPS 205 (hash) | 32 B | 7,856 B | keygen 185.6 ms · sign 1,482 ms · verify 1.19 ms |
| `0x04` | PQScript (P2PQSH) | — | 32 B script hash | witness | — |

- Secret keys zeroized on drop. Signing context `pqchain-tx-sig-v2`.
- **Addresses:** Bech32m `pq1…`, 33-byte payload `[version || SHA3-256("PQCHAIN_ADDR_V2" || version || pk)]`, or `SHA3-256("PQCHAIN_SCRIPT_V3" || canonical_script_json)` for `0x04`. Canonical round-trip enforced on decode.
- **P2P KEX:** ephemeral ML-KEM-768 (FIPS 203; 1,184 B encaps key, 1,088 B ciphertext, 0.151 ms full exchange), SHA3-256-derived directional ChaCha20-Poly1305 keys, monotonic 64-bit nonces.
- **Hashing:** domain-separated SHA3-256 for addresses, sighash, txid, wtxid, Merkle (`0x00` leaf / `0x01` node). BLAKE3-256 PoW (`PQCHAIN_POW_HEADER_V2`), ~5.61 MH/s single thread.

### 3.2 Ledger & consensus (`src/types.rs`, `src/chain.rs`)
- UTXO model with a SegWit-style split: `txid` (no witness, committed in `header.merkle_root`) and `wtxid` (with witness, committed in `header.witness_root`).
- `sighash` commits to version, all `(prev_out, input.scheme)`, all `(amount, scheme, recipient_hash)` outputs, `lock_time`, `input_index`. **Does not commit to spent amounts** (see P4).
- Downgrade protection: consensus enforces `input.scheme == utxo.output.scheme`.
- PoW: `leading_zero_bits(BLAKE3(header)) >= difficulty_bits`; window retarget clamped ±1 bit within `[8, 64]`; fork choice by cumulative work `Σ 2^difficulty_bits`.
- Emission: configurable `ChainConfig` (`network_name`, `initial_block_reward` = 50 PQC, `halving_interval` = 210,000 → 21M cap). Optional `TreasuryConfig { address, share_bps ≤ 2,500, sunset_height }` committed into the genesis memo/hash; treasury comes from subsidy only; 100% of fees to the miner. (Site describes a 10% treasury during epochs 0–1; confirm the genesis config matches before mainnet.)
- Block timestamps: must not precede the previous block. **No MTP and no future-drift limit yet.**

### 3.3 Pruning & SPV (`src/chain.rs`, `src/spv.rs`)
- `prune_witnesses(keep_recent_blocks)` strips `public_key`, `signature`, `redeem_script`, `script_witness` from deep blocks and caches `pruned_wtxid`. 85–97% disk reduction measured in tests.
- Untrusted peer chains with pruned witnesses are rejected (`allow_pruned = false`); only locally validated disk reloads may contain pruned history.
- SPV proof = header + txid + Merkle path; ~226–292 B; verifies BLAKE3 PoW + SHA3 inclusion, including on pruned blocks.

### 3.4 PQScript VM (`src/script.rs`)
Deterministic, non-Turing-complete; limits 128 stack items, 256 opcodes, 64 KiB script. Opcodes: `PushBytes`, `PushInt`, `True/False`, `Dup/Drop/Swap`, `Equal/EqualVerify/Verify`, `Sha3_256`, `CheckLockTimeVerify`, `CheckPqSig/Verify`, `CheckPqMultiSig` (cross-family M-of-N, distinct signer indices), `If/Else/EndIf`. Templates: cross-family multisig, CLTV vault, SHA3-256 HTLC.

### 3.5 Networking & node (`src/p2p.rs`, `src/node.rs`)
Tokio TCP; 32 MiB max frame; `Hello` carries the genesis hash (a mismatch disconnects the peer); full-chain `GetChain`/`Chain` sync; `NewBlock`/`NewTx` gossip; atomic JSON persistence of the whole chain to `chain.json`; optional background miner cancelled on tip change. Defaults bind to `127.0.0.1` (HTTP 8081, P2P 19001).

### 3.6 APIs & clients
- **HTTP RPC** (`src/api.rs`, CORS permissive): `/api/status`, `/api/blocks`, `/api/blocks/{id}`, `/api/mempool`, `/api/tx`, `/api/tx/{txid}`, `/api/address/{addr}`, `/api/mine`, `/api/peers`, `/api/peers/connect`, `/api/wallets`, `/api/wallets/new`, `/api/wallets/send`, `/api/spv/proof/{txid}`, `/api/spv/verify`, `/api/prune`, `/api/contracts/{multisig,timelock,htlc,spend}`, `/api/webhooks*`, `/api/bench`. **No authentication on any route.**
- **Rosetta / Mesh v1.4.13** (`src/rosetta.rs`): Data + Construction (offline HSM-style signing for ML-DSA-65 and SLH-DSA) + `/search/transactions`, `/call`. Account/tx lookups currently scan blocks (O(N)).
- **Webhooks** (`src/webhooks.rs`): `tx.mempool`, `tx.confirmed`, `tx.finalized`, `chain.reorg`, `webhook.test`; HMAC-SHA3-256 signed; 3× exponential retry; 200-entry audit log.
- **WASM wallet** (`wasm-wallet/`): 292 KB, `crypto.getRandomValues`, random keygen, standard BIP-39 2048-word English mnemonics + SHA-256 checksum (`m/pq-bip39/{scheme}/{index}`, PBKDF2-SHA512 + `PQCHAIN_HD_MASTER_V2` + `Sha3CounterRng`, zeroized buffers), client-side Protocol v4 signing of P2PQPKH and P2PQSH (HTLC/timelock/multisig) spends, offline sighash sign/verify, WebCrypto AES-256-GCM + PBKDF2-SHA256 vault.

### 3.7 Tests (`tests/pqchain_tests.rs`, 31/31 passing in release)
`all_pq_schemes_sign_verify_and_tamper_rejection` · `ml_kem_768_p2p_transport_encryption` · `utxo_cross_scheme_lifecycle_and_downgrade_rejection` · `longest_chain_reorg_replaces_shorter_fork` · `multi_node_ml_kem_p2p_sync_and_cross_scheme_tx_propagation` · `spv_merkle_proof_generation_verification_and_tamper_rejection` · `witness_pruning_storage_savings_persistence_and_untrusted_rejection` · `pqscript_cross_family_2_of_3_multisig` · `pqscript_timelock_cltv_enforcement` · `pqscript_sha3_htlc_claim_and_timeout_refund` · `rosetta_data_and_offline_construction_flow` · `configurable_emission_halving_and_treasury_sunset_enforcement` · `exchange_webhooks_and_rosetta_search_e2e` · `p0_1_authenticated_p2p_handshake_mitm_bad_sig_and_pinning` · `p0_2_rpc_lockdown_bearer_auth_dev_wallet_and_cors` · `p0_3_dos_limits_weight_feerate_mempool_eviction_and_peer_ban` · `p0_4_webhook_ssrf_protection` · `p1_1_peer_discovery_gossip_and_seed_config` · `p1_2_rate_limited_faucet_drip_confirmation_and_abuse_limits` · `p2_1_coinbase_maturity_100_blocks_enforcement` · `p2_2_median_time_past_and_future_drift_bounds` · `p2_3_compact_target_nbits_retarget_and_u256_cumulative_work` · `p2_5_bip143_sighash_v3_and_legacy_v2_signature_rejection` · `p3_1_redb_kv_storage_restart_and_legacy_json_migration` · `p3_2_rosetta_indexed_queries_and_historical_balance_lookup` · `p3_3_headers_first_ibd_and_block_locator_delta_sync` · `p3_4_webhook_reorg_finality_no_missed_or_duplicated_events` · `p4_1_encrypted_cli_wallet_argon2id_and_wrong_password_rejection` · `p4_3_pqscript_clean_stack_minimal_encoding_and_opcode_costs` · `p4_4_fuzz_harnesses_smoke_corpus` · `p5_rosetta_v1_4_13_conformance_and_balance_reconciliation`.
Plus a manual E2E: WASM wallet fetched over HTTP → 24-word recovery → client-side signing → broadcast to `/api/tx` → on-chain confirmation.

---

## 4. Changes made on 2026-12-04 (not code-reviewed by a second party)

1. **Launch site redesign** — `site/index.html` rewritten (dark, large-type, gradient-ribbon canvas design; live stats; on-chain activity feed reading `/api/blocks?limit=8` and `/api/mempool`; all 4 interactive demos preserved). Previous version kept at `site/index.classic.html` (excluded from Cloudflare via `site/.assetsignore`). API-derived strings are HTML-escaped (`esc()`), since coinbase memos are miner-controlled.
2. **Logo fix** — the SVG gradient now uses `gradientUnits="userSpaceOnUse"` (a horizontal stroke has a zero-height bounding box, so it rendered invisible before).
3. **Cloudflare redirect-loop fix** — `wrangler.jsonc` `assets.html_handling = "none"`; the Worker's `ROUTE_MAP` is now the single source of truth for `/`, `/launch`, `/wallet`, `/whitepaper`. Needs `npx wrangler deploy` to take effect.
4. **Brand assets** — `brand/pqchain-x-avatar.png`, `brand/pqchain-x-banner.png`, `brand/mark.svg`, `brand/posts/0–6-*.png` (launch-thread images).
5. **Public launch** — X account rebranded to PQChain; a 7-post technical launch thread is pinned. The thread and site say "**testnet live**". Today that testnet is the local 3-node mesh only, so **public seed nodes are the most urgent visible gap** (§5, P1).

---

## 5. Verified gaps and prioritized next steps

Gap status below was checked by searching the source on 2026-12-04: none of these exist yet. Work top-down; each item lists files to touch and acceptance criteria.

### P0 — Security prerequisites before any node is exposed to the internet *(COMPLETED 2026-12-05 — 17/17 tests green)*
| # | Task | Files | Status & Verification |
|---|---|---|---|
| P0.1 | **Authenticated P2P handshake.** Persistent ML-DSA-65 node identity key (`node_identity.json`, encrypted at rest via ChaCha20-Poly1305 + SHA3-256 KDF). After ML-KEM-768 KEX, both peers sign the full transcript hash (`PQCHAIN_P2P_HANDSHAKE_V1` binding `ek`, `ct`, genesis hash, protocol version, and both node IDs) with `pqchain-p2p-handshake-v1`. Supports `--pin-peer <addr>=<node_id>`. | `p2p.rs`, `crypto.rs`, `node.rs`, `api.rs`, `main.rs` | **Done.** Verified by `p0_1_authenticated_p2p_handshake_mitm_bad_sig_and_pinning` (MITM `ek` swap closed, bad ML-DSA-65 sig rejected, pinned ID enforced, `node_id` + `identity_public_key_hex` in `/api/status` & `/api/peers`). |
| P0.2 | **Lock down RPC.** Constant-time `Authorization: Bearer` admin auth (`--admin-token` / `PQCHAIN_ADMIN_TOKEN`) for `/api/mine`, `/api/prune`, `/api/peers/connect`, `/api/webhooks*` writes; `--enable-dev-wallet` flag (off by default) gating `/api/wallets*` and `/api/contracts*`; CORS restricted to public read/broadcast/Rosetta routes only. | `api.rs`, `main.rs`, `node.rs`, `scripts/start-testnet.ps1`, `deploy/` | **Done.** Verified by `p0_2_rpc_lockdown_bearer_auth_dev_wallet_and_cors` (401 without token, 403 on hot wallets when flag off, 200 on public read & launch-site routes, no CORS on admin routes). |
| P0.3 | **DoS limits.** `MAX_TX_RAW_BYTES` (128 KiB), `MAX_BLOCK_WEIGHT` (4M WU, 4× base / 1× witness), `MIN_RELAY_FEE_QUANTA_PER_KW` (1,000 quanta/kWU), `DEFAULT_MAX_MEMPOOL_BYTES` (8 MiB) with lowest-feerate eviction & highest-feerate mining selection, per-peer sliding-window rate limits, misbehavior scoring (≥ 100 → temporary IP ban). Reduce `MAX_FRAME_BYTES` once P3.3 delta sync lands. | `chain.rs`, `p2p.rs`, `types.rs`, `node.rs` | **Done.** Verified by `p0_3_dos_limits_weight_feerate_mempool_eviction_and_peer_ban` (oversized/underpriced rejected in mempool & consensus, lowest-feerate eviction, overweight block rejected, flooding peer banned & dropped). |
| P0.4 | **Webhook SSRF protection.** Reject loopback, RFC1918 private, link-local, metadata (`169.254.169.254`), ULA, CGNAT, unspecified, IPv4-mapped IPv6, and redirects via DNS resolution check on both registration and delivery unless `--allow-private-webhooks`. | `webhooks.rs`, `node.rs`, `main.rs` | **Done.** Verified by `p0_4_webhook_ssrf_protection`. |

### P1 — Public testnet *(CODE COMPLETED 2026-12-05 — ready to deploy to VPS)*
| # | Task | Files | Status & Verification |
|---|---|---|---|
| P1.1 | `GetPeers`/`Peers` gossip + bounded persisted address book (`peers.json`, cap 512) + `ChainConfig.seed_nodes` + `--advertise-p2p` + VPS compose updates. | `deploy/`, `config/`, `p2p.rs`, `node.rs`, `chain.rs`, `main.rs` | **Done.** Verified by `p1_1_peer_discovery_gossip_and_seed_config` (fresh node connects via `seed_nodes`, discovers peers via gossip, dials & syncs). |
| P1.2 | Rate-limited testnet faucet (`src/faucet.rs`: per-address cooldown, per-IP sliding window, 24h global cap) behind admin auth at `POST /api/faucet` + public `GET /api/faucet/status`. | `src/faucet.rs`, `api.rs`, `node.rs`, `main.rs` | **Done.** Verified by `p1_2_rate_limited_faucet_drip_confirmation_and_abuse_limits`. |
| P1.3 | Launch-site auto-discovery via Worker `/config.json` + read-only public RPC proxy when `PUBLIC_SEED_RPC` env var is configured on Cloudflare Workers. | `site/index.html`, `worker/index.js` | **Done.** Set `PUBLIC_SEED_RPC` once a VPS seed node is live and run `npx wrangler deploy`. |
| P1.4 | GitHub Actions CI running `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --release`, and WASM build on Linux + Windows-gnullvm. | `.github/workflows/ci.yml`, `README.md` | **Done.** CI workflow and README badge added. |

### P2 — Consensus hardening (Protocol v4 combined bump + new genesis) *(COMPLETED 2026-12-05 — 23/23 tests green)*
| # | Task | Status & Verification |
|---|---|---|
| P2.1 | **Coinbase maturity** = 100 blocks (`COINBASE_MATURITY`). | **Done.** Verified by `p2_1_coinbase_maturity_100_blocks_enforcement` (rejected at depth 99 in mempool & consensus; accepted at depth 100). |
| P2.2 | **Median-Time-Past** (11 blocks) strict lower bound + max future drift (+2 h). | **Done.** Verified by `p2_2_median_time_past_and_future_drift_bounds`. |
| P2.3 | **256-bit compact target (`nBits`)** + ×4 / ÷4 clamped retarget + `U256` cumulative work `floor(2^256 / (target+1))` (`PQCHAIN_POW_HEADER_V4`). | **Done.** Verified by `p2_3_compact_target_nbits_retarget_and_u256_cumulative_work`. |
| P2.4 | **Weight-based fees & block weight limit** (`MAX_BLOCK_WEIGHT = 4,000,000` WU) enforced in consensus. | **Done.** Verified by `p0_3_dos_limits_weight_feerate_mempool_eviction_and_peer_ban`. |
| P2.5 | **BIP-143/341-style sighash** (`PQCHAIN_TX_SIGHASH_V3` + `pqchain-tx-sig-v3`) committing to spent amounts, schemes, and locking hashes; Rosetta + WASM wallet rebuilt to match. | **Done.** Verified by `p2_5_bip143_sighash_v3_and_legacy_v2_signature_rejection` + Rosetta E2E + rebuilt `site/pqchain_wallet.wasm` (196.7 KB). |

### P3 — Storage & sync scalability *(COMPLETED 2026-12-05 — 30/30 tests green)*
| # | Task | Status & Verification |
|---|---|---|
| P3.1 | Embedded pure-Rust ACID KV store (`redb` v2.6.4, `src/storage.rs`) with tables for blocks by hash, height→hash, UTXOs, txid→(h,idx), address→outpoints, address→txs, address→deltas, and all outputs; automatic migration from legacy `chain.json`. | **Done.** Verified by `p3_1_redb_kv_storage_restart_and_legacy_json_migration`. |
| P3.2 | O(log N) Rosetta & webhook indices + `/rosetta/account/balance` historical-height lookup (`historical_balance_lookup: true`). | **Done.** Verified by `p3_2_rosetta_indexed_queries_and_historical_balance_lookup`. |
| P3.3 | Headers-first IBD (`GetHeaders`/`Headers`, max 500) + block-locator delta sync (`GetBlocksByHash`/`Blocks`, max 32); `MAX_FRAME_BYTES` reduced to 8 MiB. | **Done.** Verified by `p3_3_headers_first_ibd_and_block_locator_delta_sync`. |
| P3.4 | Reorg-safe webhook finality persistence (`webhook_finality.json`) emitting `chain.reorg`, re-confirmations, and deduplicated `tx.finalized`. | **Done.** Verified by `p3_4_webhook_reorg_finality_no_missed_or_duplicated_events`. |

### P4 — Wallet & script hygiene *(COMPLETED 2026-12-05 — 30/30 tests green)*
| # | Task | Status & Verification |
|---|---|---|
| P4.1 | Encrypted CLI wallet files at rest (Argon2id v19 + ChaCha20-Poly1305; zero plaintext secret keys in wallet JSON; `--password` / `PQCHAIN_WALLET_PASSWORD`). | **Done.** Verified by `p4_1_encrypted_cli_wallet_argon2id_and_wrong_password_rejection`. |
| P4.2 | WASM wallet: standard BIP-39 2048-word English wordlist + SHA-256 checksum (`pq_generate_mnemonic`, `pq_validate_mnemonic`, `PQCHAIN_HD_MASTER_V2`); `zeroize` on WASM secret buffers + `pq_wipe_result()` + JS buffer clearing. | **Done.** Rebuilt `site/pqchain_wallet.wasm` (292 KB); breaking change from legacy 256-word testnet phrase documented in `wasm-wallet/src/lib.rs`. |
| P4.3 | PQScript hardening: strict clean-stack rule (`stack == [[0x01]]`), minimal integer & `MINIMALIF` boolean encoding, `MAX_STACK_ITEM_BYTES`, explicit per-opcode computational cost budget (`MAX_SCRIPT_COST = 10,000`). | **Done.** Verified by `p4_3_pqscript_clean_stack_minimal_encoding_and_opcode_costs`. |
| P4.4 | `cargo-fuzz` targets under `fuzz/` (tx/block deser, PQScript VM, P2P frames/nBits, Bech32m decode) + smoke corpus test. | **Done.** Verified by `p4_4_fuzz_harnesses_smoke_corpus`. |
| P4.5 | Client-side PQScript spends (`pq_build_htlc_script`, `pq_build_and_sign_script_tx` for HTLC/timelock/multisig) + browser HTLC UI in `site/wallet.html`. | **Done.** Compiled into `site/pqchain_wallet.wasm` and wired in `site/wallet.html`. |

### P5 — Audit readiness *(COMPLETED 2026-12-05 — Protocol v4 frozen, 31/31 tests green)*
- `docs/THREAT-MODEL.md`: full adversary taxonomy, trust boundaries, domain-separation registry, mitigated threat matrix (T1–T15), and auditor focus areas.
- `docs/CONSENSUS-SPEC.md`: normative Protocol v4 rule freeze (`C-01`–`C-17`) with 1:1 implementation and test traceability matrix.
- `rosetta/rosetta-cli-config.json` + `rosetta-conformance` CI job + `p5_rosetta_v1_4_13_conformance_and_balance_reconciliation` (0-quanta balance & coin reconciliation across every block height).
- **Next external milestone:** engage an independent security auditor (cryptography + consensus + P2P) and deploy 2–3 public VPS seed nodes.

---

## 6. Suggested first session for the agent

1. `cargo test --release` → confirm 13/13 on the current tree.
2. Implement **P0.1 (authenticated handshake)** with tests; keep v3 consensus untouched (P2P-only change).
3. Implement **P0.2 (RPC lock-down)**; verify `site/index.html` and `web/index.html` still work against a node started with no token.
4. Open a short design note before starting P2 (the v4 bump), since it resets the testnet.

## 7. Commands

```powershell
# build & test (Windows, pinned toolchain)
cargo build --release
cargo test --release

# local 3-node testnet (stop old nodes first if the exe is locked)
Get-Process pqchain -ErrorAction SilentlyContinue | Stop-Process -Force
.\scripts\start-testnet.ps1      # http://127.0.0.1:8081/launch, :8082, :8083

# public static site (Cloudflare Workers)
npx wrangler deploy              # serves site/ via worker/index.js
```
