# PQChain Protocol v4 — Normative Consensus Specification

**Protocol Version:** `4` (`PROTOCOL_VERSION = 4`)
**Status:** Frozen for Testnet & Independent Audit
**Date:** 2026-12-05

This document specifies every consensus-critical rule of **PQChain Protocol v4** and maps each rule to its reference implementation and automated verification test in `tests/pqchain_tests.rs`.

---

## 1. Frozen Protocol Constants (`src/types.rs`, `src/chain.rs`, `src/script.rs`)

| Constant | Value | Meaning |
|---|---|---|
| `PROTOCOL_VERSION` | `4` | Consensus ruleset identifier |
| `COIN` | `100_000_000` | Quanta per 1 PQC (8 decimals) |
| `INITIAL_BLOCK_REWARD` | `50 * COIN` (`5_000_000_000`) | Epoch 0 block subsidy |
| `HALVING_INTERVAL` | `210_000` | Blocks per halving epoch (~21M PQC hard cap) |
| `MAX_TREASURY_BPS` | `2_500` | Hard cap on optional subsidy treasury split (25.00%) |
| `COINBASE_MATURITY` | `100` | Confirmations required before spending coinbase UTXOs |
| `MTP_WINDOW` | `11` | Blocks used for Median-Time-Past lower bound |
| `MAX_FUTURE_BLOCK_TIME_SECS` | `7_200` | Maximum timestamp lead ahead of node time (+2 hours) |
| `MIN_DIFFICULTY_BITS` / `MAX_DIFFICULTY_BITS` | `8` / `64` | PoW target floor and ceiling bounds |
| `MAX_TX_RAW_BYTES` | `131_072` (128 KiB) | Maximum serialized transaction byte size |
| `MAX_BLOCK_WEIGHT` | `4_000_000` WU | Maximum block weight (`4 * base + 1 * witness`) |
| `MIN_RELAY_FEE_QUANTA_PER_KW` | `1_000` | Minimum fee rate (quanta per 1,000 WU) |
| `MAX_STACK_ITEMS` | `128` | PQScript VM stack depth limit |
| `MAX_STACK_ITEM_BYTES` | `20_000` | PQScript VM maximum single stack/witness item size |
| `MAX_OPS_EXECUTED` | `256` | PQScript VM maximum opcodes per script |
| `MAX_SCRIPT_BYTES` | `65_536` (64 KiB) | PQScript maximum canonical JSON byte size |
| `MAX_SCRIPT_COST` | `10_000` | PQScript maximum execution cost units |

---

## 2. Cryptographic Primitives & Address Format (`src/crypto.rs`)

| Version Byte | `SignatureScheme` | Standard | PK (B) | Sig (B) | Verify Cost |
|---|---|---|---:|---:|---:|
| `0x01` | `MlDsa65` | NIST FIPS 204 | 1,952 | 3,309 | 100 |
| `0x02` | `SlhDsaShake128f` | NIST FIPS 205 | 32 | 17,088 | 1,500 |
| `0x03` | `SlhDsaShake128s` | NIST FIPS 205 | 32 | 7,856 | 500 |
| `0x04` | `PqScript` (P2PQSH) | PQChain VM | 32 (script hash) | witness stack | per-op |

- **P2PQPKH hash (`0x01`–`0x03`):** `SHA3-256("PQCHAIN_ADDR_V2" || version_byte || pk)`.
- **P2PQSH hash (`0x04`):** `SHA3-256("PQCHAIN_SCRIPT_V3" || canonical_script_json)`.
- **Address encoding:** Bech32m (`hrp = "pq"`), 33-byte payload `[version_byte || 32B hash]`, canonical lowercase round-trip required on decode.
- **Transaction signing context:** `PQ_SIG_CONTEXT = b"pqchain-tx-sig-v3"`.

---

## 3. Data Structures & Commitments (`src/types.rs`)

### 3.1 Block Header (128 bytes canonical preimage)
```
version (u32 LE) || height (u64 LE) || prev_hash (32B) || merkle_root (32B)
|| witness_root (32B) || timestamp (u64 LE) || compact_target (u32 LE) || nonce (u64 LE)
```
- **PoW hash:** `BLAKE3-256("PQCHAIN_POW_HEADER_V4" || header_bytes)`.
- **PoW validity:** `U256::from_be_bytes(pow_hash) <= U256::from_compact(compact_target)`.
- **Block work:** `floor(2^256 / (target + 1))` computed via `(!target / (target + 1)) + 1`.

### 3.2 SegWit-Style Transaction Split & Weight
- `txid = SHA3-256("PQCHAIN_TXID_V2" || version || inputs_without_witness || outputs || lock_time || coinbase_height || coinbase_memo)`.
- `wtxid = SHA3-256("PQCHAIN_WTXID_V2" || txid || all_witness_fields)`.
- `merkle_root`: binary SHA3-256 Merkle root of `txid`s (`0x00` leaf / `0x01` internal node; odd nodes duplicate).
- `witness_root`: binary SHA3-256 Merkle root of `wtxid`s.
- **Weight:** `tx.weight() = 4 * base_byte_size + witness_byte_size`; `block.weight() = 4 * 128 + Σ tx.weight()`.

### 3.3 BIP-143/341-Style Protocol v4 Sighash (`PQCHAIN_TX_SIGHASH_V3`)
For input `input_index` given resolved `spent_outputs[0..inputs.len()]`:
```
SHA3-256(
  "PQCHAIN_TX_SIGHASH_V3"
  || version (u32 LE)
  || inputs.len() (u32 LE)
  || for (inp, spent) in zip(inputs, spent_outputs):
       inp.prev_out.txid (32B) || inp.prev_out.vout (u32 LE) || inp.scheme (1B)
       || spent.amount (u64 LE) || spent.scheme (1B) || spent.recipient_hash (32B)
  || outputs.len() (u32 LE)
  || for out in outputs:
       out.amount (u64 LE) || out.scheme (1B) || out.recipient_hash (32B)
  || lock_time (u64 LE)
  || input_index (u32 LE)
)
```

---

## 4. Consensus Validation Rules & Test Traceability Matrix

| Rule ID | Consensus Rule | Implementation | Verification Test(s) |
|---|---|---|---|
| **C-01** | Genesis block deterministically binds `network_name`, `initial_block_reward`, `halving_interval`, `treasury` (if active), and non-default `coinbase_maturity` into `coinbase_memo` and genesis hash. | `chain::build_genesis_block_for_config` | `configurable_emission_halving_and_treasury_sunset_enforcement` |
| **C-02** | `block.header.height == prev.header.height + 1` and `block.header.prev_hash == prev.hash()`. | `chain::validate_block_against_chain_with_mode` | `longest_chain_reorg_replaces_shorter_fork` |
| **C-03** | **MTP-11 lower bound:** `block.header.timestamp > median_time_past(last 11 blocks)`. | `chain::median_time_past`, `chain.rs` | `p2_2_median_time_past_and_future_drift_bounds` |
| **C-04** | **Future drift upper bound:** `block.header.timestamp <= unix_timestamp_secs() + 7_200`. | `chain::validate_block_against_chain_with_mode` | `p2_2_median_time_past_and_future_drift_bounds` |
| **C-05** | **Compact target & PoW:** `header.compact_target == expected_compact_target_for_height(...)` (retarget clamped to `[target_secs/4, target_secs*4]` within `[MIN_DIFFICULTY_BITS, MAX_DIFFICULTY_BITS]`) AND `U256(pow_hash) <= target`. | `types::U256`, `chain::expected_compact_target_for_height` | `p2_3_compact_target_nbits_retarget_and_u256_cumulative_work`, `spv_merkle_proof_generation_verification_and_tamper_rejection` |
| **C-06** | **Fork choice:** Highest cumulative `U256` work `Σ floor(2^256 / (target + 1))` wins (`candidate_work > current_work`). | `chain::Blockchain::try_replace_chain` | `longest_chain_reorg_replaces_shorter_fork`, `p2_3_compact_target_nbits_retarget_and_u256_cumulative_work` |
| **C-07** | **Merkle & witness commitments:** `compute_merkle_root(txids) == header.merkle_root` and `compute_merkle_root(wtxids) == header.witness_root`. | `chain::validate_block_against_chain_with_mode` | `spv_merkle_proof_generation_verification_and_tamper_rejection`, `witness_pruning_storage_savings_persistence_and_untrusted_rejection` |
| **C-08** | **Block weight & tx size caps:** `block.weight() <= config.max_block_weight` (`4,000,000` WU) and every non-coinbase `tx.raw_byte_size() <= config.max_tx_bytes` (`128 KiB`). | `chain::validate_block_against_chain_with_mode`, `chain::Blockchain::add_to_mempool` | `p0_3_dos_limits_weight_feerate_mempool_eviction_and_peer_ban` |
| **C-09** | **Minimum weight-based fee rate:** Every non-coinbase transaction pays `fee >= ceil(tx.weight() * min_relay_fee_per_kw / 1000)`. | `types::Transaction::min_fee_for_rate`, `chain.rs` | `p0_3_dos_limits_weight_feerate_mempool_eviction_and_peer_ban` |
| **C-10** | **Coinbase structure & emission:** Exactly one coinbase at index 0 with `coinbase_height == Some(height)`, `outputs.len() >= 1`, `sum(outputs) <= block_subsidy(height) + total_fees`. | `chain::validate_block_against_chain_with_mode` | `configurable_emission_halving_and_treasury_sunset_enforcement` |
| **C-11** | **Protocol treasury split:** When configured and `height <= sunset_height`, coinbase outputs to `(treasury.scheme, treasury.hash)` must sum to `>= floor(subsidy * share_bps / 10_000)`, with `share_bps <= 2_500`; fees remain 100% miner-only. | `chain::ChainConfig::treasury_payout`, `chain.rs` | `configurable_emission_halving_and_treasury_sunset_enforcement` |
| **C-12** | **Coinbase maturity:** Spending a `utxo.is_coinbase` output requires `eval_height - utxo.height >= coinbase_maturity` (`100`). | `chain::validate_regular_transaction_full` | `p2_1_coinbase_maturity_100_blocks_enforcement` |
| **C-13** | **No double spends / positive outputs / lock_time:** All inputs unique & present in UTXO set; all outputs `> 0`; `sum(in) >= sum(out)`; if `tx.lock_time > 0`, `eval_height >= tx.lock_time`. | `chain::validate_regular_transaction_full` | `utxo_cross_scheme_lifecycle_and_downgrade_rejection`, `pqscript_timelock_cltv_enforcement` |
| **C-14** | **Crypto-agility scheme binding:** `inp.scheme == utxo.output.scheme` strictly enforced. | `chain::validate_regular_transaction_full` | `utxo_cross_scheme_lifecycle_and_downgrade_rejection` |
| **C-15** | **P2PQPKH verification & v3 sighash:** `pubkey_hash(scheme, pk) == recipient_hash` and `verify_signature(scheme, pk, tx.sighash(idx, &spent_outputs), sig)` under `pqchain-tx-sig-v3`. Legacy v2 signatures rejected. | `crypto::verify_signature`, `types::Transaction::sighash` | `all_pq_schemes_sign_verify_and_tamper_rejection`, `p2_5_bip143_sighash_v3_and_legacy_v2_signature_rejection` |
| **C-16** | **P2PQSH (PQScript VM):** `redeem_script.script_hash() == recipient_hash`; clean-stack (`stack == [[0x01]]`), minimal integers (no trailing `0x00`), `MINIMALIF` booleans (`[]`/`[0x01]`), `MAX_STACK_ITEM_BYTES`, `MAX_SCRIPT_COST <= 10_000`, distinct multisig signer indices, CLTV checks `tx_lock_time >= h && block_height >= h`. | `script::execute_script` | `pqscript_cross_family_2_of_3_multisig`, `pqscript_timelock_cltv_enforcement`, `pqscript_sha3_htlc_claim_and_timeout_refund`, `p4_3_pqscript_clean_stack_minimal_encoding_and_opcode_costs` |
| **C-17** | **Untrusted witness pruning rejection:** Network blocks/transactions with `witness_pruned == true` are unconditionally rejected (`allow_pruned = false`). | `chain::validate_regular_transaction_full` | `witness_pruning_storage_savings_persistence_and_untrusted_rejection` |

---

## 5. Protocol v4 Rule Freeze Statement

As of **2026-12-05**, all 17 consensus rules (`C-01` through `C-17`) and constants above are **frozen** for Protocol v4. Any future modification to a rule in §1–§4 requires incrementing `PROTOCOL_VERSION` to `5` and regenerating the network genesis block.
