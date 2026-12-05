use crate::crypto::{SignatureScheme, encode_address, verify_signature};
use crate::error::{PqChainError, Result};
use crate::types::Hash256;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::HashSet;

pub const MAX_STACK_ITEMS: usize = 128;
pub const MAX_OPS_EXECUTED: usize = 256;
pub const MAX_SCRIPT_BYTES: usize = 64 * 1024;
/// Maximum byte length of any single stack/witness/push item (accommodates 17,088 B SLH-DSA-128f sigs).
pub const MAX_STACK_ITEM_BYTES: usize = 20_000;
/// Maximum cumulative computational cost budget for executing a single PQScript (prevents CPU DoS).
pub const MAX_SCRIPT_COST: u64 = 10_000;

/// Explicit per-signature verification cost units reflecting measured PQ verification time.
pub fn scheme_verify_cost(scheme: SignatureScheme) -> u64 {
    match scheme {
        SignatureScheme::MlDsa65 => 100,
        SignatureScheme::SlhDsaShake128s => 500,
        SignatureScheme::SlhDsaShake128f => 1_500,
        SignatureScheme::PqScript => MAX_SCRIPT_COST,
    }
}

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(deserializer)?;
        hex::decode(&s).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptPubKeyEntry {
    pub scheme: SignatureScheme,
    #[serde(with = "hex_bytes")]
    pub public_key: Vec<u8>,
}

/// Deterministic, non-Turing-complete post-quantum stack VM opcodes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", content = "arg", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Op {
    PushBytes(#[serde(with = "hex_bytes")] Vec<u8>),
    PushInt(u64),
    True,
    False,
    Dup,
    Drop,
    Swap,
    Equal,
    EqualVerify,
    Verify,
    /// Pops top byte vector and pushes its 32-byte NIST FIPS 202 SHA3-256 digest.
    Sha3_256,
    /// Pops `min_height` (u64) and requires `block_height >= min_height && tx_lock_time >= min_height`.
    CheckLockTimeVerify,
    /// Pops `[sig, pk]` (top is `pk`, below is `sig`) and pushes `1` iff valid under `scheme`.
    CheckPqSig(SignatureScheme),
    /// Same as `CheckPqSig`, but immediately fails execution if invalid.
    CheckPqSigVerify(SignatureScheme),
    /// Cross-family post-quantum M-of-N multisig (can mix ML-DSA-65, SLH-DSA-128f, SLH-DSA-128s).
    /// Expects `threshold` pairs `[sig_i, key_index_i]` on the stack (top is last `key_index`).
    CheckPqMultiSig {
        threshold: u8,
        pubkeys: Vec<ScriptPubKeyEntry>,
    },
    If,
    Else,
    EndIf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqScript {
    pub ops: Vec<Op>,
}

#[derive(Clone, Debug)]
pub struct ScriptContext {
    pub sighash: Hash256,
    pub block_height: u64,
    pub tx_lock_time: u64,
}

impl PqScript {
    pub fn new(ops: Vec<Op>) -> Self {
        Self { ops }
    }

    /// Canonical binary serialization used for `script_hash` commitments.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("PqScript JSON serialization is deterministic")
    }

    /// 32-byte domain-separated SHA3-256 commitment to this locking script (P2PQSH).
    pub fn script_hash(&self) -> Hash256 {
        let mut hasher = Sha3_256::new();
        hasher.update(b"PQCHAIN_SCRIPT_V3");
        hasher.update(self.canonical_bytes());
        Hash256(hasher.finalize().into())
    }

    /// Standard Bech32m `pq1...` contract address (version `0x04`).
    pub fn address(&self) -> String {
        encode_address(SignatureScheme::PqScript, &self.script_hash())
    }

    /// Human-readable opcode disassembly for CLI and Block Explorer UI.
    pub fn disassemble(&self) -> Vec<String> {
        self.ops
            .iter()
            .map(|op| match op {
                Op::PushBytes(b) => {
                    let h = hex::encode(b);
                    if h.len() > 24 {
                        format!(
                            "OP_PUSHBYTES({}B: {}...{})",
                            b.len(),
                            &h[..12],
                            &h[h.len() - 8..]
                        )
                    } else {
                        format!("OP_PUSHBYTES({}B: {})", b.len(), h)
                    }
                }
                Op::PushInt(n) => format!("OP_PUSHINT({n})"),
                Op::True => "OP_TRUE".to_string(),
                Op::False => "OP_FALSE".to_string(),
                Op::Dup => "OP_DUP".to_string(),
                Op::Drop => "OP_DROP".to_string(),
                Op::Swap => "OP_SWAP".to_string(),
                Op::Equal => "OP_EQUAL".to_string(),
                Op::EqualVerify => "OP_EQUALVERIFY".to_string(),
                Op::Verify => "OP_VERIFY".to_string(),
                Op::Sha3_256 => "OP_SHA3_256".to_string(),
                Op::CheckLockTimeVerify => "OP_CHECKLOCKTIMEVERIFY".to_string(),
                Op::CheckPqSig(s) => format!("OP_CHECKPQSIG({})", s.slug()),
                Op::CheckPqSigVerify(s) => format!("OP_CHECKPQSIGVERIFY({})", s.slug()),
                Op::CheckPqMultiSig { threshold, pubkeys } => {
                    let families: Vec<&str> = pubkeys.iter().map(|p| p.scheme.slug()).collect();
                    format!(
                        "OP_CHECKPQMULTISIG({}-of-{} [{}])",
                        threshold,
                        pubkeys.len(),
                        families.join(", ")
                    )
                }
                Op::If => "OP_IF".to_string(),
                Op::Else => "OP_ELSE".to_string(),
                Op::EndIf => "OP_ENDIF".to_string(),
            })
            .collect()
    }

    /// Cross-family Post-Quantum M-of-N Multisig contract.
    /// Can combine ML-DSA-65 (lattice) and SLH-DSA-128f/128s (hash-based) keys in one vault.
    pub fn multisig(threshold: u8, pubkeys: Vec<(SignatureScheme, Vec<u8>)>) -> Result<Self> {
        if threshold == 0 || pubkeys.is_empty() || (threshold as usize) > pubkeys.len() {
            return Err(PqChainError::InvalidTransaction(format!(
                "invalid multisig threshold {threshold} for {} keys",
                pubkeys.len()
            )));
        }
        if pubkeys.len() > 16 {
            return Err(PqChainError::InvalidTransaction(
                "multisig supports at most 16 public keys".to_string(),
            ));
        }
        let mut entries = Vec::with_capacity(pubkeys.len());
        for (scheme, pk) in pubkeys {
            if !scheme.is_signing_scheme() {
                return Err(PqChainError::InvalidTransaction(
                    "multisig keys must be concrete signing schemes".to_string(),
                ));
            }
            if pk.len() != scheme.pk_len() {
                return Err(PqChainError::Crypto(format!(
                    "invalid public key length for {}: expected {}, got {}",
                    scheme.slug(),
                    scheme.pk_len(),
                    pk.len()
                )));
            }
            entries.push(ScriptPubKeyEntry {
                scheme,
                public_key: pk,
            });
        }
        Ok(Self::new(vec![Op::CheckPqMultiSig {
            threshold,
            pubkeys: entries,
        }]))
    }

    /// Absolute block-height timelocked vault (CLTV): spendable only at `height >= unlock_height`.
    pub fn timelock(
        unlock_height: u64,
        owner_scheme: SignatureScheme,
        owner_pk: Vec<u8>,
    ) -> Result<Self> {
        if !owner_scheme.is_signing_scheme() {
            return Err(PqChainError::InvalidTransaction(
                "timelock owner must use a concrete signing scheme".to_string(),
            ));
        }
        if owner_pk.len() != owner_scheme.pk_len() {
            return Err(PqChainError::Crypto(
                "invalid timelock owner pk length".to_string(),
            ));
        }
        Ok(Self::new(vec![
            Op::PushInt(unlock_height),
            Op::CheckLockTimeVerify,
            Op::PushBytes(owner_pk),
            Op::CheckPqSig(owner_scheme),
        ]))
    }

    /// Quantum-resistant SHA3-256 Hashed Time-Locked Contract (HTLC):
    /// - Claim path (witness: `[recipient_sig, preimage, [1]]`): SHA3-256(preimage) == secret_hash AND valid recipient PQ sig.
    /// - Refund path (witness: `[sender_sig, []]` with `lock_time >= refund_height`): height >= refund_height AND valid sender PQ sig.
    pub fn htlc(
        secret_hash: Hash256,
        recipient_scheme: SignatureScheme,
        recipient_pk: Vec<u8>,
        refund_height: u64,
        sender_scheme: SignatureScheme,
        sender_pk: Vec<u8>,
    ) -> Result<Self> {
        if !recipient_scheme.is_signing_scheme() || !sender_scheme.is_signing_scheme() {
            return Err(PqChainError::InvalidTransaction(
                "HTLC participants must use concrete signing schemes".to_string(),
            ));
        }
        if recipient_pk.len() != recipient_scheme.pk_len()
            || sender_pk.len() != sender_scheme.pk_len()
        {
            return Err(PqChainError::Crypto(
                "invalid HTLC public key length".to_string(),
            ));
        }
        Ok(Self::new(vec![
            Op::If,
            Op::Sha3_256,
            Op::PushBytes(secret_hash.as_bytes().to_vec()),
            Op::EqualVerify,
            Op::PushBytes(recipient_pk),
            Op::CheckPqSig(recipient_scheme),
            Op::Else,
            Op::PushInt(refund_height),
            Op::CheckLockTimeVerify,
            Op::PushBytes(sender_pk),
            Op::CheckPqSig(sender_scheme),
            Op::EndIf,
        ]))
    }

    /// Build witness stack for unlocking a multisig script given `(key_index, signature)` pairs.
    pub fn witness_for_multisig(sigs: Vec<(u8, Vec<u8>)>) -> Vec<Vec<u8>> {
        let mut stack = Vec::with_capacity(sigs.len() * 2);
        for (idx, sig) in sigs {
            stack.push(sig);
            stack.push(encode_u64(idx as u64));
        }
        stack
    }

    /// Build witness stack for unlocking a timelock vault (`[owner_sig]`).
    pub fn witness_for_timelock(owner_sig: Vec<u8>) -> Vec<Vec<u8>> {
        vec![owner_sig]
    }

    /// Build witness stack for claiming an HTLC via secret preimage (`[recipient_sig, preimage, [1]]`).
    pub fn witness_for_htlc_claim(recipient_sig: Vec<u8>, preimage: Vec<u8>) -> Vec<Vec<u8>> {
        vec![recipient_sig, preimage, vec![1u8]]
    }

    /// Build witness stack for refunding an HTLC after `refund_height` (`[sender_sig, []]`).
    pub fn witness_for_htlc_refund(sender_sig: Vec<u8>) -> Vec<Vec<u8>> {
        vec![sender_sig, Vec::new()]
    }
}

/// Compute SHA3-256 hash lock for an HTLC preimage.
pub fn sha3_hash_lock(preimage: &[u8]) -> Hash256 {
    let mut h = Sha3_256::new();
    h.update(preimage);
    Hash256(h.finalize().into())
}

/// Minimal unsigned little-endian integer encoding (strips all trailing 0x00 bytes; 0 -> `[]`).
pub fn encode_u64(v: u64) -> Vec<u8> {
    if v == 0 {
        return Vec::new();
    }
    let bytes = v.to_le_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == 0 {
        end -= 1;
    }
    bytes[..end].to_vec()
}

/// Strictly decode a minimal unsigned little-endian integer (rejects non-minimal trailing 0x00 padding).
pub fn decode_u64(bytes: &[u8]) -> Result<u64> {
    if bytes.is_empty() {
        return Ok(0);
    }
    if bytes.len() > 8 {
        return Err(PqChainError::InvalidTransaction(format!(
            "script integer exceeds 8 bytes ({})",
            bytes.len()
        )));
    }
    if bytes.last() == Some(&0) {
        return Err(PqChainError::InvalidTransaction(
            "non-minimal script integer encoding: trailing zero byte".to_string(),
        ));
    }
    let mut arr = [0u8; 8];
    arr[..bytes.len()].copy_from_slice(bytes);
    Ok(u64::from_le_bytes(arr))
}

/// Strict minimal boolean check (BIP-62 MINIMALIF / clean-stack): accepts ONLY `[]` (false) or `[0x01]` (true).
fn decode_minimal_bool(bytes: &[u8], op_name: &str) -> Result<bool> {
    match bytes {
        [] => Ok(false),
        [0x01] => Ok(true),
        _ => Err(PqChainError::InvalidTransaction(format!(
            "non-minimal boolean encoding in {op_name}: expected [] or [0x01]"
        ))),
    }
}

fn pop(stack: &mut Vec<Vec<u8>>, op_name: &str) -> Result<Vec<u8>> {
    stack.pop().ok_or_else(|| {
        PqChainError::InvalidTransaction(format!("PQScript stack underflow in {op_name}"))
    })
}

fn push(stack: &mut Vec<Vec<u8>>, item: Vec<u8>) -> Result<()> {
    if item.len() > MAX_STACK_ITEM_BYTES {
        return Err(PqChainError::InvalidTransaction(format!(
            "PQScript stack item exceeds MAX_STACK_ITEM_BYTES ({} > {})",
            item.len(),
            MAX_STACK_ITEM_BYTES
        )));
    }
    if stack.len() >= MAX_STACK_ITEMS {
        return Err(PqChainError::InvalidTransaction(
            "PQScript stack overflow".to_string(),
        ));
    }
    stack.push(item);
    Ok(())
}

fn charge_cost(cost_used: &mut u64, delta: u64) -> Result<()> {
    *cost_used = cost_used.saturating_add(delta);
    if *cost_used > MAX_SCRIPT_COST {
        return Err(PqChainError::InvalidTransaction(format!(
            "PQScript opcode cost budget exceeded ({} > {})",
            *cost_used, MAX_SCRIPT_COST
        )));
    }
    Ok(())
}

/// Execute `redeem_script` starting with `initial_witness` on the stack under `ctx`, enforcing:
/// - Clean-stack rule (exactly 1 stack item `[0x01]` on completion)
/// - Minimal boolean (`MINIMALIF`) and minimal integer encodings (no zero-padding malleability)
/// - Maximum push/stack-item byte cap (`MAX_STACK_ITEM_BYTES`)
/// - Explicit computational cost accounting (`MAX_SCRIPT_COST`)
pub fn execute_script(
    initial_witness: &[Vec<u8>],
    redeem_script: &PqScript,
    ctx: &ScriptContext,
) -> Result<()> {
    if redeem_script.canonical_bytes().len() > MAX_SCRIPT_BYTES {
        return Err(PqChainError::InvalidTransaction(
            "PQScript exceeds maximum byte size".to_string(),
        ));
    }
    if initial_witness.len() > MAX_STACK_ITEMS {
        return Err(PqChainError::InvalidTransaction(
            "PQScript witness exceeds maximum stack depth".to_string(),
        ));
    }
    for (idx, item) in initial_witness.iter().enumerate() {
        if item.len() > MAX_STACK_ITEM_BYTES {
            return Err(PqChainError::InvalidTransaction(format!(
                "PQScript witness item #{idx} exceeds MAX_STACK_ITEM_BYTES ({} > {})",
                item.len(),
                MAX_STACK_ITEM_BYTES
            )));
        }
    }
    if redeem_script.ops.len() > MAX_OPS_EXECUTED {
        return Err(PqChainError::InvalidTransaction(
            "PQScript exceeds maximum opcode limit".to_string(),
        ));
    }

    let mut stack: Vec<Vec<u8>> = initial_witness.to_vec();
    // Each entry tracks `(branch_active, else_seen)`.
    let mut cond_stack: Vec<(bool, bool)> = Vec::new();
    let mut cost_used: u64 = 0;

    for op in &redeem_script.ops {
        let executing = cond_stack.iter().all(|(active, _)| *active);

        match op {
            Op::If => {
                charge_cost(&mut cost_used, 1)?;
                if executing {
                    let cond = pop(&mut stack, "OP_IF")?;
                    cond_stack.push((decode_minimal_bool(&cond, "OP_IF")?, false));
                } else {
                    cond_stack.push((false, false));
                }
                continue;
            }
            Op::Else => {
                charge_cost(&mut cost_used, 1)?;
                if cond_stack.is_empty() {
                    return Err(PqChainError::InvalidTransaction(
                        "OP_ELSE without matching OP_IF".to_string(),
                    ));
                }
                let outer_active = cond_stack[..cond_stack.len() - 1]
                    .iter()
                    .all(|(active, _)| *active);
                let top = cond_stack.last_mut().expect("non-empty cond_stack");
                if top.1 {
                    return Err(PqChainError::InvalidTransaction(
                        "duplicate OP_ELSE in same OP_IF block".to_string(),
                    ));
                }
                top.1 = true;
                if outer_active {
                    top.0 = !top.0;
                }
                continue;
            }
            Op::EndIf => {
                charge_cost(&mut cost_used, 1)?;
                if cond_stack.pop().is_none() {
                    return Err(PqChainError::InvalidTransaction(
                        "OP_ENDIF without matching OP_IF".to_string(),
                    ));
                }
                continue;
            }
            _ => {}
        }

        if !executing {
            continue;
        }

        match op {
            Op::PushBytes(b) => {
                charge_cost(&mut cost_used, 1 + (b.len() as u64 / 64))?;
                push(&mut stack, b.clone())?;
            }
            Op::PushInt(n) => {
                charge_cost(&mut cost_used, 1)?;
                push(&mut stack, encode_u64(*n))?;
            }
            Op::True => {
                charge_cost(&mut cost_used, 1)?;
                push(&mut stack, vec![1u8])?;
            }
            Op::False => {
                charge_cost(&mut cost_used, 1)?;
                push(&mut stack, Vec::new())?;
            }
            Op::Dup => {
                charge_cost(&mut cost_used, 1)?;
                let top = stack.last().cloned().ok_or_else(|| {
                    PqChainError::InvalidTransaction(
                        "PQScript stack underflow in OP_DUP".to_string(),
                    )
                })?;
                push(&mut stack, top)?;
            }
            Op::Drop => {
                charge_cost(&mut cost_used, 1)?;
                let _ = pop(&mut stack, "OP_DROP")?;
            }
            Op::Swap => {
                charge_cost(&mut cost_used, 1)?;
                let a = pop(&mut stack, "OP_SWAP")?;
                let b = pop(&mut stack, "OP_SWAP")?;
                push(&mut stack, a)?;
                push(&mut stack, b)?;
            }
            Op::Equal => {
                charge_cost(&mut cost_used, 2)?;
                let a = pop(&mut stack, "OP_EQUAL")?;
                let b = pop(&mut stack, "OP_EQUAL")?;
                push(&mut stack, if a == b { vec![1u8] } else { Vec::new() })?;
            }
            Op::EqualVerify => {
                charge_cost(&mut cost_used, 2)?;
                let a = pop(&mut stack, "OP_EQUALVERIFY")?;
                let b = pop(&mut stack, "OP_EQUALVERIFY")?;
                if a != b {
                    return Err(PqChainError::InvalidTransaction(
                        "PQScript OP_EQUALVERIFY failed".to_string(),
                    ));
                }
            }
            Op::Verify => {
                charge_cost(&mut cost_used, 1)?;
                let v = pop(&mut stack, "OP_VERIFY")?;
                if !decode_minimal_bool(&v, "OP_VERIFY")? {
                    return Err(PqChainError::InvalidTransaction(
                        "PQScript OP_VERIFY failed".to_string(),
                    ));
                }
            }
            Op::Sha3_256 => {
                let data = pop(&mut stack, "OP_SHA3_256")?;
                charge_cost(&mut cost_used, 10 + (data.len() as u64 / 64))?;
                let digest = sha3_hash_lock(&data);
                push(&mut stack, digest.as_bytes().to_vec())?;
            }
            Op::CheckLockTimeVerify => {
                charge_cost(&mut cost_used, 2)?;
                let raw_height = pop(&mut stack, "OP_CHECKLOCKTIMEVERIFY")?;
                let min_height = decode_u64(&raw_height)?;
                if ctx.tx_lock_time < min_height {
                    return Err(PqChainError::InvalidTransaction(format!(
                        "timelock not satisfied: tx.lock_time {} < required height {min_height}",
                        ctx.tx_lock_time
                    )));
                }
                if ctx.block_height < min_height {
                    return Err(PqChainError::InvalidTransaction(format!(
                        "timelock not matured: block height {} < required height {min_height}",
                        ctx.block_height
                    )));
                }
            }
            Op::CheckPqSig(scheme) => {
                if !scheme.is_signing_scheme() {
                    return Err(PqChainError::InvalidTransaction(
                        "OP_CHECKPQSIG requires a concrete signing scheme".to_string(),
                    ));
                }
                charge_cost(&mut cost_used, scheme_verify_cost(*scheme))?;
                let pk = pop(&mut stack, "OP_CHECKPQSIG(pk)")?;
                let sig = pop(&mut stack, "OP_CHECKPQSIG(sig)")?;
                let ok = verify_signature(*scheme, &pk, ctx.sighash.as_bytes(), &sig);
                push(&mut stack, if ok { vec![1u8] } else { Vec::new() })?;
            }
            Op::CheckPqSigVerify(scheme) => {
                if !scheme.is_signing_scheme() {
                    return Err(PqChainError::InvalidTransaction(
                        "OP_CHECKPQSIGVERIFY requires a concrete signing scheme".to_string(),
                    ));
                }
                charge_cost(&mut cost_used, scheme_verify_cost(*scheme))?;
                let pk = pop(&mut stack, "OP_CHECKPQSIGVERIFY(pk)")?;
                let sig = pop(&mut stack, "OP_CHECKPQSIGVERIFY(sig)")?;
                if !verify_signature(*scheme, &pk, ctx.sighash.as_bytes(), &sig) {
                    return Err(PqChainError::InvalidTransaction(format!(
                        "PQScript {} signature verification failed",
                        scheme.slug()
                    )));
                }
            }
            Op::CheckPqMultiSig { threshold, pubkeys } => {
                let m = *threshold as usize;
                if m == 0 || m > pubkeys.len() {
                    return Err(PqChainError::InvalidTransaction(
                        "invalid OP_CHECKPQMULTISIG parameters".to_string(),
                    ));
                }
                let mut used_indices = HashSet::new();
                for _ in 0..m {
                    let idx_bytes = pop(&mut stack, "OP_CHECKPQMULTISIG(index)")?;
                    let sig = pop(&mut stack, "OP_CHECKPQMULTISIG(sig)")?;
                    let idx = decode_u64(&idx_bytes)? as usize;
                    if idx >= pubkeys.len() {
                        return Err(PqChainError::InvalidTransaction(format!(
                            "multisig signer index {idx} out of bounds (n={})",
                            pubkeys.len()
                        )));
                    }
                    if !used_indices.insert(idx) {
                        return Err(PqChainError::InvalidTransaction(format!(
                            "duplicate signer index {idx} in OP_CHECKPQMULTISIG"
                        )));
                    }
                    let entry = &pubkeys[idx];
                    charge_cost(&mut cost_used, scheme_verify_cost(entry.scheme))?;
                    if !verify_signature(
                        entry.scheme,
                        &entry.public_key,
                        ctx.sighash.as_bytes(),
                        &sig,
                    ) {
                        return Err(PqChainError::InvalidTransaction(format!(
                            "multisig signer #{idx} ({}) failed verification",
                            entry.scheme.slug()
                        )));
                    }
                }
                push(&mut stack, vec![1u8])?;
            }
            Op::If | Op::Else | Op::EndIf => unreachable!(),
        }
    }

    if !cond_stack.is_empty() {
        return Err(PqChainError::InvalidTransaction(
            "unclosed OP_IF block in PQScript".to_string(),
        ));
    }

    // Strict clean-stack rule (BIP-62 / SegWit): stack MUST end with exactly one minimal TRUE item `[0x01]`.
    if stack.len() != 1 {
        return Err(PqChainError::InvalidTransaction(format!(
            "PQScript clean-stack violation: expected 1 item on stack, found {}",
            stack.len()
        )));
    }
    let final_top = stack.pop().expect("len == 1");
    if !decode_minimal_bool(&final_top, "FINAL_STACK")? {
        return Err(PqChainError::InvalidTransaction(
            "PQScript evaluated to FALSE".to_string(),
        ));
    }
    Ok(())
}
