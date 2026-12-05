use crate::error::{PqChainError, Result};
use crate::types::{Block, BlockHeader, Hash256};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProofStep {
    pub sibling: Hash256,
    /// True if `sibling` is hashed on the left (`SHA3(0x01 || sibling || current)`).
    pub is_left: bool,
}

/// Compact post-quantum SPV (Simplified Payment Verification) Merkle inclusion proof.
/// Allows a light client to verify a transaction's inclusion and BLAKE3 PoW commitment
/// without downloading 3.3 KB–17 KB ML-DSA/SLH-DSA signatures or full blocks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpvProof {
    pub txid: Hash256,
    pub block_height: u64,
    pub block_hash: Hash256,
    pub merkle_root: Hash256,
    pub tx_index: usize,
    pub total_txs_in_block: usize,
    pub proof_path: Vec<MerkleProofStep>,
    pub header: BlockHeader,
    pub confirmations: u64,
    pub witness_pruned: bool,
    pub proof_size_bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpvVerificationResult {
    pub valid: bool,
    pub txid: Hash256,
    pub block_height: u64,
    pub block_hash: Hash256,
    pub computed_merkle_root: Hash256,
    pub pow_leading_zero_bits: u32,
    pub required_difficulty_bits: u32,
    pub compact_target: String,
    pub proof_steps: usize,
    pub proof_size_bytes: usize,
}

fn leaf_hash(h: &Hash256) -> Hash256 {
    let mut hasher = Sha3_256::new();
    hasher.update([0x00]); // Leaf domain separator (matches types::compute_merkle_root)
    hasher.update(h.as_bytes());
    Hash256(hasher.finalize().into())
}

fn node_hash(left: &Hash256, right: &Hash256) -> Hash256 {
    let mut hasher = Sha3_256::new();
    hasher.update([0x01]); // Internal node domain separator
    hasher.update(left.as_bytes());
    hasher.update(right.as_bytes());
    Hash256(hasher.finalize().into())
}

/// Generate a domain-separated SHA3-256 Merkle inclusion proof for `txid` in `block`.
pub fn generate_spv_proof(
    block: &Block,
    txid: &Hash256,
    chain_tip_height: u64,
) -> Result<SpvProof> {
    let txids: Vec<Hash256> = block.transactions.iter().map(|t| t.txid()).collect();
    let tx_index = txids.iter().position(|h| h == txid).ok_or_else(|| {
        PqChainError::UtxoNotFound(format!("tx {txid} not in block #{}", block.header.height))
    })?;

    let mut level: Vec<Hash256> = txids.iter().map(leaf_hash).collect();
    let mut idx = tx_index;
    let mut proof_path = Vec::new();

    while level.len() > 1 {
        let is_right_child = idx % 2 == 1;
        let sibling_idx = if is_right_child {
            idx - 1
        } else if idx + 1 < level.len() {
            idx + 1
        } else {
            idx // Odd trailing node duplicates itself (matches compute_merkle_root)
        };

        proof_path.push(MerkleProofStep {
            sibling: level[sibling_idx],
            is_left: is_right_child,
        });

        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            next.push(node_hash(&left, &right));
        }
        level = next;
        idx /= 2;
    }

    let confirmations = chain_tip_height
        .saturating_sub(block.header.height)
        .saturating_add(1);
    let witness_pruned = block.transactions[tx_index].is_witness_pruned();
    // Compact wire size: 128B header + 32B txid + 33B per sibling step
    let proof_size_bytes = 128 + 32 + proof_path.len() * 33;

    Ok(SpvProof {
        txid: *txid,
        block_height: block.header.height,
        block_hash: block.hash(),
        merkle_root: block.header.merkle_root,
        tx_index,
        total_txs_in_block: block.transactions.len(),
        proof_path,
        header: block.header.clone(),
        confirmations,
        witness_pruned,
        proof_size_bytes,
    })
}

/// Independently verify an SPV Merkle inclusion proof using ONLY the block header and sibling hashes.
pub fn verify_spv_proof(proof: &SpvProof) -> Result<SpvVerificationResult> {
    let computed_block_hash = proof.header.pow_hash();
    if computed_block_hash != proof.block_hash {
        return Err(PqChainError::InvalidBlock(format!(
            "SPV header hash mismatch: expected {}, computed {computed_block_hash}",
            proof.block_hash
        )));
    }
    if !proof.header.meets_difficulty() {
        return Err(PqChainError::InvalidBlock(format!(
            "SPV header PoW fails compact target 0x{:08x} (~{} bits; hash has {} leading zero bits)",
            proof.header.compact_target,
            proof.header.difficulty_bits(),
            computed_block_hash.leading_zero_bits()
        )));
    }

    let mut current = leaf_hash(&proof.txid);
    for step in &proof.proof_path {
        current = if step.is_left {
            node_hash(&step.sibling, &current)
        } else {
            node_hash(&current, &step.sibling)
        };
    }

    if current != proof.header.merkle_root || current != proof.merkle_root {
        return Err(PqChainError::InvalidTransaction(format!(
            "SPV Merkle proof mismatch: computed {current}, header merkle_root is {}",
            proof.header.merkle_root
        )));
    }

    Ok(SpvVerificationResult {
        valid: true,
        txid: proof.txid,
        block_height: proof.block_height,
        block_hash: computed_block_hash,
        computed_merkle_root: current,
        pow_leading_zero_bits: computed_block_hash.leading_zero_bits(),
        required_difficulty_bits: proof.header.difficulty_bits(),
        compact_target: format!("0x{:08x}", proof.header.compact_target),
        proof_steps: proof.proof_path.len(),
        proof_size_bytes: proof.proof_size_bytes,
    })
}
