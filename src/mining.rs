use crate::types::{Block, BlockHeader, Hash256, U256};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

/// Canonical byte length of a Protocol v4 block header excluding the trailing 8-byte nonce.
pub const HEADER_PREFIX_LEN: usize = 120;

/// Performance telemetry produced by a multi-core BLAKE3 mining search.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MiningStats {
    pub nonce: u64,
    pub hashes: u64,
    pub elapsed_ms: u64,
    pub hashrate_hps: f64,
    pub threads: usize,
}

/// Resolve a requested thread count (`0` = auto-detect available CPU cores).
pub fn resolve_mining_threads(requested: usize) -> usize {
    if requested > 0 {
        return requested;
    }
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .max(1)
}

/// Extract the fixed 120-byte Protocol v4 header prefix (everything before the 8-byte `nonce`).
pub fn header_prefix_bytes(header: &BlockHeader) -> [u8; HEADER_PREFIX_LEN] {
    let full = header.header_bytes();
    let mut prefix = [0u8; HEADER_PREFIX_LEN];
    prefix.copy_from_slice(&full[..HEADER_PREFIX_LEN]);
    prefix
}

/// Construct a pre-hashed BLAKE3 state fed with `"PQCHAIN_POW_HEADER_V4" || header_prefix[..120]`.
/// Cloning this state per nonce skips hashing the first 128 bytes (2 of 3 BLAKE3 blocks) and
/// avoids all heap allocations in the mining inner loop.
pub fn build_prefix_hasher(header_prefix: &[u8; HEADER_PREFIX_LEN]) -> blake3::Hasher {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"PQCHAIN_POW_HEADER_V4");
    hasher.update(header_prefix);
    hasher
}

/// Compute the exact Protocol v4 BLAKE3 PoW hash from a pre-hashed header prefix and `nonce`.
#[inline]
pub fn pow_hash_from_prefix(prefix_hasher: &blake3::Hasher, nonce: u64) -> Hash256 {
    let mut h = prefix_hasher.clone();
    h.update(&nonce.to_le_bytes());
    Hash256(*h.finalize().as_bytes())
}

/// Search the 64-bit nonce space across `threads` OS threads for any nonce whose Protocol v4
/// BLAKE3 PoW hash satisfies `U256(hash) <= target`.
///
/// Each worker thread scans a disjoint strided partition (`start_nonce + tid + k * threads`),
/// flushing hash counts every 16,384 iterations so atomic contention is negligible.
pub fn mine_header_prefix_parallel(
    header_prefix: &[u8; HEADER_PREFIX_LEN],
    target: U256,
    threads: usize,
    start_nonce: u64,
    cancel: Option<&AtomicBool>,
    hashes_counter: Option<&AtomicU64>,
) -> Option<MiningStats> {
    let worker_count = resolve_mining_threads(threads);
    let prefix_hasher = build_prefix_hasher(header_prefix);
    let started = Instant::now();
    let found = AtomicBool::new(false);
    let winning_nonce = AtomicU64::new(0);
    let total_hashes = AtomicU64::new(0);

    std::thread::scope(|scope| {
        for tid in 0..worker_count {
            let found_ref = &found;
            let winning_ref = &winning_nonce;
            let total_ref = &total_hashes;
            let base_hasher = prefix_hasher.clone();
            let stride = worker_count as u64;
            let mut nonce = start_nonce.wrapping_add(tid as u64);

            scope.spawn(move || {
                let mut local_hashes: u64 = 0;
                loop {
                    if local_hashes & 0x3FFF == 0 {
                        if local_hashes > 0 {
                            total_ref.fetch_add(0x4000, Ordering::Relaxed);
                            if let Some(ext) = hashes_counter {
                                ext.fetch_add(0x4000, Ordering::Relaxed);
                            }
                        }
                        if found_ref.load(Ordering::Relaxed) {
                            return;
                        }
                        if let Some(flag) = cancel
                            && flag.load(Ordering::Relaxed)
                        {
                            return;
                        }
                    }

                    let hash = pow_hash_from_prefix(&base_hasher, nonce);
                    local_hashes = local_hashes.wrapping_add(1);
                    if U256::from_be_bytes(*hash.as_bytes()) <= target {
                        let remainder = local_hashes & 0x3FFF;
                        if remainder > 0 {
                            total_ref.fetch_add(remainder, Ordering::Relaxed);
                            if let Some(ext) = hashes_counter {
                                ext.fetch_add(remainder, Ordering::Relaxed);
                            }
                        }
                        if !found_ref.swap(true, Ordering::AcqRel) {
                            winning_ref.store(nonce, Ordering::Release);
                        }
                        return;
                    }
                    nonce = nonce.wrapping_add(stride);
                }
            });
        }
    });

    if !found.load(Ordering::Acquire) {
        return None;
    }

    let nonce = winning_nonce.load(Ordering::Acquire);
    let hashes = total_hashes.load(Ordering::Relaxed).max(1);
    let elapsed_secs = started.elapsed().as_secs_f64().max(1e-6);
    let elapsed_ms = started.elapsed().as_millis() as u64;
    Some(MiningStats {
        nonce,
        hashes,
        elapsed_ms,
        hashrate_hps: (hashes as f64) / elapsed_secs,
        threads: worker_count,
    })
}

/// Mine a full Protocol v4 `Block` template across `threads` CPU cores using the pre-hashed
/// BLAKE3 prefix engine. Returns the solved block and exact mining telemetry, or `None` if
/// cancelled before a valid nonce is found.
pub fn mine_block_template_parallel(
    mut block: Block,
    threads: usize,
    cancel: Option<&AtomicBool>,
    hashes_counter: Option<&AtomicU64>,
) -> Option<(Block, MiningStats)> {
    let target = block.header.target()?;
    let prefix = header_prefix_bytes(&block.header);
    let stats = mine_header_prefix_parallel(
        &prefix,
        target,
        threads,
        block.header.nonce,
        cancel,
        hashes_counter,
    )?;
    block.header.nonce = stats.nonce;
    Some((block, stats))
}
