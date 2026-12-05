#![no_main]
use libfuzzer_sys::fuzz_target;
use pqchain::types::{Block, Transaction};

fuzz_target!(|data: &[u8]| {
    if let Ok(tx) = serde_json::from_slice::<Transaction>(data) {
        let _ = tx.txid();
        let _ = tx.wtxid();
        let _ = tx.weight();
        let _ = tx.total_output_amount();
    }
    if let Ok(blk) = serde_json::from_slice::<Block>(data) {
        let _ = blk.hash();
        let _ = blk.weight();
        let _ = blk.header.meets_difficulty();
        let _ = blk.header.work();
    }
});
