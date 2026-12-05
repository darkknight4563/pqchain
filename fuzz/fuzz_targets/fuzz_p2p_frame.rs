#![no_main]
use libfuzzer_sys::fuzz_target;
use pqchain::p2p::P2pMessage;
use pqchain::types::U256;

fuzz_target!(|data: &[u8]| {
    let _ = serde_json::from_slice::<P2pMessage>(data);
    if data.len() >= 4 {
        let compact = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        if let Some(t) = U256::from_compact(compact) {
            let _ = t.to_compact();
            let _ = U256::work_from_compact(compact);
        }
    }
});
