#![no_main]
use libfuzzer_sys::fuzz_target;
use pqchain::script::{PqScript, ScriptContext, execute_script};
use pqchain::types::Hash256;

fuzz_target!(|data: &[u8]| {
    if let Ok(script) = serde_json::from_slice::<PqScript>(data) {
        let ctx = ScriptContext {
            sighash: Hash256::ZERO,
            block_height: 100,
            tx_lock_time: 100,
        };
        let _ = execute_script(&[], &script, &ctx);
        let _ = execute_script(&[vec![1u8]], &script, &ctx);
        let _ = script.script_hash();
        let _ = script.disassemble();
    }
});
