#![no_main]
use libfuzzer_sys::fuzz_target;
use pqchain::crypto::{decode_address, encode_address};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok((scheme, hash)) = decode_address(s) {
            let reencoded = encode_address(scheme, &hash);
            assert_eq!(reencoded, s.trim().to_ascii_lowercase());
        }
    }
});
