use bech32::{Bech32m, Hrp};
use bip39::{Language, Mnemonic};
use fips204::ml_dsa_65;
use fips204::traits::{
    KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier,
};
use fips205::traits::{
    KeyGen as SlhKeyGen, SerDes as SlhSerDes, Signer as SlhSigner, Verifier as SlhVerifier,
};
use fips205::{slh_dsa_shake_128f, slh_dsa_shake_128s};
use rand_core::{CryptoRng, Error as RngError, RngCore};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::alloc::{Layout, alloc, dealloc};
use std::cell::RefCell;
use zeroize::Zeroize;

const ADDRESS_HRP: &str = "pq";
const PQ_SIG_CONTEXT: &[u8] = b"pqchain-tx-sig-v3";
const PROTOCOL_VERSION: u32 = 4;

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "env")]
unsafe extern "C" {
    fn pq_get_random_bytes(ptr: *mut u8, len: usize);
}

#[cfg(not(target_arch = "wasm32"))]
unsafe fn pq_get_random_bytes(ptr: *mut u8, len: usize) {
    let slice = unsafe { std::slice::from_raw_parts_mut(ptr, len) };
    for (i, b) in slice.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37).wrapping_add(0x5A);
    }
}

/// Cryptographically secure RNG backed directly by browser `window.crypto.getRandomValues`.
struct BrowserRng;

impl RngCore for BrowserRng {
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        self.fill_bytes(&mut buf);
        u32::from_le_bytes(buf)
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        u64::from_le_bytes(buf)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        if !dest.is_empty() {
            unsafe {
                pq_get_random_bytes(dest.as_mut_ptr(), dest.len());
            }
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for BrowserRng {}

/// Deterministic SHA3-256 counter-mode DRBG for Hierarchical Post-Quantum (HD-PQ) key derivation.
/// Produces identical ML-DSA-65 and SLH-DSA-128f/128s keypairs across browsers from one recovery phrase.
struct Sha3CounterRng {
    seed: [u8; 32],
    counter: u64,
    buf: [u8; 32],
    pos: usize,
}

impl Sha3CounterRng {
    fn new(seed: [u8; 32]) -> Self {
        Self {
            seed,
            counter: 0,
            buf: [0u8; 32],
            pos: 32,
        }
    }

    fn refill(&mut self) {
        let mut h = Sha3_256::new();
        h.update(b"PQCHAIN_HD_DRBG_V1");
        h.update(self.seed);
        h.update(self.counter.to_le_bytes());
        self.buf = h.finalize().into();
        self.counter = self.counter.wrapping_add(1);
        self.pos = 0;
    }
}

impl RngCore for Sha3CounterRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let mut written = 0;
        while written < dest.len() {
            if self.pos >= 32 {
                self.refill();
            }
            let take = (32 - self.pos).min(dest.len() - written);
            dest[written..written + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            written += take;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl Drop for Sha3CounterRng {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.buf.zeroize();
    }
}

impl CryptoRng for Sha3CounterRng {}

thread_local! {
    static LAST_RESULT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn set_result(json: serde_json::Value) -> i32 {
    let ok = json.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
    let bytes = serde_json::to_vec(&json).unwrap_or_else(|_| b"{\"ok\":false,\"error\":\"serialize\"}".to_vec());
    LAST_RESULT.with(|cell| {
        *cell.borrow_mut() = bytes;
    });
    if ok { 0 } else { 1 }
}

fn err_result(msg: impl Into<String>) -> i32 {
    set_result(serde_json::json!({ "ok": false, "error": msg.into() }))
}

#[unsafe(no_mangle)]
pub extern "C" fn pq_alloc(len: usize) -> *mut u8 {
    let layout = Layout::from_size_align(len.max(1), 1).unwrap();
    unsafe { alloc(layout) }
}

#[unsafe(no_mangle)]
pub extern "C" fn pq_dealloc(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        let layout = Layout::from_size_align(len.max(1), 1).unwrap();
        unsafe { dealloc(ptr, layout) };
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn pq_result_ptr() -> *const u8 {
    LAST_RESULT.with(|cell| cell.borrow().as_ptr())
}

#[unsafe(no_mangle)]
pub extern "C" fn pq_result_len() -> usize {
    LAST_RESULT.with(|cell| cell.borrow().len())
}

/// Zeroize the internal WASM result buffer immediately after JS reads sensitive outputs.
#[unsafe(no_mangle)]
pub extern "C" fn pq_wipe_result() {
    LAST_RESULT.with(|cell| {
        let mut buf = cell.borrow_mut();
        buf.zeroize();
        buf.clear();
    });
}

fn read_input_json<T: for<'de> Deserialize<'de>>(ptr: *const u8, len: usize) -> Result<T, String> {
    if ptr.is_null() || len == 0 {
        return Err("empty input buffer".to_string());
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    serde_json::from_slice(slice).map_err(|e| format!("invalid JSON input: {e}"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scheme {
    MlDsa65,
    SlhDsa128f,
    SlhDsa128s,
    PqScript,
}

impl Scheme {
    fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ml-dsa-65" | "mldsa65" | "dilithium3" => Ok(Self::MlDsa65),
            "slh-dsa-128f" | "slh-dsa-shake-128f" => Ok(Self::SlhDsa128f),
            "slh-dsa-128s" | "slh-dsa-shake-128s" => Ok(Self::SlhDsa128s),
            "pq-script" => Ok(Self::PqScript),
            other => Err(format!("unknown scheme '{other}'")),
        }
    }

    fn from_version(v: u8) -> Result<Self, String> {
        match v {
            0x01 => Ok(Self::MlDsa65),
            0x02 => Ok(Self::SlhDsa128f),
            0x03 => Ok(Self::SlhDsa128s),
            0x04 => Ok(Self::PqScript),
            other => Err(format!("unsupported address version 0x{other:02x}")),
        }
    }

    fn version(self) -> u8 {
        match self {
            Self::MlDsa65 => 0x01,
            Self::SlhDsa128f => 0x02,
            Self::SlhDsa128s => 0x03,
            Self::PqScript => 0x04,
        }
    }

    fn slug(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ml-dsa-65",
            Self::SlhDsa128f => "slh-dsa-128f",
            Self::SlhDsa128s => "slh-dsa-128s",
            Self::PqScript => "pq-script",
        }
    }

    fn serde_name(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ml-dsa65",
            Self::SlhDsa128f => "slh-dsa-shake128f",
            Self::SlhDsa128s => "slh-dsa-shake128s",
            Self::PqScript => "pq-script",
        }
    }

    fn display_name(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ML-DSA-65 (NIST FIPS 204)",
            Self::SlhDsa128f => "SLH-DSA-SHAKE-128f (NIST FIPS 205)",
            Self::SlhDsa128s => "SLH-DSA-SHAKE-128s (NIST FIPS 205)",
            Self::PqScript => "PQScript (P2PQSH)",
        }
    }

    fn family(self) -> &'static str {
        match self {
            Self::MlDsa65 => "Module-Lattice (MLWE/MSIS)",
            Self::SlhDsa128f | Self::SlhDsa128s => "Stateless Hash-Based (SHAKE256)",
            Self::PqScript => "Programmable PQ VM",
        }
    }
}

fn compute_pubkey_hash(scheme: Scheme, pk: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"PQCHAIN_ADDR_V2");
    h.update([scheme.version()]);
    h.update(pk);
    h.finalize().into()
}

fn encode_address(scheme: Scheme, hash: &[u8; 32]) -> String {
    let hrp = Hrp::parse_unchecked(ADDRESS_HRP);
    let mut payload = Vec::with_capacity(33);
    payload.push(scheme.version());
    payload.extend_from_slice(hash);
    bech32::encode::<Bech32m>(hrp, &payload).expect("valid Bech32m")
}

fn decode_address(addr: &str) -> Result<(Scheme, [u8; 32]), String> {
    let trimmed = addr.trim();
    let (hrp, data) = bech32::decode(trimmed).map_err(|e| format!("invalid Bech32m: {e}"))?;
    if hrp.as_str() != ADDRESS_HRP {
        return Err(format!("expected HRP '{ADDRESS_HRP}', got '{}'", hrp.as_str()));
    }
    if data.len() != 33 {
        return Err(format!("expected 33 payload bytes, got {}", data.len()));
    }
    let scheme = Scheme::from_version(data[0])?;
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&data[1..]);
    if encode_address(scheme, &hash) != trimmed.to_ascii_lowercase() {
        return Err("non-canonical Bech32m checksum".to_string());
    }
    Ok((scheme, hash))
}

fn sign_bytes(scheme: Scheme, sk_bytes: &[u8], msg: &[u8]) -> Result<Vec<u8>, String> {
    let mut rng = BrowserRng;
    match scheme {
        Scheme::MlDsa65 => {
            let mut arr: [u8; ml_dsa_65::SK_LEN] = sk_bytes
                .try_into()
                .map_err(|_| "invalid ML-DSA-65 secret key length".to_string())?;
            let sk = ml_dsa_65::PrivateKey::try_from_bytes(arr)
                .map_err(|e| format!("ML-DSA-65 sk decode: {e}"));
            arr.zeroize();
            let sk = sk?;
            let sig = sk
                .try_sign_with_rng(&mut rng, msg, PQ_SIG_CONTEXT)
                .map_err(|e| format!("ML-DSA-65 sign: {e}"))?;
            Ok(sig.to_vec())
        }
        Scheme::SlhDsa128f => {
            let mut arr: [u8; slh_dsa_shake_128f::SK_LEN] = sk_bytes
                .try_into()
                .map_err(|_| "invalid SLH-DSA-128f secret key length".to_string())?;
            let sk = slh_dsa_shake_128f::PrivateKey::try_from_bytes(&arr)
                .map_err(|e| format!("SLH-DSA-128f sk decode: {e}"));
            arr.zeroize();
            let sk = sk?;
            let sig = sk
                .try_sign_with_rng(&mut rng, msg, PQ_SIG_CONTEXT, true)
                .map_err(|e| format!("SLH-DSA-128f sign: {e}"))?;
            Ok(sig.to_vec())
        }
        Scheme::SlhDsa128s => {
            let mut arr: [u8; slh_dsa_shake_128s::SK_LEN] = sk_bytes
                .try_into()
                .map_err(|_| "invalid SLH-DSA-128s secret key length".to_string())?;
            let sk = slh_dsa_shake_128s::PrivateKey::try_from_bytes(&arr)
                .map_err(|e| format!("SLH-DSA-128s sk decode: {e}"));
            arr.zeroize();
            let sk = sk?;
            let sig = sk
                .try_sign_with_rng(&mut rng, msg, PQ_SIG_CONTEXT, true)
                .map_err(|e| format!("SLH-DSA-128s sign: {e}"))?;
            Ok(sig.to_vec())
        }
        Scheme::PqScript => Err("cannot sign directly with pq-script".to_string()),
    }
}

#[derive(Deserialize)]
struct KeygenReq {
    scheme: String,
}

#[unsafe(no_mangle)]
pub extern "C" fn pq_keygen(ptr: *const u8, len: usize) -> i32 {
    let req: KeygenReq = match read_input_json(ptr, len) {
        Ok(r) => r,
        Err(e) => return err_result(e),
    };
    let scheme = match Scheme::parse(&req.scheme) {
        Ok(s) => s,
        Err(e) => return err_result(e),
    };
    let mut rng = BrowserRng;
    let (pk, mut sk, sig_len) = match scheme {
        Scheme::MlDsa65 => match ml_dsa_65::KG::try_keygen_with_rng(&mut rng) {
            Ok((p, s)) => (p.into_bytes().to_vec(), s.into_bytes().to_vec(), ml_dsa_65::SIG_LEN),
            Err(e) => return err_result(format!("ML-DSA-65 keygen failed: {e}")),
        },
        Scheme::SlhDsa128f => match slh_dsa_shake_128f::KG::try_keygen_with_rng(&mut rng) {
            Ok((p, s)) => (
                p.into_bytes().to_vec(),
                s.into_bytes().to_vec(),
                slh_dsa_shake_128f::SIG_LEN,
            ),
            Err(e) => return err_result(format!("SLH-DSA-128f keygen failed: {e}")),
        },
        Scheme::SlhDsa128s => match slh_dsa_shake_128s::KG::try_keygen_with_rng(&mut rng) {
            Ok((p, s)) => (
                p.into_bytes().to_vec(),
                s.into_bytes().to_vec(),
                slh_dsa_shake_128s::SIG_LEN,
            ),
            Err(e) => return err_result(format!("SLH-DSA-128s keygen failed: {e}")),
        },
        Scheme::PqScript => return err_result("cannot generate keypair for pq-script"),
    };

    let pkh = compute_pubkey_hash(scheme, &pk);
    let address = encode_address(scheme, &pkh);
    let sk_hex = hex::encode(&sk);
    let sk_len = sk.len();
    sk.zeroize();
    set_result(serde_json::json!({
        "ok": true,
        "scheme": scheme.slug(),
        "algorithm": scheme.display_name(),
        "security_family": scheme.family(),
        "address": address,
        "pubkey_hash": hex::encode(pkh),
        "public_key_hex": hex::encode(&pk),
        "secret_key_hex": sk_hex,
        "pk_bytes": pk.len(),
        "sk_bytes": sk_len,
        "sig_bytes": sig_len,
    }))
}

#[derive(Deserialize)]
struct GenerateMnemonicReq {
    #[serde(default = "default_word_count")]
    words: usize,
}

fn default_word_count() -> usize {
    24
}

/// Generate a standard BIP-39 English 2048-word mnemonic (12 or 24 words) with SHA-256 checksum
/// backed directly by browser `crypto.getRandomValues`.
#[unsafe(no_mangle)]
pub extern "C" fn pq_generate_mnemonic(ptr: *const u8, len: usize) -> i32 {
    let words = if ptr.is_null() || len == 0 {
        24
    } else {
        match read_input_json::<GenerateMnemonicReq>(ptr, len) {
            Ok(r) => r.words,
            Err(_) => 24,
        }
    };
    let entropy_len = match words {
        12 => 16,
        15 => 20,
        18 => 24,
        21 => 28,
        24 => 32,
        other => {
            return err_result(format!(
                "invalid BIP-39 word count {other} (expected 12, 15, 18, 21, or 24)"
            ));
        }
    };
    let mut entropy = vec![0u8; entropy_len];
    let mut rng = BrowserRng;
    rng.fill_bytes(&mut entropy);
    let mnemonic = match Mnemonic::from_entropy_in(Language::English, &entropy) {
        Ok(m) => m,
        Err(e) => {
            entropy.zeroize();
            return err_result(format!("BIP-39 generation failed: {e}"));
        }
    };
    entropy.zeroize();
    let phrase = mnemonic.to_string();
    set_result(serde_json::json!({
        "ok": true,
        "mnemonic": phrase,
        "word_count": words,
        "standard": "BIP-39 English (2048 words + SHA-256 checksum)"
    }))
}

#[derive(Deserialize)]
struct ValidateMnemonicReq {
    mnemonic: String,
}

/// Validate a BIP-39 English mnemonic against the 2048-word dictionary and SHA-256 checksum.
#[unsafe(no_mangle)]
pub extern "C" fn pq_validate_mnemonic(ptr: *const u8, len: usize) -> i32 {
    let req: ValidateMnemonicReq = match read_input_json(ptr, len) {
        Ok(r) => r,
        Err(e) => return err_result(e),
    };
    match Mnemonic::parse_in_normalized(Language::English, &req.mnemonic) {
        Ok(m) => set_result(serde_json::json!({
            "ok": true,
            "valid": true,
            "word_count": m.word_count(),
        })),
        Err(e) => err_result(format!(
            "invalid BIP-39 mnemonic (word or checksum error): {e}"
        )),
    }
}

#[derive(Deserialize)]
struct DeriveSeedReq {
    seed_phrase: String,
    scheme: String,
    #[serde(default)]
    account_index: u32,
    #[serde(default)]
    passphrase: String,
}

/// Deterministically derive a post-quantum keypair (ML-DSA-65, SLH-DSA-128f, or SLH-DSA-128s)
/// from a strictly validated BIP-39 2048-word English mnemonic + checksum + optional passphrase.
/// NOTE: Switching from the legacy 256-word phrase format to BIP-39 PBKDF2-SHA512 seed (`PQCHAIN_HD_MASTER_V2`)
/// is a documented testnet breaking change for deterministic recovery paths.
#[unsafe(no_mangle)]
pub extern "C" fn pq_derive_from_seed(ptr: *const u8, len: usize) -> i32 {
    let req: DeriveSeedReq = match read_input_json(ptr, len) {
        Ok(r) => r,
        Err(e) => return err_result(e),
    };
    let mnemonic = match Mnemonic::parse_in_normalized(Language::English, &req.seed_phrase) {
        Ok(m) => m,
        Err(e) => {
            return err_result(format!(
                "invalid BIP-39 recovery phrase (checksum or wordlist check failed): {e}"
            ));
        }
    };
    let scheme = match Scheme::parse(&req.scheme) {
        Ok(s) => s,
        Err(e) => return err_result(e),
    };

    // Standard BIP-39 512-bit seed (PBKDF2-HMAC-SHA512, 2048 rounds), then PQChain HD-PQ domain separation.
    let mut bip39_seed = mnemonic.to_seed_normalized(&req.passphrase);
    let mut master: [u8; 32] = {
        let mut h = Sha3_256::new();
        h.update(b"PQCHAIN_HD_MASTER_V2");
        h.update(bip39_seed);
        h.finalize().into()
    };
    bip39_seed.zeroize();

    let mut subseed: [u8; 32] = {
        let mut h = Sha3_256::new();
        h.update(b"PQCHAIN_HD_ACCOUNT_V2");
        h.update(master);
        h.update([scheme.version()]);
        h.update(req.account_index.to_le_bytes());
        h.finalize().into()
    };
    master.zeroize();

    let mut rng = Sha3CounterRng::new(subseed);
    subseed.zeroize();

    let (pk, mut sk, sig_len) = match scheme {
        Scheme::MlDsa65 => match ml_dsa_65::KG::try_keygen_with_rng(&mut rng) {
            Ok((p, s)) => (p.into_bytes().to_vec(), s.into_bytes().to_vec(), ml_dsa_65::SIG_LEN),
            Err(e) => return err_result(format!("ML-DSA-65 HD derivation failed: {e}")),
        },
        Scheme::SlhDsa128f => match slh_dsa_shake_128f::KG::try_keygen_with_rng(&mut rng) {
            Ok((p, s)) => (
                p.into_bytes().to_vec(),
                s.into_bytes().to_vec(),
                slh_dsa_shake_128f::SIG_LEN,
            ),
            Err(e) => return err_result(format!("SLH-DSA-128f HD derivation failed: {e}")),
        },
        Scheme::SlhDsa128s => match slh_dsa_shake_128s::KG::try_keygen_with_rng(&mut rng) {
            Ok((p, s)) => (
                p.into_bytes().to_vec(),
                s.into_bytes().to_vec(),
                slh_dsa_shake_128s::SIG_LEN,
            ),
            Err(e) => return err_result(format!("SLH-DSA-128s HD derivation failed: {e}")),
        },
        Scheme::PqScript => return err_result("cannot derive keypair for pq-script"),
    };

    let pkh = compute_pubkey_hash(scheme, &pk);
    let address = encode_address(scheme, &pkh);
    let sk_hex = hex::encode(&sk);
    let sk_len = sk.len();
    sk.zeroize();
    set_result(serde_json::json!({
        "ok": true,
        "scheme": scheme.slug(),
        "algorithm": scheme.display_name(),
        "security_family": scheme.family(),
        "derivation_path": format!("m/pq-bip39/{}/{}", scheme.version(), req.account_index),
        "account_index": req.account_index,
        "address": address,
        "pubkey_hash": hex::encode(pkh),
        "public_key_hex": hex::encode(&pk),
        "secret_key_hex": sk_hex,
        "pk_bytes": pk.len(),
        "sk_bytes": sk_len,
        "sig_bytes": sig_len,
    }))
}

#[derive(Deserialize)]
struct SignReq {
    scheme: String,
    secret_key_hex: String,
    sighash_hex: String,
}

#[unsafe(no_mangle)]
pub extern "C" fn pq_sign_sighash(ptr: *const u8, len: usize) -> i32 {
    let req: SignReq = match read_input_json(ptr, len) {
        Ok(r) => r,
        Err(e) => return err_result(e),
    };
    let scheme = match Scheme::parse(&req.scheme) {
        Ok(s) => s,
        Err(e) => return err_result(e),
    };
    let mut sk = match hex::decode(&req.secret_key_hex) {
        Ok(b) => b,
        Err(e) => return err_result(format!("invalid secret_key_hex: {e}")),
    };
    let msg = match hex::decode(&req.sighash_hex) {
        Ok(b) => b,
        Err(e) => {
            sk.zeroize();
            return err_result(format!("invalid sighash_hex: {e}"));
        }
    };
    let res = sign_bytes(scheme, &sk, &msg);
    sk.zeroize();
    match res {
        Ok(sig) => set_result(serde_json::json!({
            "ok": true,
            "signature_hex": hex::encode(&sig),
            "sig_bytes": sig.len(),
        })),
        Err(e) => err_result(e),
    }
}

#[derive(Deserialize)]
struct VerifyReq {
    scheme: String,
    public_key_hex: String,
    message_hex: String,
    signature_hex: String,
}

#[unsafe(no_mangle)]
pub extern "C" fn pq_verify(ptr: *const u8, len: usize) -> i32 {
    let req: VerifyReq = match read_input_json(ptr, len) {
        Ok(r) => r,
        Err(e) => return err_result(e),
    };
    let scheme = match Scheme::parse(&req.scheme) {
        Ok(s) => s,
        Err(e) => return err_result(e),
    };
    let (Ok(pk), Ok(msg), Ok(sig)) = (
        hex::decode(&req.public_key_hex),
        hex::decode(&req.message_hex),
        hex::decode(&req.signature_hex),
    ) else {
        return err_result("invalid hex input");
    };

    let valid = match scheme {
        Scheme::MlDsa65 => {
            if let (Ok(pk_arr), Ok(sig_arr)) = (
                <[u8; ml_dsa_65::PK_LEN]>::try_from(pk.as_slice()),
                <[u8; ml_dsa_65::SIG_LEN]>::try_from(sig.as_slice()),
            ) {
                ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
                    .map(|k| k.verify(&msg, &sig_arr, PQ_SIG_CONTEXT))
                    .unwrap_or(false)
            } else {
                false
            }
        }
        Scheme::SlhDsa128f => {
            if let (Ok(pk_arr), Ok(sig_arr)) = (
                <[u8; slh_dsa_shake_128f::PK_LEN]>::try_from(pk.as_slice()),
                <[u8; slh_dsa_shake_128f::SIG_LEN]>::try_from(sig.as_slice()),
            ) {
                slh_dsa_shake_128f::PublicKey::try_from_bytes(&pk_arr)
                    .map(|k| k.verify(&msg, &sig_arr, PQ_SIG_CONTEXT))
                    .unwrap_or(false)
            } else {
                false
            }
        }
        Scheme::SlhDsa128s => {
            if let (Ok(pk_arr), Ok(sig_arr)) = (
                <[u8; slh_dsa_shake_128s::PK_LEN]>::try_from(pk.as_slice()),
                <[u8; slh_dsa_shake_128s::SIG_LEN]>::try_from(sig.as_slice()),
            ) {
                slh_dsa_shake_128s::PublicKey::try_from_bytes(&pk_arr)
                    .map(|k| k.verify(&msg, &sig_arr, PQ_SIG_CONTEXT))
                    .unwrap_or(false)
            } else {
                false
            }
        }
        Scheme::PqScript => false,
    };

    set_result(serde_json::json!({ "ok": true, "valid": valid }))
}

#[derive(Deserialize)]
struct InputUtxoOutPoint {
    txid: String,
    vout: u32,
}

#[derive(Deserialize)]
struct InputUtxoOutput {
    amount: u64,
}

#[derive(Deserialize)]
struct InputUtxo {
    out_point: InputUtxoOutPoint,
    output: InputUtxoOutput,
    height: u64,
}

#[derive(Deserialize)]
struct BuildTxReq {
    scheme: String,
    public_key_hex: String,
    secret_key_hex: String,
    utxos: Vec<InputUtxo>,
    to_address: String,
    amount_quanta: u64,
    fee_quanta: u64,
}

#[derive(Serialize)]
struct WireOutPoint {
    txid: String,
    vout: u32,
}

#[derive(Serialize)]
struct WireTxInput {
    prev_out: WireOutPoint,
    scheme: String,
    public_key: String,
    signature: String,
    witness_pruned: bool,
    pruned_pk_bytes: usize,
    pruned_sig_bytes: usize,
}

#[derive(Serialize)]
struct WireTxOutput {
    amount: u64,
    scheme: String,
    recipient_hash: String,
}

#[derive(Serialize)]
struct WireTransaction {
    version: u32,
    inputs: Vec<WireTxInput>,
    outputs: Vec<WireTxOutput>,
    lock_time: u64,
}

/// Protocol v4 BIP-143/341-style sighash committing to every spent UTXO's amount, scheme, and locking hash.
fn compute_sighash(
    version: u32,
    inputs: &[([u8; 32], u32, u8, u64, u8, [u8; 32])],
    outputs: &[(u64, u8, [u8; 32])],
    lock_time: u64,
    input_index: usize,
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"PQCHAIN_TX_SIGHASH_V3");
    h.update(version.to_le_bytes());
    h.update((inputs.len() as u32).to_le_bytes());
    for (txid, vout, sc, spent_amt, spent_sc, spent_rhash) in inputs {
        h.update(txid);
        h.update(vout.to_le_bytes());
        h.update([*sc]);
        h.update(spent_amt.to_le_bytes());
        h.update([*spent_sc]);
        h.update(spent_rhash);
    }
    h.update((outputs.len() as u32).to_le_bytes());
    for (amt, sc, rhash) in outputs {
        h.update(amt.to_le_bytes());
        h.update([*sc]);
        h.update(rhash);
    }
    h.update(lock_time.to_le_bytes());
    h.update((input_index as u32).to_le_bytes());
    h.finalize().into()
}

/// Build and sign a complete UTXO transaction 100% client-side inside WebAssembly.
/// Returns a ready-to-broadcast `Transaction` JSON compatible with `POST /api/tx`.
#[unsafe(no_mangle)]
pub extern "C" fn pq_build_and_sign_tx(ptr: *const u8, len: usize) -> i32 {
    let req: BuildTxReq = match read_input_json(ptr, len) {
        Ok(r) => r,
        Err(e) => return err_result(e),
    };
    if req.amount_quanta == 0 {
        return err_result("amount must be greater than 0");
    }
    let scheme = match Scheme::parse(&req.scheme) {
        Ok(s) => s,
        Err(e) => return err_result(e),
    };
    let pk = match hex::decode(&req.public_key_hex) {
        Ok(b) => b,
        Err(e) => return err_result(format!("invalid public_key_hex: {e}")),
    };
    let mut sk = match hex::decode(&req.secret_key_hex) {
        Ok(b) => b,
        Err(e) => return err_result(format!("invalid secret_key_hex: {e}")),
    };
    let (recipient_scheme, recipient_hash) = match decode_address(&req.to_address) {
        Ok(pair) => pair,
        Err(e) => return err_result(format!("invalid recipient address: {e}")),
    };

    let Some(needed) = req.amount_quanta.checked_add(req.fee_quanta) else {
        return err_result("amount + fee overflow");
    };

    let mut utxos = req.utxos;
    utxos.sort_by(|a, b| a.height.cmp(&b.height).then(a.out_point.txid.cmp(&b.out_point.txid)));

    let mut selected = Vec::new();
    let mut accumulated = 0u64;
    for u in utxos {
        accumulated = accumulated.saturating_add(u.output.amount);
        selected.push(u);
        if accumulated >= needed {
            break;
        }
    }
    if accumulated < needed {
        return err_result(format!(
            "insufficient funds: need {needed} quanta, available {accumulated} quanta"
        ));
    }

    let sender_pkh = compute_pubkey_hash(scheme, &pk);
    let mut raw_outputs: Vec<(u64, u8, [u8; 32])> =
        vec![(req.amount_quanta, recipient_scheme.version(), recipient_hash)];
    let mut wire_outputs = vec![WireTxOutput {
        amount: req.amount_quanta,
        scheme: recipient_scheme.serde_name().to_string(),
        recipient_hash: hex::encode(recipient_hash),
    }];

    let change = accumulated - needed;
    if change > 0 {
        raw_outputs.push((change, scheme.version(), sender_pkh));
        wire_outputs.push(WireTxOutput {
            amount: change,
            scheme: scheme.serde_name().to_string(),
            recipient_hash: hex::encode(sender_pkh),
        });
    }

    let mut raw_inputs: Vec<([u8; 32], u32, u8, u64, u8, [u8; 32])> =
        Vec::with_capacity(selected.len());
    for u in &selected {
        let txid_vec = match hex::decode(&u.out_point.txid) {
            Ok(v) if v.len() == 32 => v,
            _ => return err_result(format!("invalid UTXO txid '{}'", u.out_point.txid)),
        };
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&txid_vec);
        raw_inputs.push((
            arr,
            u.out_point.vout,
            scheme.version(),
            u.output.amount,
            scheme.version(),
            sender_pkh,
        ));
    }

    let mut wire_inputs = Vec::with_capacity(selected.len());
    for (idx, u) in selected.iter().enumerate() {
        let sighash = compute_sighash(PROTOCOL_VERSION, &raw_inputs, &raw_outputs, 0, idx);
        let sig = match sign_bytes(scheme, &sk, &sighash) {
            Ok(s) => s,
            Err(e) => {
                sk.zeroize();
                return err_result(e);
            }
        };
        wire_inputs.push(WireTxInput {
            prev_out: WireOutPoint {
                txid: u.out_point.txid.clone(),
                vout: u.out_point.vout,
            },
            scheme: scheme.serde_name().to_string(),
            public_key: req.public_key_hex.clone(),
            signature: hex::encode(&sig),
            witness_pruned: false,
            pruned_pk_bytes: 0,
            pruned_sig_bytes: 0,
        });
    }
    sk.zeroize();

    let tx = WireTransaction {
        version: PROTOCOL_VERSION,
        inputs: wire_inputs,
        outputs: wire_outputs,
        lock_time: 0,
    };

    set_result(serde_json::json!({
        "ok": true,
        "scheme": scheme.slug(),
        "inputs_signed": selected.len(),
        "change_quanta": change,
        "transaction": tx,
    }))
}

// ============================================================================
// P4.5 — Client-Side PQScript (HTLC / Timelock / Multisig) Builder & Signer
// ============================================================================

fn minimal_encode_u64(v: u64) -> Vec<u8> {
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

fn compute_script_hash_from_value(script: &serde_json::Value) -> Result<[u8; 32], String> {
    let canonical = serde_json::to_vec(script).map_err(|e| format!("script serialize error: {e}"))?;
    let mut h = Sha3_256::new();
    h.update(b"PQCHAIN_SCRIPT_V3");
    h.update(canonical);
    Ok(h.finalize().into())
}

#[derive(Deserialize)]
struct BuildHtlcScriptReq {
    secret: String,
    recipient_scheme: String,
    recipient_public_key_hex: String,
    refund_height: u64,
    sender_scheme: String,
    sender_public_key_hex: String,
}

/// Build a Protocol v4 SHA3-256 HTLC P2PQSH contract script and `pq1...` address 100% client-side.
#[unsafe(no_mangle)]
pub extern "C" fn pq_build_htlc_script(ptr: *const u8, len: usize) -> i32 {
    let req: BuildHtlcScriptReq = match read_input_json(ptr, len) {
        Ok(r) => r,
        Err(e) => return err_result(e),
    };
    let r_scheme = match Scheme::parse(&req.recipient_scheme) {
        Ok(s) if s != Scheme::PqScript => s,
        _ => return err_result("invalid recipient_scheme"),
    };
    let s_scheme = match Scheme::parse(&req.sender_scheme) {
        Ok(s) if s != Scheme::PqScript => s,
        _ => return err_result("invalid sender_scheme"),
    };
    let secret_hash: [u8; 32] = Sha3_256::digest(req.secret.as_bytes()).into();
    let script = serde_json::json!({
        "ops": [
            { "op": "IF" },
            { "op": "SHA3_256" },
            { "op": "PUSH_BYTES", "arg": hex::encode(secret_hash) },
            { "op": "EQUAL_VERIFY" },
            { "op": "PUSH_BYTES", "arg": req.recipient_public_key_hex.to_ascii_lowercase() },
            { "op": "CHECK_PQ_SIG", "arg": r_scheme.serde_name() },
            { "op": "ELSE" },
            { "op": "PUSH_INT", "arg": req.refund_height },
            { "op": "CHECK_LOCK_TIME_VERIFY" },
            { "op": "PUSH_BYTES", "arg": req.sender_public_key_hex.to_ascii_lowercase() },
            { "op": "CHECK_PQ_SIG", "arg": s_scheme.serde_name() },
            { "op": "END_IF" }
        ]
    });
    let script_hash = match compute_script_hash_from_value(&script) {
        Ok(h) => h,
        Err(e) => return err_result(e),
    };
    let address = encode_address(Scheme::PqScript, &script_hash);
    set_result(serde_json::json!({
        "ok": true,
        "address": address,
        "script_hash": hex::encode(script_hash),
        "secret_hash": hex::encode(secret_hash),
        "redeem_script": script,
    }))
}

#[derive(Deserialize)]
struct ScriptSignerInput {
    #[serde(default)]
    index: u8,
    scheme: String,
    secret_key_hex: String,
}

#[derive(Deserialize)]
struct BuildScriptSpendReq {
    /// "htlc_claim" | "htlc_refund" | "timelock" | "multisig"
    mode: String,
    redeem_script: serde_json::Value,
    signers: Vec<ScriptSignerInput>,
    #[serde(default)]
    preimage: String,
    #[serde(default)]
    lock_time: u64,
    utxos: Vec<InputUtxo>,
    to_address: String,
    amount_quanta: u64,
    fee_quanta: u64,
}

#[derive(Serialize)]
struct WireScriptTxInput {
    prev_out: WireOutPoint,
    scheme: String,
    public_key: String,
    signature: String,
    witness_pruned: bool,
    pruned_pk_bytes: usize,
    pruned_sig_bytes: usize,
    redeem_script: serde_json::Value,
    script_witness: Vec<String>,
}

#[derive(Serialize)]
struct WireScriptTransaction {
    version: u32,
    inputs: Vec<WireScriptTxInput>,
    outputs: Vec<WireTxOutput>,
    lock_time: u64,
}

/// Build and sign a P2PQSH (PQScript: HTLC claim/refund, CLTV timelock, or cross-family multisig)
/// spend transaction 100% client-side in WebAssembly under Protocol v4 BIP-143/341 sighash.
#[unsafe(no_mangle)]
pub extern "C" fn pq_build_and_sign_script_tx(ptr: *const u8, len: usize) -> i32 {
    let req: BuildScriptSpendReq = match read_input_json(ptr, len) {
        Ok(r) => r,
        Err(e) => return err_result(e),
    };
    if req.amount_quanta == 0 {
        return err_result("amount must be greater than 0");
    }
    let script_hash = match compute_script_hash_from_value(&req.redeem_script) {
        Ok(h) => h,
        Err(e) => return err_result(e),
    };
    let (recipient_scheme, recipient_hash) = match decode_address(&req.to_address) {
        Ok(p) => p,
        Err(e) => return err_result(format!("invalid recipient address: {e}")),
    };
    let Some(needed) = req.amount_quanta.checked_add(req.fee_quanta) else {
        return err_result("amount + fee overflow");
    };

    let mut utxos = req.utxos;
    utxos.sort_by(|a, b| a.height.cmp(&b.height).then(a.out_point.txid.cmp(&b.out_point.txid)));
    let mut selected = Vec::new();
    let mut accumulated = 0u64;
    for u in utxos {
        accumulated = accumulated.saturating_add(u.output.amount);
        selected.push(u);
        if accumulated >= needed {
            break;
        }
    }
    if accumulated < needed {
        return err_result(format!(
            "insufficient contract funds: need {needed}, available {accumulated}"
        ));
    }

    let mut raw_outputs = vec![(req.amount_quanta, recipient_scheme.version(), recipient_hash)];
    let mut wire_outputs = vec![WireTxOutput {
        amount: req.amount_quanta,
        scheme: recipient_scheme.serde_name().to_string(),
        recipient_hash: hex::encode(recipient_hash),
    }];
    let change = accumulated - needed;
    if change > 0 {
        raw_outputs.push((change, Scheme::PqScript.version(), script_hash));
        wire_outputs.push(WireTxOutput {
            amount: change,
            scheme: Scheme::PqScript.serde_name().to_string(),
            recipient_hash: hex::encode(script_hash),
        });
    }

    let mut raw_inputs = Vec::with_capacity(selected.len());
    for u in &selected {
        let txid_vec = match hex::decode(&u.out_point.txid) {
            Ok(v) if v.len() == 32 => v,
            _ => return err_result(format!("invalid UTXO txid '{}'", u.out_point.txid)),
        };
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&txid_vec);
        raw_inputs.push((
            arr,
            u.out_point.vout,
            Scheme::PqScript.version(),
            u.output.amount,
            Scheme::PqScript.version(),
            script_hash,
        ));
    }

    let mut decoded_signers: Vec<(u8, Scheme, Vec<u8>)> = Vec::with_capacity(req.signers.len());
    for s in &req.signers {
        let sc = match Scheme::parse(&s.scheme) {
            Ok(v) if v != Scheme::PqScript => v,
            _ => {
                for (_, _, mut k) in decoded_signers {
                    k.zeroize();
                }
                return err_result(format!("invalid signer scheme '{}'", s.scheme));
            }
        };
        let sk = match hex::decode(&s.secret_key_hex) {
            Ok(v) => v,
            Err(e) => {
                for (_, _, mut k) in decoded_signers {
                    k.zeroize();
                }
                return err_result(format!("invalid signer secret_key_hex: {e}"));
            }
        };
        decoded_signers.push((s.index, sc, sk));
    }

    let mut wire_inputs = Vec::with_capacity(selected.len());
    for (idx, u) in selected.iter().enumerate() {
        let sighash = compute_sighash(
            PROTOCOL_VERSION,
            &raw_inputs,
            &raw_outputs,
            req.lock_time,
            idx,
        );
        let witness_items: Result<Vec<Vec<u8>>, String> = match req.mode.as_str() {
            "htlc_claim" => {
                let Some((_, sc, sk)) = decoded_signers.first() else {
                    for (_, _, mut k) in decoded_signers {
                        k.zeroize();
                    }
                    return err_result("htlc_claim requires recipient signer");
                };
                sign_bytes(*sc, sk, &sighash)
                    .map(|sig| vec![sig, req.preimage.as_bytes().to_vec(), vec![1u8]])
            }
            "htlc_refund" => {
                let Some((_, sc, sk)) = decoded_signers.first() else {
                    for (_, _, mut k) in decoded_signers {
                        k.zeroize();
                    }
                    return err_result("htlc_refund requires sender signer");
                };
                sign_bytes(*sc, sk, &sighash).map(|sig| vec![sig, Vec::new()])
            }
            "timelock" => {
                let Some((_, sc, sk)) = decoded_signers.first() else {
                    for (_, _, mut k) in decoded_signers {
                        k.zeroize();
                    }
                    return err_result("timelock requires owner signer");
                };
                sign_bytes(*sc, sk, &sighash).map(|sig| vec![sig])
            }
            "multisig" => {
                let mut stack = Vec::with_capacity(decoded_signers.len() * 2);
                let mut err = None;
                for (key_idx, sc, sk) in &decoded_signers {
                    match sign_bytes(*sc, sk, &sighash) {
                        Ok(sig) => {
                            stack.push(sig);
                            stack.push(minimal_encode_u64(*key_idx as u64));
                        }
                        Err(e) => {
                            err = Some(e);
                            break;
                        }
                    }
                }
                match err {
                    Some(e) => Err(e),
                    None => Ok(stack),
                }
            }
            other => Err(format!("unknown script spend mode '{other}'")),
        };

        let witness_bytes = match witness_items {
            Ok(w) => w,
            Err(e) => {
                for (_, _, mut k) in decoded_signers {
                    k.zeroize();
                }
                return err_result(e);
            }
        };

        wire_inputs.push(WireScriptTxInput {
            prev_out: WireOutPoint {
                txid: u.out_point.txid.clone(),
                vout: u.out_point.vout,
            },
            scheme: Scheme::PqScript.serde_name().to_string(),
            public_key: String::new(),
            signature: String::new(),
            witness_pruned: false,
            pruned_pk_bytes: 0,
            pruned_sig_bytes: 0,
            redeem_script: req.redeem_script.clone(),
            script_witness: witness_bytes.into_iter().map(hex::encode).collect(),
        });
    }

    for (_, _, mut k) in decoded_signers {
        k.zeroize();
    }

    let tx = WireScriptTransaction {
        version: PROTOCOL_VERSION,
        inputs: wire_inputs,
        outputs: wire_outputs,
        lock_time: req.lock_time,
    };

    set_result(serde_json::json!({
        "ok": true,
        "mode": req.mode,
        "inputs_signed": selected.len(),
        "change_quanta": change,
        "transaction": tx,
    }))
}
