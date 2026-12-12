use crate::error::{PqChainError, Result};
use crate::types::Hash256;
use bech32::{Bech32m, Hrp};
use bip39::{Language, Mnemonic};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce, aead::Aead};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::ml_dsa_65;
use fips204::traits::{
    KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier,
};
use fips205::traits::{
    KeyGen as SlhKeyGen, SerDes as SlhSerDes, Signer as SlhSigner, Verifier as SlhVerifier,
};
use fips205::{slh_dsa_shake_128f, slh_dsa_shake_128s};
use rand_core::{CryptoRng, Error as RngError, OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::fmt;
use std::time::Instant;
use zeroize::Zeroize;

pub const ML_DSA_65_PK_LEN: usize = ml_dsa_65::PK_LEN;
pub const ML_DSA_65_SK_LEN: usize = ml_dsa_65::SK_LEN;
pub const ML_DSA_65_SIG_LEN: usize = ml_dsa_65::SIG_LEN;

pub const SLH_DSA_128F_PK_LEN: usize = slh_dsa_shake_128f::PK_LEN;
pub const SLH_DSA_128F_SK_LEN: usize = slh_dsa_shake_128f::SK_LEN;
pub const SLH_DSA_128F_SIG_LEN: usize = slh_dsa_shake_128f::SIG_LEN;

pub const SLH_DSA_128S_PK_LEN: usize = slh_dsa_shake_128s::PK_LEN;
pub const SLH_DSA_128S_SK_LEN: usize = slh_dsa_shake_128s::SK_LEN;
pub const SLH_DSA_128S_SIG_LEN: usize = slh_dsa_shake_128s::SIG_LEN;

pub const ML_KEM_768_EK_LEN: usize = ml_kem_768::EK_LEN;
pub const ML_KEM_768_CT_LEN: usize = ml_kem_768::CT_LEN;

pub const ADDRESS_HRP: &str = "pq";
/// Protocol v4 transaction signing context (paired with BIP-143/341-style `PQCHAIN_TX_SIGHASH_V3`).
pub const PQ_SIG_CONTEXT: &[u8] = b"pqchain-tx-sig-v3";
/// Legacy v2/v3 transaction signing context (retained only for negative compatibility tests).
pub const PQ_SIG_CONTEXT_V2: &[u8] = b"pqchain-tx-sig-v2";
pub const PQ_P2P_HANDSHAKE_DOMAIN: &[u8] = b"PQCHAIN_P2P_HANDSHAKE_V1";
pub const PQ_P2P_HANDSHAKE_CTX: &[u8] = b"pqchain-p2p-handshake-v1";
pub const PQ_NODE_ID_DOMAIN: &[u8] = b"PQCHAIN_NODE_ID_V1";
const PQ_NODE_KEY_KDF_DOMAIN: &[u8] = b"PQCHAIN_NODE_KEY_KDF_V1";
const PQ_NODE_KEY_KDF_ROUNDS: usize = 50_000;

/// Post-quantum signature algorithms supported natively by PQChain's crypto-agile UTXO layer.
///
/// Each variant maps to a 1-byte version tag embedded in `pq1...` Bech32m addresses,
/// `TxOutput`, `TxInput`, and `sighash` commitments, preventing cross-scheme downgrade attacks.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "kebab-case")]
pub enum SignatureScheme {
    /// NIST FIPS 204 (Dilithium3) — fast module-lattice signatures for everyday transactions.
    #[default]
    MlDsa65,
    /// NIST FIPS 205 (SPHINCS+-SHAKE-128f) — fast stateless hash-based signatures (zero lattice assumptions).
    SlhDsaShake128f,
    /// NIST FIPS 205 (SPHINCS+-SHAKE-128s) — compact stateless hash-based signatures for cold-storage vaults.
    SlhDsaShake128s,
    /// Pay-to-Post-Quantum-Script-Hash (P2PQSH) — stack-based smart contract VM (multisig, CLTV timelocks, SHA3 HTLCs).
    PqScript,
}

impl SignatureScheme {
    /// Concrete signature algorithms that can hold keypairs and sign transactions.
    pub const SIGNING_SCHEMES: [SignatureScheme; 3] = [
        SignatureScheme::MlDsa65,
        SignatureScheme::SlhDsaShake128f,
        SignatureScheme::SlhDsaShake128s,
    ];

    /// All UTXO locking types (signing schemes + P2PQSH smart contract scripts).
    pub const ALL: [SignatureScheme; 4] = [
        SignatureScheme::MlDsa65,
        SignatureScheme::SlhDsaShake128f,
        SignatureScheme::SlhDsaShake128s,
        SignatureScheme::PqScript,
    ];

    pub fn is_signing_scheme(self) -> bool {
        !matches!(self, Self::PqScript)
    }

    pub fn version_byte(self) -> u8 {
        match self {
            Self::MlDsa65 => 0x01,
            Self::SlhDsaShake128f => 0x02,
            Self::SlhDsaShake128s => 0x03,
            Self::PqScript => 0x04,
        }
    }

    pub fn from_version_byte(v: u8) -> Result<Self> {
        match v {
            0x01 => Ok(Self::MlDsa65),
            0x02 => Ok(Self::SlhDsaShake128f),
            0x03 => Ok(Self::SlhDsaShake128s),
            0x04 => Ok(Self::PqScript),
            other => Err(PqChainError::InvalidAddress(format!(
                "unsupported crypto-agility address version 0x{other:02x}"
            ))),
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ml-dsa-65",
            Self::SlhDsaShake128f => "slh-dsa-128f",
            Self::SlhDsaShake128s => "slh-dsa-128s",
            Self::PqScript => "pq-script",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ML-DSA-65 (NIST FIPS 204)",
            Self::SlhDsaShake128f => "SLH-DSA-SHAKE-128f (NIST FIPS 205)",
            Self::SlhDsaShake128s => "SLH-DSA-SHAKE-128s (NIST FIPS 205)",
            Self::PqScript => "PQScript (P2PQSH Smart Contract)",
        }
    }

    pub fn security_family(self) -> &'static str {
        match self {
            Self::MlDsa65 => "Module-Lattice (MLWE/MSIS)",
            Self::SlhDsaShake128f | Self::SlhDsaShake128s => "Stateless Hash-Based (SHAKE256)",
            Self::PqScript => "Programmable PQ VM (Multisig / CLTV / HTLC)",
        }
    }

    pub fn pk_len(self) -> usize {
        match self {
            Self::MlDsa65 => ML_DSA_65_PK_LEN,
            Self::SlhDsaShake128f => SLH_DSA_128F_PK_LEN,
            Self::SlhDsaShake128s => SLH_DSA_128S_PK_LEN,
            Self::PqScript => 0,
        }
    }

    pub fn sk_len(self) -> usize {
        match self {
            Self::MlDsa65 => ML_DSA_65_SK_LEN,
            Self::SlhDsaShake128f => SLH_DSA_128F_SK_LEN,
            Self::SlhDsaShake128s => SLH_DSA_128S_SK_LEN,
            Self::PqScript => 0,
        }
    }

    pub fn sig_len(self) -> usize {
        match self {
            Self::MlDsa65 => ML_DSA_65_SIG_LEN,
            Self::SlhDsaShake128f => SLH_DSA_128F_SIG_LEN,
            Self::SlhDsaShake128s => SLH_DSA_128S_SIG_LEN,
            Self::PqScript => 0,
        }
    }

    pub fn parse_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ml-dsa-65" | "ml_dsa_65" | "mldsa65" | "dilithium" | "dilithium3" | "fips204" => {
                Ok(Self::MlDsa65)
            }
            "slh-dsa-128f" | "slh-dsa-shake-128f" | "slh_dsa_128f" | "sphincs" | "sphincs-128f"
            | "fips205" => Ok(Self::SlhDsaShake128f),
            "slh-dsa-128s" | "slh-dsa-shake-128s" | "slh_dsa_128s" | "sphincs-128s" => {
                Ok(Self::SlhDsaShake128s)
            }
            other => Err(PqChainError::Crypto(format!(
                "unknown signature scheme '{other}' (expected ml-dsa-65, slh-dsa-128f, or slh-dsa-128s)"
            ))),
        }
    }
}

impl fmt::Display for SignatureScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_name())
    }
}

/// Deterministic SHA3-256 counter-mode DRBG for Hierarchical Post-Quantum (HD-PQ) key derivation.
/// Identical to `wasm-wallet` so CLI and browser wallets restore byte-for-byte identical keys and
/// `pq1...` addresses from the same 24-word BIP-39 recovery phrase.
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

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), RngError> {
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

/// Generate a standard 24-word BIP-39 English recovery phrase (256-bit OS entropy + SHA-256 checksum).
pub fn generate_bip39_mnemonic_24() -> Result<String> {
    let mut entropy = [0u8; 32];
    OsRng.fill_bytes(&mut entropy);
    let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy)
        .map_err(|e| PqChainError::Crypto(format!("BIP-39 mnemonic generation failed: {e}")));
    entropy.zeroize();
    Ok(mnemonic?.to_string())
}

/// Deterministically derive a post-quantum keypair (`ML-DSA-65`, `SLH-DSA-128f`, or `SLH-DSA-128s`)
/// from a strictly validated BIP-39 English recovery phrase (`m/pq-bip39/{scheme}/{account_index}`).
///
/// Produces byte-for-byte identical keys and `pq1...` addresses as `wasm-wallet` (`pq_derive_from_seed`).
pub fn derive_keypair_from_bip39(
    mnemonic_phrase: &str,
    scheme: SignatureScheme,
    account_index: u32,
    passphrase: &str,
) -> Result<PqKeypair> {
    let mut normalized_phrase = mnemonic_phrase
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>()
        .join(" ");
    let mnemonic =
        Mnemonic::parse_in_normalized(Language::English, &normalized_phrase).map_err(|e| {
            PqChainError::Wallet(format!(
                "invalid BIP-39 recovery phrase (check spelling/word count/checksum): {e}"
            ))
        });
    normalized_phrase.zeroize();
    let mnemonic = mnemonic?;

    let mut bip39_seed = mnemonic.to_seed_normalized(passphrase);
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
        h.update([scheme.version_byte()]);
        h.update(account_index.to_le_bytes());
        h.finalize().into()
    };
    master.zeroize();

    let mut rng = Sha3CounterRng::new(subseed);
    subseed.zeroize();

    match scheme {
        SignatureScheme::MlDsa65 => {
            let (pk, sk) = ml_dsa_65::KG::try_keygen_with_rng(&mut rng)
                .map_err(|e| PqChainError::Crypto(format!("ML-DSA-65 HD keygen failed: {e}")))?;
            Ok(PqKeypair {
                scheme,
                public_key: pk.into_bytes().to_vec(),
                secret_key: sk.into_bytes().to_vec(),
            })
        }
        SignatureScheme::SlhDsaShake128f => {
            let (pk, sk) = slh_dsa_shake_128f::KG::try_keygen_with_rng(&mut rng).map_err(|e| {
                PqChainError::Crypto(format!("SLH-DSA-SHAKE-128f HD keygen failed: {e}"))
            })?;
            Ok(PqKeypair {
                scheme,
                public_key: pk.into_bytes().to_vec(),
                secret_key: sk.into_bytes().to_vec(),
            })
        }
        SignatureScheme::SlhDsaShake128s => {
            let (pk, sk) = slh_dsa_shake_128s::KG::try_keygen_with_rng(&mut rng).map_err(|e| {
                PqChainError::Crypto(format!("SLH-DSA-SHAKE-128s HD keygen failed: {e}"))
            })?;
            Ok(PqKeypair {
                scheme,
                public_key: pk.into_bytes().to_vec(),
                secret_key: sk.into_bytes().to_vec(),
            })
        }
        SignatureScheme::PqScript => Err(PqChainError::Crypto(
            "cannot derive a keypair for PqScript; use PqScript::multisig/timelock/htlc"
                .to_string(),
        )),
    }
}

/// Crypto-agile post-quantum signing keypair (ML-DSA-65 or SLH-DSA-SHAKE-128f/128s).
pub struct PqKeypair {
    pub scheme: SignatureScheme,
    pub public_key: Vec<u8>,
    pub secret_key: Vec<u8>,
}

impl Drop for PqKeypair {
    fn drop(&mut self) {
        self.secret_key.zeroize();
    }
}

impl PqKeypair {
    /// Generate a default ML-DSA-65 keypair.
    pub fn generate() -> Result<Self> {
        Self::generate_with_scheme(SignatureScheme::MlDsa65)
    }

    /// Generate a keypair for any supported post-quantum signature scheme.
    pub fn generate_with_scheme(scheme: SignatureScheme) -> Result<Self> {
        match scheme {
            SignatureScheme::MlDsa65 => {
                let (pk, sk) = ml_dsa_65::try_keygen()
                    .map_err(|e| PqChainError::Crypto(format!("ML-DSA-65 keygen failed: {e}")))?;
                Ok(Self {
                    scheme,
                    public_key: pk.into_bytes().to_vec(),
                    secret_key: sk.into_bytes().to_vec(),
                })
            }
            SignatureScheme::SlhDsaShake128f => {
                let (pk, sk) = slh_dsa_shake_128f::try_keygen().map_err(|e| {
                    PqChainError::Crypto(format!("SLH-DSA-SHAKE-128f keygen failed: {e}"))
                })?;
                Ok(Self {
                    scheme,
                    public_key: pk.into_bytes().to_vec(),
                    secret_key: sk.into_bytes().to_vec(),
                })
            }
            SignatureScheme::SlhDsaShake128s => {
                let (pk, sk) = slh_dsa_shake_128s::try_keygen().map_err(|e| {
                    PqChainError::Crypto(format!("SLH-DSA-SHAKE-128s keygen failed: {e}"))
                })?;
                Ok(Self {
                    scheme,
                    public_key: pk.into_bytes().to_vec(),
                    secret_key: sk.into_bytes().to_vec(),
                })
            }
            SignatureScheme::PqScript => Err(PqChainError::Crypto(
                "cannot generate a keypair for PqScript; use PqScript::multisig/timelock/htlc"
                    .to_string(),
            )),
        }
    }

    pub fn from_bytes(
        scheme: SignatureScheme,
        public_key: Vec<u8>,
        secret_key: Vec<u8>,
    ) -> Result<Self> {
        match scheme {
            SignatureScheme::MlDsa65 => {
                let pk_arr: [u8; ML_DSA_65_PK_LEN] =
                    public_key.as_slice().try_into().map_err(|_| {
                        PqChainError::Crypto(format!(
                            "invalid ML-DSA-65 pk length: expected {ML_DSA_65_PK_LEN}, got {}",
                            public_key.len()
                        ))
                    })?;
                let sk_arr: [u8; ML_DSA_65_SK_LEN] =
                    secret_key.as_slice().try_into().map_err(|_| {
                        PqChainError::Crypto(format!(
                            "invalid ML-DSA-65 sk length: expected {ML_DSA_65_SK_LEN}, got {}",
                            secret_key.len()
                        ))
                    })?;
                let _ = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|e| PqChainError::Crypto(format!("invalid ML-DSA-65 pk: {e}")))?;
                let _ = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
                    .map_err(|e| PqChainError::Crypto(format!("invalid ML-DSA-65 sk: {e}")))?;
            }
            SignatureScheme::SlhDsaShake128f => {
                let pk_arr: [u8; SLH_DSA_128F_PK_LEN] =
                    public_key.as_slice().try_into().map_err(|_| {
                        PqChainError::Crypto(format!(
                            "invalid SLH-DSA-128f pk length: expected {SLH_DSA_128F_PK_LEN}, got {}",
                            public_key.len()
                        ))
                    })?;
                let sk_arr: [u8; SLH_DSA_128F_SK_LEN] =
                    secret_key.as_slice().try_into().map_err(|_| {
                        PqChainError::Crypto(format!(
                            "invalid SLH-DSA-128f sk length: expected {SLH_DSA_128F_SK_LEN}, got {}",
                            secret_key.len()
                        ))
                    })?;
                let _ = slh_dsa_shake_128f::PublicKey::try_from_bytes(&pk_arr)
                    .map_err(|e| PqChainError::Crypto(format!("invalid SLH-DSA-128f pk: {e}")))?;
                let _ = slh_dsa_shake_128f::PrivateKey::try_from_bytes(&sk_arr)
                    .map_err(|e| PqChainError::Crypto(format!("invalid SLH-DSA-128f sk: {e}")))?;
            }
            SignatureScheme::SlhDsaShake128s => {
                let pk_arr: [u8; SLH_DSA_128S_PK_LEN] =
                    public_key.as_slice().try_into().map_err(|_| {
                        PqChainError::Crypto(format!(
                            "invalid SLH-DSA-128s pk length: expected {SLH_DSA_128S_PK_LEN}, got {}",
                            public_key.len()
                        ))
                    })?;
                let sk_arr: [u8; SLH_DSA_128S_SK_LEN] =
                    secret_key.as_slice().try_into().map_err(|_| {
                        PqChainError::Crypto(format!(
                            "invalid SLH-DSA-128s sk length: expected {SLH_DSA_128S_SK_LEN}, got {}",
                            secret_key.len()
                        ))
                    })?;
                let _ = slh_dsa_shake_128s::PublicKey::try_from_bytes(&pk_arr)
                    .map_err(|e| PqChainError::Crypto(format!("invalid SLH-DSA-128s pk: {e}")))?;
                let _ = slh_dsa_shake_128s::PrivateKey::try_from_bytes(&sk_arr)
                    .map_err(|e| PqChainError::Crypto(format!("invalid SLH-DSA-128s sk: {e}")))?;
            }
            SignatureScheme::PqScript => {
                return Err(PqChainError::Crypto(
                    "PqScript is a contract locking type, not a signing keypair".to_string(),
                ));
            }
        }
        Ok(Self {
            scheme,
            public_key,
            secret_key,
        })
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        self.sign_with_context(message, PQ_SIG_CONTEXT)
    }

    pub fn sign_with_context(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        match self.scheme {
            SignatureScheme::MlDsa65 => {
                let sk_arr: [u8; ML_DSA_65_SK_LEN] =
                    self.secret_key.as_slice().try_into().map_err(|_| {
                        PqChainError::Crypto("invalid ML-DSA-65 secret key length".to_string())
                    })?;
                let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr).map_err(|e| {
                    PqChainError::Crypto(format!("ML-DSA-65 sk decode failed: {e}"))
                })?;
                let sig = sk
                    .try_sign(message, context)
                    .map_err(|e| PqChainError::Crypto(format!("ML-DSA-65 sign failed: {e}")))?;
                Ok(sig.to_vec())
            }
            SignatureScheme::SlhDsaShake128f => {
                let sk_arr: [u8; SLH_DSA_128F_SK_LEN] =
                    self.secret_key.as_slice().try_into().map_err(|_| {
                        PqChainError::Crypto("invalid SLH-DSA-128f secret key length".to_string())
                    })?;
                let sk = slh_dsa_shake_128f::PrivateKey::try_from_bytes(&sk_arr).map_err(|e| {
                    PqChainError::Crypto(format!("SLH-DSA-128f sk decode failed: {e}"))
                })?;
                let sig = sk
                    .try_sign(message, context, true)
                    .map_err(|e| PqChainError::Crypto(format!("SLH-DSA-128f sign failed: {e}")))?;
                Ok(sig.to_vec())
            }
            SignatureScheme::SlhDsaShake128s => {
                let sk_arr: [u8; SLH_DSA_128S_SK_LEN] =
                    self.secret_key.as_slice().try_into().map_err(|_| {
                        PqChainError::Crypto("invalid SLH-DSA-128s secret key length".to_string())
                    })?;
                let sk = slh_dsa_shake_128s::PrivateKey::try_from_bytes(&sk_arr).map_err(|e| {
                    PqChainError::Crypto(format!("SLH-DSA-128s sk decode failed: {e}"))
                })?;
                let sig = sk
                    .try_sign(message, context, true)
                    .map_err(|e| PqChainError::Crypto(format!("SLH-DSA-128s sign failed: {e}")))?;
                Ok(sig.to_vec())
            }
            SignatureScheme::PqScript => Err(PqChainError::Crypto(
                "cannot sign directly with PqScript".to_string(),
            )),
        }
    }

    pub fn pubkey_hash(&self) -> Hash256 {
        pubkey_hash(self.scheme, &self.public_key)
    }

    pub fn address(&self) -> String {
        encode_address(self.scheme, &self.pubkey_hash())
    }
}

/// Verify a post-quantum signature under `scheme` (ML-DSA-65 or SLH-DSA-SHAKE-128f/128s).
pub fn verify_signature(
    scheme: SignatureScheme,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    verify_signature_with_context(scheme, public_key, message, signature, PQ_SIG_CONTEXT)
}

/// Verify a post-quantum signature under `scheme` using an explicit NIST domain context string.
pub fn verify_signature_with_context(
    scheme: SignatureScheme,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> bool {
    match scheme {
        SignatureScheme::MlDsa65 => {
            let Ok(pk_arr) = <[u8; ML_DSA_65_PK_LEN]>::try_from(public_key) else {
                return false;
            };
            let Ok(sig_arr) = <[u8; ML_DSA_65_SIG_LEN]>::try_from(signature) else {
                return false;
            };
            let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
                return false;
            };
            pk.verify(message, &sig_arr, context)
        }
        SignatureScheme::SlhDsaShake128f => {
            let Ok(pk_arr) = <[u8; SLH_DSA_128F_PK_LEN]>::try_from(public_key) else {
                return false;
            };
            let Ok(sig_arr) = <[u8; SLH_DSA_128F_SIG_LEN]>::try_from(signature) else {
                return false;
            };
            let Ok(pk) = slh_dsa_shake_128f::PublicKey::try_from_bytes(&pk_arr) else {
                return false;
            };
            pk.verify(message, &sig_arr, context)
        }
        SignatureScheme::SlhDsaShake128s => {
            let Ok(pk_arr) = <[u8; SLH_DSA_128S_PK_LEN]>::try_from(public_key) else {
                return false;
            };
            let Ok(sig_arr) = <[u8; SLH_DSA_128S_SIG_LEN]>::try_from(signature) else {
                return false;
            };
            let Ok(pk) = slh_dsa_shake_128s::PublicKey::try_from_bytes(&pk_arr) else {
                return false;
            };
            pk.verify(message, &sig_arr, context)
        }
        SignatureScheme::PqScript => false,
    }
}

/// Backwards-compatible convenience helper for ML-DSA-65 verification.
pub fn verify_ml_dsa_65(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    verify_signature(SignatureScheme::MlDsa65, public_key, message, signature)
}

/// Domain-separated 256-bit SHA3-256 hash committing to BOTH the signature scheme and public key.
pub fn pubkey_hash(scheme: SignatureScheme, public_key: &[u8]) -> Hash256 {
    let mut hasher = Sha3_256::new();
    hasher.update(b"PQCHAIN_ADDR_V2");
    hasher.update([scheme.version_byte()]);
    hasher.update(public_key);
    Hash256(hasher.finalize().into())
}

/// Encode a `(SignatureScheme, 32-byte pubkey hash)` pair as a versioned Bech32m `pq1...` address.
pub fn encode_address(scheme: SignatureScheme, hash: &Hash256) -> String {
    let hrp = Hrp::parse_unchecked(ADDRESS_HRP);
    let mut payload = Vec::with_capacity(33);
    payload.push(scheme.version_byte());
    payload.extend_from_slice(hash.as_bytes());
    bech32::encode::<Bech32m>(hrp, &payload).expect("valid Bech32m encoding")
}

/// Decode and strictly validate a crypto-agile Bech32m `pq1...` address into `(SignatureScheme, Hash256)`.
pub fn decode_address(address: &str) -> Result<(SignatureScheme, Hash256)> {
    let trimmed = address.trim();
    let (hrp, data) = bech32::decode(trimmed)
        .map_err(|e| PqChainError::InvalidAddress(format!("Bech32m decode failed: {e}")))?;
    if hrp.as_str() != ADDRESS_HRP {
        return Err(PqChainError::InvalidAddress(format!(
            "expected HRP '{ADDRESS_HRP}', got '{}'",
            hrp.as_str()
        )));
    }
    if data.len() != 33 {
        return Err(PqChainError::InvalidAddress(format!(
            "expected 33 payload bytes (1 version + 32 hash), got {}",
            data.len()
        )));
    }
    let scheme = SignatureScheme::from_version_byte(data[0])?;
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&data[1..]);
    let parsed = Hash256(hash);
    if encode_address(scheme, &parsed) != trimmed.to_ascii_lowercase() {
        return Err(PqChainError::InvalidAddress(
            "non-canonical or non-Bech32m checksum address".to_string(),
        ));
    }
    Ok((scheme, parsed))
}

/// Generate an ephemeral ML-KEM-768 (NIST FIPS 203) encapsulation/decapsulation keypair
/// for post-quantum encrypted P2P sessions.
pub fn kem_keygen() -> Result<(Vec<u8>, ml_kem_768::DecapsKey)> {
    let (ek, dk) = ml_kem_768::KG::try_keygen()
        .map_err(|e| PqChainError::Crypto(format!("ML-KEM-768 keygen failed: {e}")))?;
    Ok((ek.into_bytes().to_vec(), dk))
}

/// Encapsulate a shared secret to a peer's ML-KEM-768 encapsulation key.
pub fn kem_encaps(ek_bytes: &[u8]) -> Result<([u8; 32], Vec<u8>)> {
    let ek_arr: [u8; ML_KEM_768_EK_LEN] = ek_bytes.try_into().map_err(|_| {
        PqChainError::Crypto(format!(
            "invalid ML-KEM-768 encaps key length: {}",
            ek_bytes.len()
        ))
    })?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|e| PqChainError::Crypto(format!("invalid ML-KEM-768 encaps key: {e}")))?;
    let (ssk, ct) = ek
        .try_encaps()
        .map_err(|e| PqChainError::Crypto(format!("ML-KEM-768 encaps failed: {e}")))?;
    Ok((ssk.into_bytes(), ct.into_bytes().to_vec()))
}

/// Decapsulate a shared secret from a received ML-KEM-768 ciphertext.
pub fn kem_decaps(dk: &ml_kem_768::DecapsKey, ct_bytes: &[u8]) -> Result<[u8; 32]> {
    let ct_arr: [u8; ML_KEM_768_CT_LEN] = ct_bytes.try_into().map_err(|_| {
        PqChainError::Crypto(format!(
            "invalid ML-KEM-768 ciphertext length: {}",
            ct_bytes.len()
        ))
    })?;
    let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
        .map_err(|e| PqChainError::Crypto(format!("invalid ML-KEM-768 ciphertext: {e}")))?;
    let ssk = dk
        .try_decaps(&ct)
        .map_err(|e| PqChainError::Crypto(format!("ML-KEM-768 decaps failed: {e}")))?;
    Ok(ssk.into_bytes())
}

/// Derive distinct directional AEAD transport keys from the ML-KEM-768 shared secret.
pub fn derive_p2p_keys(shared_secret: &[u8; 32], is_initiator: bool) -> ([u8; 32], [u8; 32]) {
    let mut h_init = Sha3_256::new();
    h_init.update(b"PQCHAIN_P2P_INIT_TO_RESP_V1");
    h_init.update(shared_secret);
    let init_key: [u8; 32] = h_init.finalize().into();

    let mut h_resp = Sha3_256::new();
    h_resp.update(b"PQCHAIN_P2P_RESP_TO_INIT_V1");
    h_resp.update(shared_secret);
    let resp_key: [u8; 32] = h_resp.finalize().into();

    if is_initiator {
        (init_key, resp_key)
    } else {
        (resp_key, init_key)
    }
}

fn nonce_from_counter(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    nonce
}

pub fn aead_encrypt(key: &[u8; 32], counter: u64, plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce_bytes = nonce_from_counter(counter);
    let nonce = Nonce::from_slice(&nonce_bytes);
    cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| PqChainError::Crypto("AEAD encryption failed".to_string()))
}

pub fn aead_decrypt(key: &[u8; 32], counter: u64, ciphertext: &[u8]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce_bytes = nonce_from_counter(counter);
    let nonce = Nonce::from_slice(&nonce_bytes);
    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| PqChainError::Crypto("AEAD decryption/authentication failed".to_string()))
}

/// Constant-time byte-slice comparison (avoids timing side-channels on bearer tokens / MACs).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Derive a canonical PQChain node identifier from an ML-DSA-65 identity public key.
pub fn derive_node_id(public_key: &[u8]) -> String {
    let mut hasher = Sha3_256::new();
    hasher.update(PQ_NODE_ID_DOMAIN);
    hasher.update(public_key);
    let digest = Hash256(hasher.finalize().into());
    format!("pqnode-{}", &digest.to_hex()[..16])
}

/// Compute the domain-separated P2P handshake transcript hash binding both ML-KEM-768
/// key-exchange messages, the genesis hash, protocol version, and both peer node IDs.
pub fn compute_p2p_handshake_transcript(
    ek_bytes: &[u8],
    ct_bytes: &[u8],
    genesis_hash: &Hash256,
    protocol_version: u32,
    initiator_node_id: &str,
    responder_node_id: &str,
) -> Hash256 {
    let mut hasher = Sha3_256::new();
    hasher.update(PQ_P2P_HANDSHAKE_DOMAIN);
    hasher.update((ek_bytes.len() as u32).to_le_bytes());
    hasher.update(ek_bytes);
    hasher.update((ct_bytes.len() as u32).to_le_bytes());
    hasher.update(ct_bytes);
    hasher.update(genesis_hash.as_bytes());
    hasher.update(protocol_version.to_le_bytes());
    hasher.update((initiator_node_id.len() as u32).to_le_bytes());
    hasher.update(initiator_node_id.as_bytes());
    hasher.update((responder_node_id.len() as u32).to_le_bytes());
    hasher.update(responder_node_id.as_bytes());
    Hash256(hasher.finalize().into())
}

/// Role-bound signing payload over the P2P handshake transcript (prevents reflection attacks).
pub fn p2p_handshake_signing_payload(transcript: &Hash256, signer_is_initiator: bool) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(PQ_P2P_HANDSHAKE_DOMAIN);
    hasher.update([if signer_is_initiator { 0x01 } else { 0x02 }]);
    hasher.update(transcript.as_bytes());
    hasher.finalize().into()
}

fn derive_node_key_cipher_key(secret_material: &[u8], salt: &[u8; 32], rounds: usize) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(PQ_NODE_KEY_KDF_DOMAIN);
    h.update(salt);
    h.update(secret_material);
    let mut state: [u8; 32] = h.finalize().into();
    for i in 0..rounds {
        let mut rh = Sha3_256::new();
        rh.update(state);
        rh.update(salt);
        rh.update((i as u32).to_le_bytes());
        state = rh.finalize().into();
    }
    state
}

#[derive(Serialize, Deserialize)]
struct EncryptedNodeIdentityFile {
    version: u32,
    algorithm: String,
    node_id: String,
    public_key_hex: String,
    kdf: String,
    kdf_rounds: usize,
    passphrase_protected: bool,
    salt_hex: String,
    nonce_hex: String,
    ciphertext_hex: String,
    created_at_utc: String,
}

/// Persistent ML-DSA-65 node identity used to authenticate every ML-KEM-768 P2P handshake.
/// Stored encrypted on disk at `<data-dir>/node_identity.json` (ChaCha20-Poly1305).
pub struct NodeIdentity {
    pub node_id: String,
    pub keypair: PqKeypair,
}

impl NodeIdentity {
    /// Load or generate a persistent encrypted ML-DSA-65 node identity in `data_dir`.
    /// When `passphrase` is `Some`, encryption uses a SHA3-256 iterated KDF derived from
    /// the passphrase (no local keyfile written). Otherwise, a random 32-byte keyfile
    /// (`.node_identity.key`) seals `node_identity.json` so no plaintext secret key sits in JSON.
    pub fn load_or_create(data_dir: &std::path::Path, passphrase: Option<&str>) -> Result<Self> {
        use rand_core::{OsRng, RngCore};
        std::fs::create_dir_all(data_dir)?;
        let id_path = data_dir.join("node_identity.json");
        let seal_path = data_dir.join(".node_identity.key");

        if id_path.exists() {
            let raw = std::fs::read_to_string(&id_path)?;
            let file: EncryptedNodeIdentityFile = serde_json::from_str(&raw)?;
            let salt_vec = hex::decode(&file.salt_hex)
                .map_err(|e| PqChainError::Crypto(format!("invalid node_identity salt: {e}")))?;
            let salt: [u8; 32] = salt_vec.try_into().map_err(|_| {
                PqChainError::Crypto("invalid node_identity salt length".to_string())
            })?;
            let nonce_vec = hex::decode(&file.nonce_hex)
                .map_err(|e| PqChainError::Crypto(format!("invalid node_identity nonce: {e}")))?;
            let nonce_arr: [u8; 12] = nonce_vec.try_into().map_err(|_| {
                PqChainError::Crypto("invalid node_identity nonce length".to_string())
            })?;
            let ciphertext = hex::decode(&file.ciphertext_hex).map_err(|e| {
                PqChainError::Crypto(format!("invalid node_identity ciphertext: {e}"))
            })?;
            let public_key = hex::decode(&file.public_key_hex)
                .map_err(|e| PqChainError::Crypto(format!("invalid node_identity pk: {e}")))?;

            let mut secret_material = if file.passphrase_protected {
                let pass = passphrase.ok_or_else(|| {
                    PqChainError::Crypto(
                        "node_identity.json is passphrase-protected; provide --node-key-passphrase or PQCHAIN_NODE_KEY_PASSPHRASE"
                            .to_string(),
                    )
                })?;
                pass.as_bytes().to_vec()
            } else if let Some(pass) = passphrase {
                pass.as_bytes().to_vec()
            } else {
                let seal_hex = std::fs::read_to_string(&seal_path).map_err(|e| {
                    PqChainError::Crypto(format!(
                        "missing local node identity seal key {}: {e}",
                        seal_path.display()
                    ))
                })?;
                hex::decode(seal_hex.trim())
                    .map_err(|e| PqChainError::Crypto(format!("corrupt local seal key: {e}")))?
            };

            let mut enc_key =
                derive_node_key_cipher_key(&secret_material, &salt, file.kdf_rounds.max(1));
            secret_material.zeroize();

            let cipher = ChaCha20Poly1305::new((&enc_key).into());
            let secret_key = cipher
                .decrypt(Nonce::from_slice(&nonce_arr), ciphertext.as_ref())
                .map_err(|_| {
                    PqChainError::Crypto(
                        "failed to decrypt node_identity.json: wrong passphrase or corrupted file"
                            .to_string(),
                    )
                })?;
            enc_key.zeroize();

            let keypair = PqKeypair::from_bytes(SignatureScheme::MlDsa65, public_key, secret_key)?;
            let derived_id = derive_node_id(&keypair.public_key);
            if derived_id != file.node_id {
                return Err(PqChainError::Crypto(
                    "node_identity.json node_id does not match ML-DSA-65 public key".to_string(),
                ));
            }
            return Ok(Self {
                node_id: derived_id,
                keypair,
            });
        }

        let keypair = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65)?;
        let node_id = derive_node_id(&keypair.public_key);

        let mut salt = [0u8; 32];
        let mut nonce_arr = [0u8; 12];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce_arr);

        let (passphrase_protected, kdf_rounds, mut secret_material) = if let Some(pass) = passphrase
        {
            (true, PQ_NODE_KEY_KDF_ROUNDS, pass.as_bytes().to_vec())
        } else {
            let mut local_seal = [0u8; 32];
            OsRng.fill_bytes(&mut local_seal);
            let tmp_seal = seal_path.with_extension("key.tmp");
            std::fs::write(&tmp_seal, hex::encode(local_seal))?;
            std::fs::rename(&tmp_seal, &seal_path)?;
            (false, 1024, local_seal.to_vec())
        };

        let mut enc_key = derive_node_key_cipher_key(&secret_material, &salt, kdf_rounds);
        secret_material.zeroize();

        let cipher = ChaCha20Poly1305::new((&enc_key).into());
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_arr), keypair.secret_key.as_ref())
            .map_err(|_| PqChainError::Crypto("failed to encrypt node identity key".to_string()))?;
        enc_key.zeroize();

        let file = EncryptedNodeIdentityFile {
            version: 1,
            algorithm: SignatureScheme::MlDsa65.display_name().to_string(),
            node_id: node_id.clone(),
            public_key_hex: hex::encode(&keypair.public_key),
            kdf: "sha3-256-iter".to_string(),
            kdf_rounds,
            passphrase_protected,
            salt_hex: hex::encode(salt),
            nonce_hex: hex::encode(nonce_arr),
            ciphertext_hex: hex::encode(ciphertext),
            created_at_utc: chrono::Utc::now().to_rfc3339(),
        };
        let tmp_id = id_path.with_extension("json.tmp");
        std::fs::write(&tmp_id, serde_json::to_string_pretty(&file)?)?;
        std::fs::rename(&tmp_id, &id_path)?;

        Ok(Self { node_id, keypair })
    }

    pub fn sign_handshake_transcript(
        &self,
        transcript: &Hash256,
        is_initiator: bool,
    ) -> Result<Vec<u8>> {
        let payload = p2p_handshake_signing_payload(transcript, is_initiator);
        self.keypair
            .sign_with_context(&payload, PQ_P2P_HANDSHAKE_CTX)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignatureBenchEntry {
    pub scheme: SignatureScheme,
    pub display_name: String,
    pub family: String,
    pub version_hex: String,
    pub iterations: usize,
    pub pk_bytes: usize,
    pub sk_bytes: usize,
    pub sig_bytes: usize,
    pub keygen_ms: f64,
    pub sign_ms: f64,
    pub verify_ms: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CryptoBenchReport {
    pub iterations: usize,
    pub signatures: Vec<SignatureBenchEntry>,
    pub kem_scheme: String,
    pub tx_hash_scheme: String,
    pub pow_hash_scheme: String,
    pub ml_kem_ek_bytes: usize,
    pub ml_kem_ct_bytes: usize,
    pub ml_kem_handshake_ms: f64,
    pub blake3_hashes_per_sec: f64,
}

fn bench_scheme(scheme: SignatureScheme, iters: usize) -> Result<SignatureBenchEntry> {
    let iters = iters.max(1);
    let msg = b"pqchain-crypto-agility-benchmark-sighash-32b!";

    let t0 = Instant::now();
    let mut last_kp = None;
    for _ in 0..iters {
        last_kp = Some(PqKeypair::generate_with_scheme(scheme)?);
    }
    let keygen_ms = t0.elapsed().as_secs_f64() * 1000.0 / iters as f64;
    let kp = last_kp.expect("at least 1 iteration");

    let t1 = Instant::now();
    let mut last_sig = Vec::new();
    for _ in 0..iters {
        last_sig = kp.sign(msg)?;
    }
    let sign_ms = t1.elapsed().as_secs_f64() * 1000.0 / iters as f64;

    let t2 = Instant::now();
    for _ in 0..iters {
        assert!(verify_signature(scheme, &kp.public_key, msg, &last_sig));
    }
    let verify_ms = t2.elapsed().as_secs_f64() * 1000.0 / iters as f64;

    Ok(SignatureBenchEntry {
        scheme,
        display_name: scheme.display_name().to_string(),
        family: scheme.security_family().to_string(),
        version_hex: format!("0x{:02x}", scheme.version_byte()),
        iterations: iters,
        pk_bytes: scheme.pk_len(),
        sk_bytes: scheme.sk_len(),
        sig_bytes: scheme.sig_len(),
        keygen_ms,
        sign_ms,
        verify_ms,
    })
}

pub fn run_crypto_benchmarks(iterations: usize) -> Result<CryptoBenchReport> {
    let iters = iterations.max(1);

    let ml_dsa_entry = bench_scheme(SignatureScheme::MlDsa65, iters)?;
    let slh_fast_entry = bench_scheme(SignatureScheme::SlhDsaShake128f, (iters / 4).max(1))?;
    let slh_small_entry = bench_scheme(SignatureScheme::SlhDsaShake128s, (iters / 10).max(1))?;

    let t3 = Instant::now();
    for _ in 0..iters {
        let (ek, dk) = kem_keygen()?;
        let (ss1, ct) = kem_encaps(&ek)?;
        let ss2 = kem_decaps(&dk, &ct)?;
        assert_eq!(ss1, ss2);
    }
    let kem_ms = t3.elapsed().as_secs_f64() * 1000.0 / iters as f64;

    let hash_iters = 50_000usize;
    let dummy_header = [0x42u8; 128];
    let t4 = Instant::now();
    let mut sink = [0u8; 32];
    for i in 0..hash_iters {
        let mut h = blake3::Hasher::new();
        h.update(&dummy_header);
        h.update(&(i as u64).to_le_bytes());
        sink = *h.finalize().as_bytes();
    }
    let _ = std::hint::black_box(sink);
    let blake3_hps = hash_iters as f64 / t4.elapsed().as_secs_f64().max(1e-9);

    Ok(CryptoBenchReport {
        iterations: iters,
        signatures: vec![ml_dsa_entry, slh_fast_entry, slh_small_entry],
        kem_scheme: "ML-KEM-768 (NIST FIPS 203 / Kyber768) + ChaCha20-Poly1305".to_string(),
        tx_hash_scheme: "SHA3-256 (NIST FIPS 202)".to_string(),
        pow_hash_scheme: "BLAKE3-256".to_string(),
        ml_kem_ek_bytes: ML_KEM_768_EK_LEN,
        ml_kem_ct_bytes: ML_KEM_768_CT_LEN,
        ml_kem_handshake_ms: kem_ms,
        blake3_hashes_per_sec: blake3_hps,
    })
}
