use crate::crypto::{
    PqKeypair, SignatureScheme, decode_address, encode_address, generate_recovery_phrase,
};
use crate::error::{PqChainError, Result};
use crate::script::PqScript;
use crate::types::{Hash256, PROTOCOL_VERSION, Transaction, TxInput, TxOutput, Utxo};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce, aead::Aead};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

const WALLET_SEAL_KEY_FILE: &str = ".wallet_seal.key";

fn derive_wallet_key_argon2id(password: &[u8], salt: &[u8; 16]) -> Result<[u8; 32]> {
    // OWASP-aligned Argon2id parameters: 19 MiB memory, 2 iterations, 1 lane.
    let params = Params::new(19 * 1024, 2, 1, Some(32))
        .map_err(|e| PqChainError::Wallet(format!("invalid Argon2id params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(password, salt, &mut key)
        .map_err(|e| PqChainError::Wallet(format!("Argon2id KDF failed: {e}")))?;
    Ok(key)
}

/// Load the existing local seal key. Never creates one: a freshly generated seal can never decrypt
/// an existing wallet, and creating it silently would hide the real problem (a missing seal file).
fn load_existing_local_seal(base_dir: &Path) -> Result<Vec<u8>> {
    let seal_path = wallet_dir(base_dir).join(WALLET_SEAL_KEY_FILE);
    if !seal_path.exists() {
        return Err(PqChainError::Wallet(format!(
            "this wallet was sealed with {} but that file is missing; copy it back from the \
             original data directory (or restore from your recovery phrase)",
            seal_path.display()
        )));
    }
    let raw = fs::read_to_string(&seal_path)?;
    hex::decode(raw.trim())
        .map_err(|e| PqChainError::Wallet(format!("corrupt local wallet seal key: {e}")))
}

fn load_or_create_local_seal(base_dir: &Path) -> Result<Vec<u8>> {
    let dir = wallet_dir(base_dir);
    fs::create_dir_all(&dir)?;
    let seal_path = dir.join(WALLET_SEAL_KEY_FILE);
    if seal_path.exists() {
        let raw = fs::read_to_string(&seal_path)?;
        return hex::decode(raw.trim())
            .map_err(|e| PqChainError::Wallet(format!("corrupt local wallet seal key: {e}")));
    }
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    let tmp = seal_path.with_extension("key.tmp");
    fs::write(&tmp, hex::encode(key))?;
    fs::rename(&tmp, &seal_path)?;
    let out = key.to_vec();
    key.zeroize();
    Ok(out)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WalletFile {
    pub name: String,
    #[serde(default)]
    pub scheme: SignatureScheme,
    pub algorithm: String,
    pub security_family: String,
    pub address: String,
    pub pubkey_hash: String,
    pub public_key_hex: String,
    /// Empty for Argon2id + ChaCha20-Poly1305 encrypted wallets (retained only for legacy deserialization).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub secret_key_hex: String,
    #[serde(default)]
    pub encrypted: bool,
    #[serde(default)]
    pub password_protected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_secret_key_hex: Option<String>,
    pub created_at_utc: String,
    /// HD derivation path (`m/pq-bip39/{scheme}/{account}`) when the key came from a recovery phrase.
    /// `None` for older wallets with a random key: those can only be recovered from the wallet file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derivation_path: Option<String>,
    /// In-memory directory hint so `to_keypair()` can locate `.wallet_seal.key` for non-password dev wallets.
    #[serde(skip)]
    base_dir_hint: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WalletSummary {
    pub name: String,
    pub scheme: SignatureScheme,
    pub scheme_slug: String,
    pub algorithm: String,
    pub security_family: String,
    pub address: String,
    pub pubkey_hash: String,
    pub public_key_bytes: usize,
    pub signature_bytes: usize,
    pub encrypted: bool,
    pub created_at_utc: String,
}

impl WalletFile {
    /// Decode and return the wallet's public key bytes without decrypting its secret key.
    pub fn public_key_bytes(&self) -> Result<Vec<u8>> {
        hex::decode(&self.public_key_hex)
            .map_err(|e| PqChainError::Wallet(format!("invalid public key hex: {e}")))
    }

    /// Decrypt and return the post-quantum keypair using an explicit passphrase (for password-protected
    /// wallets) or the local seal key / `PQCHAIN_WALLET_PASSWORD` fallback.
    pub fn to_keypair_with_password(&self, password: Option<&str>) -> Result<PqKeypair> {
        let pk = self.public_key_bytes()?;

        if !self.encrypted {
            let sk = hex::decode(&self.secret_key_hex)
                .map_err(|e| PqChainError::Wallet(format!("invalid secret key hex: {e}")))?;
            return PqKeypair::from_bytes(self.scheme, pk, sk);
        }

        let salt_hex = self
            .salt_hex
            .as_deref()
            .ok_or_else(|| PqChainError::Wallet("encrypted wallet missing salt_hex".to_string()))?;
        let nonce_hex = self.nonce_hex.as_deref().ok_or_else(|| {
            PqChainError::Wallet("encrypted wallet missing nonce_hex".to_string())
        })?;
        let ct_hex = self.encrypted_secret_key_hex.as_deref().ok_or_else(|| {
            PqChainError::Wallet("encrypted wallet missing encrypted_secret_key_hex".to_string())
        })?;

        let salt_vec = hex::decode(salt_hex)
            .map_err(|e| PqChainError::Wallet(format!("invalid wallet salt hex: {e}")))?;
        let salt: [u8; 16] = salt_vec
            .try_into()
            .map_err(|_| PqChainError::Wallet("invalid wallet salt length".to_string()))?;
        let nonce_vec = hex::decode(nonce_hex)
            .map_err(|e| PqChainError::Wallet(format!("invalid wallet nonce hex: {e}")))?;
        let nonce_arr: [u8; 12] = nonce_vec
            .try_into()
            .map_err(|_| PqChainError::Wallet("invalid wallet nonce length".to_string()))?;
        let ct = hex::decode(ct_hex)
            .map_err(|e| PqChainError::Wallet(format!("invalid wallet ciphertext hex: {e}")))?;

        let mut secret_material = if self.password_protected {
            let pass = password.ok_or_else(|| {
                PqChainError::Wallet(
                    "wallet is password-protected; provide --password or PQCHAIN_WALLET_PASSWORD"
                        .to_string(),
                )
            })?;
            pass.as_bytes().to_vec()
        } else if let Some(pass) = password {
            pass.as_bytes().to_vec()
        } else {
            let base = self.base_dir_hint.as_deref().ok_or_else(|| {
                PqChainError::Wallet("missing wallet base_dir for local seal key".to_string())
            })?;
            load_existing_local_seal(base)?
        };

        let mut enc_key = derive_wallet_key_argon2id(&secret_material, &salt)?;
        secret_material.zeroize();

        let cipher = ChaCha20Poly1305::new((&enc_key).into());
        let sk = cipher
            .decrypt(Nonce::from_slice(&nonce_arr), ct.as_ref())
            .map_err(|_| {
                PqChainError::Wallet(
                    "failed to decrypt wallet: wrong password or corrupted wallet file".to_string(),
                )
            })?;
        enc_key.zeroize();

        PqKeypair::from_bytes(self.scheme, pk, sk)
    }

    pub fn to_keypair(&self) -> Result<PqKeypair> {
        let env_pass = std::env::var("PQCHAIN_WALLET_PASSWORD")
            .ok()
            .filter(|s| !s.is_empty());
        self.to_keypair_with_password(env_pass.as_deref())
    }

    pub fn summary(&self) -> WalletSummary {
        WalletSummary {
            name: self.name.clone(),
            scheme: self.scheme,
            scheme_slug: self.scheme.slug().to_string(),
            algorithm: self.algorithm.clone(),
            security_family: self.scheme.security_family().to_string(),
            address: self.address.clone(),
            pubkey_hash: self.pubkey_hash.clone(),
            public_key_bytes: self.public_key_hex.len() / 2,
            signature_bytes: self.scheme.sig_len(),
            encrypted: self.encrypted,
            created_at_utc: self.created_at_utc.clone(),
        }
    }
}

pub fn wallet_dir(base_dir: &Path) -> PathBuf {
    base_dir.join("wallets")
}

fn sanitize_wallet_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(PqChainError::Wallet(
            "wallet name must contain only ASCII letters, digits, '-' or '_'".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Create a new post-quantum wallet encrypted at rest using Argon2id + ChaCha20-Poly1305.
/// Uses `PQCHAIN_WALLET_PASSWORD` if set, otherwise seals with a local directory seal key so
/// wallet JSON files NEVER store plaintext private key material on disk.
pub fn create_wallet(base_dir: &Path, name: &str, scheme: SignatureScheme) -> Result<WalletFile> {
    let env_pass = std::env::var("PQCHAIN_WALLET_PASSWORD")
        .ok()
        .filter(|s| !s.is_empty());
    create_wallet_with_password(base_dir, name, scheme, env_pass.as_deref())
}

/// Create a new post-quantum wallet encrypted at rest with Argon2id + ChaCha20-Poly1305.
/// When `password` is `Some`, no local seal key is used and decryption strictly requires that password.
pub fn create_wallet_with_password(
    base_dir: &Path,
    name: &str,
    scheme: SignatureScheme,
    password: Option<&str>,
) -> Result<WalletFile> {
    let clean_name = sanitize_wallet_name(name)?;
    let path = new_wallet_path(base_dir, &clean_name)?;
    let kp = PqKeypair::generate_with_scheme(scheme)?;
    write_wallet_file(base_dir, &clean_name, &path, &kp, password, None)
}

/// Create a new wallet whose key is derived from a fresh 24-word recovery phrase.
/// Returns the wallet and the phrase; the phrase is NOT stored on disk, so the caller must show it once.
pub fn create_hd_wallet(
    base_dir: &Path,
    name: &str,
    scheme: SignatureScheme,
    password: Option<&str>,
) -> Result<(WalletFile, String)> {
    let phrase = generate_recovery_phrase()?;
    let wf = restore_wallet_from_phrase(base_dir, name, scheme, &phrase, "", 0, password)?;
    Ok((wf, phrase))
}

/// Restore (or import) a wallet from a BIP-39 recovery phrase. The same phrase, scheme and account
/// always produce the same `pq1...` address, in the CLI and in the browser wallet.
pub fn restore_wallet_from_phrase(
    base_dir: &Path,
    name: &str,
    scheme: SignatureScheme,
    phrase: &str,
    bip39_passphrase: &str,
    account_index: u32,
    password: Option<&str>,
) -> Result<WalletFile> {
    let clean_name = sanitize_wallet_name(name)?;
    let path = new_wallet_path(base_dir, &clean_name)?;
    let kp = PqKeypair::derive_from_mnemonic(scheme, phrase, bip39_passphrase, account_index)?;
    let derivation = format!("m/pq-bip39/{}/{}", scheme.version_byte(), account_index);
    write_wallet_file(
        base_dir,
        &clean_name,
        &path,
        &kp,
        password,
        Some(derivation),
    )
}

/// Write a standalone, password-encrypted copy of an existing wallet (works for older random-key
/// wallets too). The copy does not depend on `.wallet_seal.key`, so it can be moved to any machine.
pub fn export_wallet(
    base_dir: &Path,
    name: &str,
    current_password: Option<&str>,
    backup_password: &str,
    out: &Path,
) -> Result<WalletFile> {
    if backup_password.is_empty() {
        return Err(PqChainError::Wallet(
            "a backup password is required to export a wallet".to_string(),
        ));
    }
    if out.exists() {
        return Err(PqChainError::Wallet(format!(
            "{} already exists; choose another --out path",
            out.display()
        )));
    }
    let wf = load_wallet(base_dir, name)?;
    let kp = wf.to_keypair_with_password(current_password)?;
    let mut backup = seal_keypair(
        base_dir,
        &wf.name,
        &kp,
        Some(backup_password),
        wf.derivation_path.clone(),
    )?;
    backup.created_at_utc = wf.created_at_utc.clone();
    if backup.address != wf.address {
        return Err(PqChainError::Wallet(
            "export self-check failed: address mismatch".to_string(),
        ));
    }
    let tmp = out.with_extension("tmp");
    fs::write(&tmp, serde_json::to_string_pretty(&backup)?)?;
    fs::rename(&tmp, out)?;
    Ok(backup)
}

/// Import a wallet backup written by `export_wallet` (or a wallet JSON copied from another data dir).
/// Decrypts it once to check that the key really matches the stored address before saving it.
pub fn import_wallet(
    base_dir: &Path,
    file: &Path,
    name: Option<&str>,
    password: Option<&str>,
) -> Result<WalletFile> {
    let content = fs::read_to_string(file)?;
    let mut wf: WalletFile = serde_json::from_str(&content)?;
    wf.base_dir_hint = file.parent().map(|p| p.parent().unwrap_or(p).to_path_buf());
    let kp = wf.to_keypair_with_password(password)?;
    let address = encode_address(kp.scheme, &kp.pubkey_hash());
    if address != wf.address {
        return Err(PqChainError::Wallet(format!(
            "backup is inconsistent: key belongs to {address}, file says {}",
            wf.address
        )));
    }
    let clean_name = sanitize_wallet_name(name.unwrap_or(&wf.name))?;
    let path = new_wallet_path(base_dir, &clean_name)?;
    let pw = if wf.password_protected {
        password
    } else {
        None
    };
    let mut out = write_wallet_file(
        base_dir,
        &clean_name,
        &path,
        &kp,
        pw,
        wf.derivation_path.clone(),
    )?;
    out.created_at_utc = wf.created_at_utc;
    fs::write(&path, serde_json::to_string_pretty(&out)?)?;
    Ok(out)
}

fn new_wallet_path(base_dir: &Path, clean_name: &str) -> Result<PathBuf> {
    let dir = wallet_dir(base_dir);
    fs::create_dir_all(&dir)?;
    let path = dir.join(format!("{clean_name}.json"));
    if path.exists() {
        return Err(PqChainError::Wallet(format!(
            "wallet '{clean_name}' already exists at {}; pick another --name (existing wallets are never overwritten)",
            path.display()
        )));
    }
    Ok(path)
}

fn write_wallet_file(
    base_dir: &Path,
    clean_name: &str,
    path: &Path,
    kp: &PqKeypair,
    password: Option<&str>,
    derivation_path: Option<String>,
) -> Result<WalletFile> {
    let wf = seal_keypair(base_dir, clean_name, kp, password, derivation_path)?;
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_string_pretty(&wf)?;
    fs::write(&tmp, json)?;
    fs::rename(&tmp, path)?;
    Ok(wf)
}

fn seal_keypair(
    base_dir: &Path,
    clean_name: &str,
    kp: &PqKeypair,
    password: Option<&str>,
    derivation_path: Option<String>,
) -> Result<WalletFile> {
    let scheme = kp.scheme;
    let pkh = kp.pubkey_hash();
    let address = encode_address(scheme, &pkh);

    let mut salt = [0u8; 16];
    let mut nonce_arr = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_arr);

    let (password_protected, mut secret_material) = match password {
        Some(pass) if !pass.is_empty() => (true, pass.as_bytes().to_vec()),
        _ => (false, load_or_create_local_seal(base_dir)?),
    };

    let mut enc_key = derive_wallet_key_argon2id(&secret_material, &salt)?;
    secret_material.zeroize();

    let cipher = ChaCha20Poly1305::new((&enc_key).into());
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce_arr), kp.secret_key.as_ref())
        .map_err(|_| PqChainError::Wallet("wallet AEAD encryption failed".to_string()))?;
    enc_key.zeroize();

    let wf = WalletFile {
        name: clean_name.to_string(),
        scheme,
        algorithm: scheme.display_name().to_string(),
        security_family: scheme.security_family().to_string(),
        address,
        pubkey_hash: pkh.to_hex(),
        public_key_hex: hex::encode(&kp.public_key),
        secret_key_hex: String::new(), // Never store plaintext secret key on disk!
        encrypted: true,
        password_protected,
        kdf: Some("argon2id-v19".to_string()),
        salt_hex: Some(hex::encode(salt)),
        nonce_hex: Some(hex::encode(nonce_arr)),
        encrypted_secret_key_hex: Some(hex::encode(ct)),
        created_at_utc: chrono::Utc::now().to_rfc3339(),
        derivation_path,
        base_dir_hint: Some(base_dir.to_path_buf()),
    };
    Ok(wf)
}

pub fn load_wallet(base_dir: &Path, name: &str) -> Result<WalletFile> {
    let clean_name = sanitize_wallet_name(name)?;
    let path = wallet_dir(base_dir).join(format!("{clean_name}.json"));
    if !path.exists() {
        return Err(PqChainError::Wallet(format!(
            "wallet '{clean_name}' not found at {}",
            path.display()
        )));
    }
    let content = fs::read_to_string(&path)?;
    let mut wf: WalletFile = serde_json::from_str(&content)?;
    wf.base_dir_hint = Some(base_dir.to_path_buf());
    Ok(wf)
}

pub fn list_wallets(base_dir: &Path) -> Result<Vec<WalletSummary>> {
    let dir = wallet_dir(base_dir);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut summaries = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            let content = fs::read_to_string(&path)?;
            if let Ok(wf) = serde_json::from_str::<WalletFile>(&content) {
                summaries.push(wf.summary());
            }
        }
    }
    summaries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(summaries)
}

/// Build and sign a crypto-agile UTXO transaction spending `sender_utxos` (locked to `keypair.scheme`)
/// and sending to ANY valid `pq1...` recipient address (ML-DSA-65, SLH-DSA-128f, or SLH-DSA-128s).
pub fn build_and_sign_transaction(
    keypair: &PqKeypair,
    sender_utxos: &[Utxo],
    recipient_address: &str,
    amount: u64,
    fee: u64,
) -> Result<Transaction> {
    if amount == 0 {
        return Err(PqChainError::InvalidTransaction(
            "transfer amount must be greater than 0".to_string(),
        ));
    }
    let (recipient_scheme, recipient_hash) = decode_address(recipient_address)?;
    let needed = amount
        .checked_add(fee)
        .ok_or_else(|| PqChainError::InvalidTransaction("amount + fee overflow".to_string()))?;

    let mut selected = Vec::new();
    let mut accumulated = 0u64;
    let mut sorted_utxos: Vec<Utxo> = sender_utxos
        .iter()
        .filter(|u| u.output.scheme == keypair.scheme)
        .cloned()
        .collect();
    sorted_utxos.sort_by_key(|u| (u.height, u.out_point.txid, u.out_point.vout));

    for utxo in sorted_utxos {
        selected.push(utxo.clone());
        accumulated = accumulated.saturating_add(utxo.output.amount);
        if accumulated >= needed {
            break;
        }
    }

    if accumulated < needed {
        return Err(PqChainError::InsufficientFunds {
            needed,
            available: accumulated,
        });
    }

    let mut outputs = vec![TxOutput {
        amount,
        scheme: recipient_scheme,
        recipient_hash,
    }];
    let change = accumulated - needed;
    if change > 0 {
        outputs.push(TxOutput {
            amount: change,
            scheme: keypair.scheme,
            recipient_hash: keypair.pubkey_hash(),
        });
    }

    let inputs: Vec<TxInput> = selected
        .iter()
        .map(|u| TxInput {
            prev_out: u.out_point.clone(),
            scheme: keypair.scheme,
            public_key: keypair.public_key.clone(),
            signature: Vec::new(),
            witness_pruned: false,
            pruned_pk_bytes: 0,
            pruned_sig_bytes: 0,
            redeem_script: None,
            script_witness: Vec::new(),
        })
        .collect();

    let mut tx = Transaction {
        version: PROTOCOL_VERSION,
        inputs,
        outputs,
        lock_time: 0,
        coinbase_height: None,
        coinbase_memo: None,
        pruned_wtxid: None,
    };

    let spent_outputs: Vec<TxOutput> = selected.iter().map(|u| u.output.clone()).collect();
    for idx in 0..tx.inputs.len() {
        let sighash = tx.sighash(idx, &spent_outputs);
        let sig = keypair.sign(sighash.as_bytes())?;
        tx.inputs[idx].signature = sig;
    }

    Ok(tx)
}

/// Build and witness-sign a transaction spending one or more P2PQSH (`PQScript`) UTXOs.
/// `witness_builder` receives each input's canonical `sighash` and returns its initial witness stack.
pub fn build_script_spend_transaction<F>(
    contract_utxos: &[Utxo],
    redeem_script: &PqScript,
    recipient_address: &str,
    amount: u64,
    fee: u64,
    lock_time: u64,
    mut witness_builder: F,
) -> Result<Transaction>
where
    F: FnMut(Hash256) -> Result<Vec<Vec<u8>>>,
{
    if amount == 0 {
        return Err(PqChainError::InvalidTransaction(
            "transfer amount must be greater than 0".to_string(),
        ));
    }
    let script_hash = redeem_script.script_hash();
    let (recipient_scheme, recipient_hash) = decode_address(recipient_address)?;
    let needed = amount
        .checked_add(fee)
        .ok_or_else(|| PqChainError::InvalidTransaction("amount + fee overflow".to_string()))?;

    let mut matching: Vec<Utxo> = contract_utxos
        .iter()
        .filter(|u| {
            u.output.scheme == SignatureScheme::PqScript && u.output.recipient_hash == script_hash
        })
        .cloned()
        .collect();
    matching.sort_by_key(|u| (u.height, u.out_point.txid, u.out_point.vout));

    let mut selected = Vec::new();
    let mut accumulated = 0u64;
    for u in matching {
        selected.push(u.clone());
        accumulated = accumulated.saturating_add(u.output.amount);
        if accumulated >= needed {
            break;
        }
    }
    if accumulated < needed {
        return Err(PqChainError::InsufficientFunds {
            needed,
            available: accumulated,
        });
    }

    let mut outputs = vec![TxOutput {
        amount,
        scheme: recipient_scheme,
        recipient_hash,
    }];
    let change = accumulated - needed;
    if change > 0 {
        outputs.push(TxOutput {
            amount: change,
            scheme: SignatureScheme::PqScript,
            recipient_hash: script_hash,
        });
    }

    let inputs: Vec<TxInput> = selected
        .iter()
        .map(|u| TxInput {
            prev_out: u.out_point.clone(),
            scheme: SignatureScheme::PqScript,
            public_key: Vec::new(),
            signature: Vec::new(),
            witness_pruned: false,
            pruned_pk_bytes: 0,
            pruned_sig_bytes: 0,
            redeem_script: Some(redeem_script.clone()),
            script_witness: Vec::new(),
        })
        .collect();

    let mut tx = Transaction {
        version: PROTOCOL_VERSION,
        inputs,
        outputs,
        lock_time,
        coinbase_height: None,
        coinbase_memo: None,
        pruned_wtxid: None,
    };

    let spent_outputs: Vec<TxOutput> = selected.iter().map(|u| u.output.clone()).collect();
    for idx in 0..tx.inputs.len() {
        let sighash = tx.sighash(idx, &spent_outputs);
        tx.inputs[idx].script_witness = witness_builder(sighash)?;
    }

    Ok(tx)
}
