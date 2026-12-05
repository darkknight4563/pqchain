use crate::crypto::SignatureScheme;
use crate::script::PqScript;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha3::{Digest, Sha3_256};
use std::fmt;

/// 1 PQC = 100,000,000 quanta (8 decimal places).
pub const COIN: u64 = 100_000_000;
pub const INITIAL_BLOCK_REWARD: u64 = 50 * COIN;
pub const HALVING_INTERVAL: u64 = 210_000;
pub const TARGET_BLOCK_TIME_SECS: u64 = 10;
pub const DIFFICULTY_ADJUSTMENT_INTERVAL: u64 = 10;
pub const DEFAULT_DIFFICULTY_BITS: u32 = 16;
pub const MIN_DIFFICULTY_BITS: u32 = 8;
pub const MAX_DIFFICULTY_BITS: u32 = 64;
/// Protocol v4: Coinbase maturity (100), MTP-11 + 2h drift, 256-bit compact nBits PoW,
/// consensus block weight, and BIP-143/341-style sighash committing to spent amounts & schemes.
pub const PROTOCOL_VERSION: u32 = 4;

/// Number of confirmations required before a coinbase output may be spent.
pub const COINBASE_MATURITY: u64 = 100;
/// Window size for Median-Time-Past (MTP) block timestamp lower bound.
pub const MTP_WINDOW: usize = 11;
/// Maximum allowed forward clock drift for a block timestamp (+2 hours).
pub const MAX_FUTURE_BLOCK_TIME_SECS: u64 = 2 * 60 * 60;

/// Maximum serialized raw byte size of a single transaction (128 KiB).
pub const MAX_TX_RAW_BYTES: usize = 128 * 1024;
/// Maximum block weight in weight units (4x base bytes + 1x witness bytes = 4,000,000 WU).
pub const MAX_BLOCK_WEIGHT: usize = 4_000_000;
/// Minimum relay/consensus fee rate in quanta per 1,000 weight units (1 quanta/WU).
pub const MIN_RELAY_FEE_QUANTA_PER_KW: u64 = 1_000;
/// Default mempool capacity cap in raw bytes (8 MiB) before lowest-feerate eviction.
pub const DEFAULT_MAX_MEMPOOL_BYTES: usize = 8 * 1024 * 1024;

/// Unsigned 256-bit integer (little-endian 64-bit limbs) used for exact 256-bit PoW targets,
/// smooth ×4/÷4 difficulty retargeting, and `2^256 / (target + 1)` cumulative work.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const ONE: Self = Self([1, 0, 0, 0]);
    pub const MAX: Self = Self([u64::MAX; 4]);

    pub fn is_zero(&self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    pub fn from_be_bytes(bytes: [u8; 32]) -> Self {
        let hi = u64::from_be_bytes(bytes[0..8].try_into().unwrap());
        let m2 = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
        let m1 = u64::from_be_bytes(bytes[16..24].try_into().unwrap());
        let lo = u64::from_be_bytes(bytes[24..32].try_into().unwrap());
        Self([lo, m1, m2, hi])
    }

    pub fn to_be_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.0[3].to_be_bytes());
        out[8..16].copy_from_slice(&self.0[2].to_be_bytes());
        out[16..24].copy_from_slice(&self.0[1].to_be_bytes());
        out[24..32].copy_from_slice(&self.0[0].to_be_bytes());
        out
    }

    pub fn leading_zeros(&self) -> u32 {
        let mut z = 0u32;
        for &limb in self.0.iter().rev() {
            if limb == 0 {
                z += 64;
            } else {
                z += limb.leading_zeros();
                break;
            }
        }
        z
    }

    pub fn bit_len(&self) -> u32 {
        256 - self.leading_zeros()
    }

    pub fn bit(&self, idx: u32) -> bool {
        let limb = (idx / 64) as usize;
        let bit = idx % 64;
        if limb >= 4 {
            false
        } else {
            ((self.0[limb] >> bit) & 1) != 0
        }
    }

    fn set_bit(&mut self, idx: u32) {
        let limb = (idx / 64) as usize;
        let bit = idx % 64;
        if limb < 4 {
            self.0[limb] |= 1u64 << bit;
        }
    }

    pub fn bitnot(&self) -> Self {
        Self([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
    }

    #[allow(clippy::needless_range_loop)]
    pub fn overflowing_add(&self, rhs: &Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let sum = self.0[i] as u128 + rhs.0[i] as u128 + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        (Self(out), carry != 0)
    }

    pub fn saturating_add(&self, rhs: &Self) -> Self {
        let (res, ovf) = self.overflowing_add(rhs);
        if ovf { Self::MAX } else { res }
    }

    #[allow(clippy::needless_range_loop)]
    pub fn overflowing_sub(&self, rhs: &Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for i in 0..4 {
            let a = self.0[i] as u128;
            let b = rhs.0[i] as u128 + borrow;
            if a >= b {
                out[i] = (a - b) as u64;
                borrow = 0;
            } else {
                out[i] = ((1u128 << 64) + a - b) as u64;
                borrow = 1;
            }
        }
        (Self(out), borrow != 0)
    }

    fn shl1(&self) -> Self {
        Self([
            self.0[0] << 1,
            (self.0[1] << 1) | (self.0[0] >> 63),
            (self.0[2] << 1) | (self.0[1] >> 63),
            (self.0[3] << 1) | (self.0[2] >> 63),
        ])
    }

    /// Exact unsigned integer division `self / rhs`.
    pub fn checked_div(&self, rhs: &Self) -> Option<Self> {
        if rhs.is_zero() {
            return None;
        }
        if self < rhs {
            return Some(Self::ZERO);
        }
        let mut q = Self::ZERO;
        let mut r = Self::ZERO;
        for i in (0..256u32).rev() {
            r = r.shl1();
            if self.bit(i) {
                r.0[0] |= 1;
            }
            if r >= *rhs {
                let (next_r, _) = r.overflowing_sub(rhs);
                r = next_r;
                q.set_bit(i);
            }
        }
        Some(q)
    }

    /// Overflow-free `floor((self * num) / den)` using 320-bit intermediate product.
    #[allow(clippy::needless_range_loop)]
    pub fn mul_div_u64(&self, num: u64, den: u64) -> Self {
        let den = den.max(1) as u128;
        let num = num as u128;
        let mut prod = [0u64; 5];
        let mut carry = 0u128;
        for i in 0..4 {
            let v = (self.0[i] as u128) * num + carry;
            prod[i] = v as u64;
            carry = v >> 64;
        }
        prod[4] = carry as u64;

        let mut quot = [0u64; 5];
        let mut rem = 0u128;
        for i in (0..5).rev() {
            let cur = (rem << 64) | (prod[i] as u128);
            quot[i] = (cur / den) as u64;
            rem = cur % den;
        }
        if quot[4] > 0 {
            Self::MAX
        } else {
            Self([quot[0], quot[1], quot[2], quot[3]])
        }
    }

    /// Decode a Bitcoin-style compact `nBits` (`u32`) into a 256-bit PoW target.
    /// Rejects negative/overflow/zero targets.
    pub fn from_compact(compact: u32) -> Option<Self> {
        let exp = (compact >> 24) as usize;
        let mantissa = compact & 0x00ff_ffff;
        if mantissa == 0 || (mantissa & 0x0080_0000) != 0 || exp > 32 {
            return None;
        }
        let mut bytes = [0u8; 32];
        let b0 = ((mantissa >> 16) & 0xff) as u8;
        let b1 = ((mantissa >> 8) & 0xff) as u8;
        let b2 = (mantissa & 0xff) as u8;
        if exp == 0 {
            return None;
        } else if exp == 1 {
            bytes[31] = b0;
        } else if exp == 2 {
            bytes[30] = b0;
            bytes[31] = b1;
        } else {
            // Byte positions for mantissa * 256^(exp - 3):
            // b0 at 32 - exp, b1 at 33 - exp, b2 at 34 - exp.
            let start = 32 - exp;
            bytes[start] = b0;
            if start + 1 < 32 {
                bytes[start + 1] = b1;
            }
            if start + 2 < 32 {
                bytes[start + 2] = b2;
            }
        }
        let val = Self::from_be_bytes(bytes);
        if val.is_zero() { None } else { Some(val) }
    }

    /// Encode this 256-bit target into canonical Bitcoin-style compact `nBits` (`u32`).
    pub fn to_compact(&self) -> u32 {
        if self.is_zero() {
            return 0;
        }
        let bytes = self.to_be_bytes();
        let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(31);
        let mut exp = 32 - first_nz;
        let mut mantissa: u32 = if exp <= 3 {
            let mut m = 0u32;
            for &b in &bytes[first_nz..32] {
                m = (m << 8) | (b as u32);
            }
            m << (8 * (3 - exp))
        } else {
            ((bytes[first_nz] as u32) << 16)
                | ((bytes[first_nz + 1] as u32) << 8)
                | (bytes[first_nz + 2] as u32)
        };
        // Keep sign bit clear (matches Bitcoin GetCompact canonical form).
        if (mantissa & 0x0080_0000) != 0 {
            mantissa >>= 8;
            exp += 1;
        }
        if exp > 32 {
            return 0x207f_ffff;
        }
        ((exp as u32) << 24) | (mantissa & 0x007f_ffff)
    }

    /// Parse a decimal string back into a `U256` (used for P2P `total_work` comparisons).
    pub fn from_dec_str(s: &str) -> Option<Self> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return None;
        }
        let mut acc = Self::ZERO;
        for ch in trimmed.bytes() {
            if !ch.is_ascii_digit() {
                return None;
            }
            let d = (ch - b'0') as u64;
            let mut carry = d as u128;
            for limb in &mut acc.0 {
                let v = (*limb as u128) * 10 + carry;
                *limb = v as u64;
                carry = v >> 64;
            }
            if carry != 0 {
                return None;
            }
        }
        Some(acc)
    }

    /// Compute cumulative PoW work contribution `floor(2^256 / (target + 1))` for a compact target.
    pub fn work_from_compact(compact: u32) -> Self {
        let Some(target) = Self::from_compact(compact) else {
            return Self::ZERO;
        };
        let (denom, ovf) = target.overflowing_add(&Self::ONE);
        if ovf {
            return Self::ONE;
        }
        let num = target.bitnot();
        let q = num.checked_div(&denom).unwrap_or(Self::ZERO);
        q.saturating_add(&Self::ONE)
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0[3]
            .cmp(&other.0[3])
            .then_with(|| self.0[2].cmp(&other.0[2]))
            .then_with(|| self.0[1].cmp(&other.0[1]))
            .then_with(|| self.0[0].cmp(&other.0[0]))
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_zero() {
            return f.write_str("0");
        }
        let mut tmp = *self;
        let mut digits = Vec::new();
        while !tmp.is_zero() {
            let mut rem = 0u128;
            for i in (0..4).rev() {
                let cur = (rem << 64) | (tmp.0[i] as u128);
                tmp.0[i] = (cur / 10) as u64;
                rem = cur % 10;
            }
            digits.push((b'0' + rem as u8) as char);
        }
        for c in digits.into_iter().rev() {
            write!(f, "{c}")?;
        }
        Ok(())
    }
}

/// Convert an intuitive leading-zero-bits difficulty (8..=64) into a canonical 256-bit compact `nBits` target.
pub fn compact_target_from_difficulty_bits(bits: u32) -> u32 {
    let clamped = bits.clamp(MIN_DIFFICULTY_BITS, MAX_DIFFICULTY_BITS);
    let mut bytes = [0xffu8; 32];
    let full_zero_bytes = (clamped / 8) as usize;
    for b in bytes.iter_mut().take(full_zero_bytes.min(32)) {
        *b = 0;
    }
    let rem_bits = clamped % 8;
    if full_zero_bytes < 32 && rem_bits > 0 {
        bytes[full_zero_bytes] = 0xffu8 >> rem_bits;
    }
    U256::from_be_bytes(bytes).to_compact()
}

/// Approximate leading zero bits corresponding to a compact `nBits` target (for human display / telemetry).
pub fn difficulty_bits_from_compact(compact: u32) -> u32 {
    U256::from_compact(compact)
        .map(|t| t.leading_zeros())
        .unwrap_or(0)
}

/// 256-bit hash serialized as lowercase hex in JSON.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Hash256(pub [u8; 32]);

impl Hash256 {
    pub const ZERO: Self = Self([0u8; 32]);

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_hex(s: &str) -> Result<Self, String> {
        let bytes = hex::decode(s.trim()).map_err(|e| format!("invalid hex: {e}"))?;
        if bytes.len() != 32 {
            return Err(format!("expected 32 bytes, got {}", bytes.len()));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn leading_zero_bits(&self) -> u32 {
        let mut total = 0u32;
        for byte in self.0 {
            if byte == 0 {
                total += 8;
            } else {
                total += byte.leading_zeros();
                break;
            }
        }
        total
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash256({})", &self.to_hex()[..16])
    }
}

impl Serialize for Hash256 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Hash256 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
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

mod hex_vec_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(items: &[Vec<u8>], serializer: S) -> Result<S::Ok, S::Error> {
        let hexes: Vec<String> = items.iter().map(hex::encode).collect();
        serde::Serialize::serialize(&hexes, serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Vec<u8>>, D::Error> {
        let hexes = Vec::<String>::deserialize(deserializer)?;
        hexes
            .into_iter()
            .map(|s| hex::decode(&s).map_err(serde::de::Error::custom))
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OutPoint {
    pub txid: Hash256,
    pub vout: u32,
}

impl fmt::Display for OutPoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.txid, self.vout)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxInput {
    pub prev_out: OutPoint,
    /// Post-quantum signature algorithm used to spend this UTXO (must match UTXO's locked scheme).
    #[serde(default)]
    pub scheme: SignatureScheme,
    /// Public key revealed only when spending the UTXO (1,952 B for ML-DSA-65, 32 B for SLH-DSA).
    /// Empty when `witness_pruned == true`.
    #[serde(with = "hex_bytes")]
    pub public_key: Vec<u8>,
    /// Post-quantum signature over the transaction sighash (3,309 B / 17,088 B / 7,856 B).
    /// Empty when `witness_pruned == true`.
    #[serde(with = "hex_bytes")]
    pub signature: Vec<u8>,
    /// True after historical witness data has been pruned from a deeply confirmed block.
    #[serde(default)]
    pub witness_pruned: bool,
    /// Original public key size in bytes before pruning (for audit/reporting).
    #[serde(default)]
    pub pruned_pk_bytes: usize,
    /// Original signature size in bytes before pruning (for audit/reporting).
    #[serde(default)]
    pub pruned_sig_bytes: usize,
    /// Present when spending a `SignatureScheme::PqScript` (P2PQSH) contract UTXO.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub redeem_script: Option<PqScript>,
    /// Initial witness stack pushed before executing `redeem_script`.
    #[serde(with = "hex_vec_bytes", default, skip_serializing_if = "Vec::is_empty")]
    pub script_witness: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxOutput {
    /// Value in atomic quanta (1 PQC = 100,000,000 quanta).
    pub amount: u64,
    /// Cryptographic signature scheme required to unlock this UTXO.
    #[serde(default)]
    pub scheme: SignatureScheme,
    /// Full 32-byte SHA3-256 hash of `(scheme || recipient_public_key)` (P2PQPKH).
    pub recipient_hash: Hash256,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transaction {
    pub version: u32,
    pub inputs: Vec<TxInput>,
    pub outputs: Vec<TxOutput>,
    pub lock_time: u64,
    /// Present only for coinbase transactions (BIP-34 style height commitment).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coinbase_height: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coinbase_memo: Option<String>,
    /// Cached witness transaction ID preserved when historical PQ signatures are pruned.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub pruned_wtxid: Option<Hash256>,
}

impl Transaction {
    pub fn is_coinbase(&self) -> bool {
        self.inputs.is_empty() && self.coinbase_height.is_some()
    }

    pub fn new_coinbase(
        height: u64,
        scheme: SignatureScheme,
        recipient_hash: Hash256,
        reward_plus_fees: u64,
        memo: Option<String>,
    ) -> Self {
        Self::new_coinbase_outputs(
            height,
            vec![TxOutput {
                amount: reward_plus_fees,
                scheme,
                recipient_hash,
            }],
            memo,
        )
    }

    pub fn new_coinbase_outputs(height: u64, outputs: Vec<TxOutput>, memo: Option<String>) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            inputs: Vec::new(),
            outputs,
            lock_time: 0,
            coinbase_height: Some(height),
            coinbase_memo: memo,
            pruned_wtxid: None,
        }
    }

    /// Canonical Protocol v4 (BIP-143/341-style) domain-separated SHA3-256 sighash for signing
    /// input `input_index`. Commits to version, every spent input's `(outpoint, input_scheme,
    /// spent_amount, spent_scheme, spent_recipient_hash)`, all new outputs, `lock_time`, and
    /// `input_index` — giving hardware/offline signers unambiguous fee & downgrade safety.
    pub fn sighash(&self, input_index: usize, spent_outputs: &[TxOutput]) -> Hash256 {
        debug_assert_eq!(
            self.inputs.len(),
            spent_outputs.len(),
            "spent_outputs must align 1:1 with transaction inputs"
        );
        let mut hasher = Sha3_256::new();
        hasher.update(b"PQCHAIN_TX_SIGHASH_V3");
        hasher.update(self.version.to_le_bytes());
        hasher.update((self.inputs.len() as u32).to_le_bytes());
        for (inp, spent) in self.inputs.iter().zip(spent_outputs.iter()) {
            hasher.update(inp.prev_out.txid.as_bytes());
            hasher.update(inp.prev_out.vout.to_le_bytes());
            hasher.update([inp.scheme.version_byte()]);
            hasher.update(spent.amount.to_le_bytes());
            hasher.update([spent.scheme.version_byte()]);
            hasher.update(spent.recipient_hash.as_bytes());
        }
        hasher.update((self.outputs.len() as u32).to_le_bytes());
        for out in &self.outputs {
            hasher.update(out.amount.to_le_bytes());
            hasher.update([out.scheme.version_byte()]);
            hasher.update(out.recipient_hash.as_bytes());
        }
        hasher.update(self.lock_time.to_le_bytes());
        hasher.update((input_index as u32).to_le_bytes());
        Hash256(hasher.finalize().into())
    }

    /// Legacy v2/v3 sighash (omitted spent UTXO amounts) — retained solely for negative tests
    /// verifying that old-style signatures are rejected under Protocol v4.
    pub fn legacy_sighash_v2(&self, input_index: usize) -> Hash256 {
        let mut hasher = Sha3_256::new();
        hasher.update(b"PQCHAIN_TX_SIGHASH_V2");
        hasher.update(self.version.to_le_bytes());
        hasher.update((self.inputs.len() as u32).to_le_bytes());
        for inp in &self.inputs {
            hasher.update(inp.prev_out.txid.as_bytes());
            hasher.update(inp.prev_out.vout.to_le_bytes());
            hasher.update([inp.scheme.version_byte()]);
        }
        hasher.update((self.outputs.len() as u32).to_le_bytes());
        for out in &self.outputs {
            hasher.update(out.amount.to_le_bytes());
            hasher.update([out.scheme.version_byte()]);
            hasher.update(out.recipient_hash.as_bytes());
        }
        hasher.update(self.lock_time.to_le_bytes());
        hasher.update((input_index as u32).to_le_bytes());
        Hash256(hasher.finalize().into())
    }

    /// Non-witness transaction ID (SegWit-style) using SHA3-256.
    /// Excludes public keys and signatures to prevent transaction malleability.
    pub fn txid(&self) -> Hash256 {
        let mut hasher = Sha3_256::new();
        hasher.update(b"PQCHAIN_TXID_V2");
        hasher.update(self.version.to_le_bytes());
        hasher.update((self.inputs.len() as u32).to_le_bytes());
        for inp in &self.inputs {
            hasher.update(inp.prev_out.txid.as_bytes());
            hasher.update(inp.prev_out.vout.to_le_bytes());
            hasher.update([inp.scheme.version_byte()]);
        }
        hasher.update((self.outputs.len() as u32).to_le_bytes());
        for out in &self.outputs {
            hasher.update(out.amount.to_le_bytes());
            hasher.update([out.scheme.version_byte()]);
            hasher.update(out.recipient_hash.as_bytes());
        }
        hasher.update(self.lock_time.to_le_bytes());
        if let Some(h) = self.coinbase_height {
            hasher.update([1u8]);
            hasher.update(h.to_le_bytes());
        } else {
            hasher.update([0u8]);
        }
        if let Some(memo) = &self.coinbase_memo {
            hasher.update((memo.len() as u32).to_le_bytes());
            hasher.update(memo.as_bytes());
        } else {
            hasher.update(0u32.to_le_bytes());
        }
        Hash256(hasher.finalize().into())
    }

    /// Witness transaction ID using SHA3-256: commits to all post-quantum witness data.
    /// Returns the preserved `pruned_wtxid` if historical witnesses have been pruned.
    pub fn wtxid(&self) -> Hash256 {
        if let Some(cached) = self.pruned_wtxid {
            return cached;
        }
        let mut hasher = Sha3_256::new();
        hasher.update(b"PQCHAIN_WTXID_V2");
        hasher.update(self.txid().as_bytes());
        for inp in &self.inputs {
            hasher.update([inp.scheme.version_byte()]);
            hasher.update((inp.public_key.len() as u32).to_le_bytes());
            hasher.update(&inp.public_key);
            hasher.update((inp.signature.len() as u32).to_le_bytes());
            hasher.update(&inp.signature);
            if let Some(ref script) = inp.redeem_script {
                let sb = script.canonical_bytes();
                hasher.update((sb.len() as u32).to_le_bytes());
                hasher.update(&sb);
            } else {
                hasher.update(0u32.to_le_bytes());
            }
            hasher.update((inp.script_witness.len() as u32).to_le_bytes());
            for item in &inp.script_witness {
                hasher.update((item.len() as u32).to_le_bytes());
                hasher.update(item);
            }
        }
        Hash256(hasher.finalize().into())
    }

    pub fn is_witness_pruned(&self) -> bool {
        self.pruned_wtxid.is_some() || self.inputs.iter().any(|i| i.witness_pruned)
    }

    /// Strip large ML-DSA/SLH-DSA public key and signature bytes from a confirmed transaction
    /// while preserving its `txid`, `wtxid` commitment, outputs, and SPV Merkle verifiability.
    /// Returns `(inputs_pruned, bytes_freed)`.
    pub fn prune_witness(&mut self) -> (usize, usize) {
        if self.is_coinbase() || self.is_witness_pruned() {
            return (0, 0);
        }
        let cached_wtxid = self.wtxid();
        let mut inputs_pruned = 0usize;
        let mut bytes_freed = 0usize;
        for inp in &mut self.inputs {
            if !inp.witness_pruned {
                let script_bytes = inp
                    .redeem_script
                    .as_ref()
                    .map(|s| s.canonical_bytes().len())
                    .unwrap_or(0);
                let witness_stack_bytes: usize = inp.script_witness.iter().map(|v| v.len()).sum();
                inp.pruned_pk_bytes = inp.public_key.len() + script_bytes;
                inp.pruned_sig_bytes = inp.signature.len() + witness_stack_bytes;
                bytes_freed += inp.pruned_pk_bytes + inp.pruned_sig_bytes;
                inp.public_key.clear();
                inp.public_key.shrink_to_fit();
                inp.signature.clear();
                inp.signature.shrink_to_fit();
                inp.redeem_script = None;
                inp.script_witness.clear();
                inp.script_witness.shrink_to_fit();
                inp.witness_pruned = true;
                inputs_pruned += 1;
            }
        }
        if inputs_pruned > 0 {
            self.pruned_wtxid = Some(cached_wtxid);
        }
        (inputs_pruned, bytes_freed)
    }

    /// Non-witness base byte size of the transaction (header, outpoints, outputs, memo).
    pub fn base_byte_size(&self) -> usize {
        let header = 4 + 8 + 4 + 4;
        let inputs_base = self.inputs.len() * (32 + 4 + 1);
        let outputs_size = self.outputs.len() * (8 + 1 + 32);
        let memo_size = self.coinbase_memo.as_ref().map(|m| m.len()).unwrap_or(0);
        header + inputs_base + outputs_size + memo_size
    }

    /// Post-quantum witness byte size (public keys, signatures, PQScript redeem scripts & witness stacks).
    pub fn witness_byte_size(&self) -> usize {
        self.inputs
            .iter()
            .map(|i| {
                let script_len = i
                    .redeem_script
                    .as_ref()
                    .map(|s| s.canonical_bytes().len())
                    .unwrap_or(0);
                let witness_len: usize = i.script_witness.iter().map(|w| w.len()).sum();
                i.public_key.len() + i.signature.len() + script_len + witness_len
            })
            .sum()
    }

    /// Total binary footprint including post-quantum witness material.
    pub fn raw_byte_size(&self) -> usize {
        self.base_byte_size() + self.witness_byte_size()
    }

    /// SegWit-style transaction weight: `4 * base_bytes + 1 * witness_bytes`.
    pub fn weight(&self) -> usize {
        self.base_byte_size()
            .saturating_mul(4)
            .saturating_add(self.witness_byte_size())
    }

    /// Minimum required fee (in quanta) for a given fee rate in quanta per 1,000 weight units.
    pub fn min_fee_for_rate(&self, min_fee_per_kw: u64) -> u64 {
        if min_fee_per_kw == 0 {
            return 0;
        }
        let w = self.weight() as u128;
        let prod = w.saturating_mul(min_fee_per_kw as u128);
        prod.div_ceil(1_000) as u64
    }

    /// Effective fee rate in quanta per 1,000 weight units.
    pub fn fee_rate_per_kw(&self, fee_quanta: u64) -> u64 {
        let w = self.weight().max(1) as u128;
        ((fee_quanta as u128).saturating_mul(1_000) / w) as u64
    }

    pub fn total_output_amount(&self) -> Option<u64> {
        self.outputs
            .iter()
            .try_fold(0u64, |acc, out| acc.checked_add(out.amount))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub version: u32,
    pub height: u64,
    pub prev_hash: Hash256,
    /// SHA3-256 Merkle root of transaction IDs (non-witness).
    pub merkle_root: Hash256,
    /// SHA3-256 Merkle root of witness transaction IDs (commits all ML-DSA & SLH-DSA signatures).
    pub witness_root: Hash256,
    pub timestamp: u64,
    /// Bitcoin-style 256-bit compact PoW target (`nBits`); valid blocks satisfy `pow_hash <= target`.
    pub compact_target: u32,
    pub nonce: u64,
}

impl BlockHeader {
    pub fn header_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(4 + 8 + 32 + 32 + 32 + 8 + 4 + 8);
        buf.extend_from_slice(&self.version.to_le_bytes());
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(self.prev_hash.as_bytes());
        buf.extend_from_slice(self.merkle_root.as_bytes());
        buf.extend_from_slice(self.witness_root.as_bytes());
        buf.extend_from_slice(&self.timestamp.to_le_bytes());
        buf.extend_from_slice(&self.compact_target.to_le_bytes());
        buf.extend_from_slice(&self.nonce.to_le_bytes());
        buf
    }

    /// Quantum-resistant 256-bit BLAKE3 Proof-of-Work hash of the Protocol v4 header.
    pub fn pow_hash(&self) -> Hash256 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"PQCHAIN_POW_HEADER_V4");
        hasher.update(&self.header_bytes());
        Hash256(*hasher.finalize().as_bytes())
    }

    /// Expanded 256-bit PoW target decoded from `compact_target` (`nBits`).
    pub fn target(&self) -> Option<U256> {
        U256::from_compact(self.compact_target)
    }

    /// Equivalent leading zero bits for telemetry/UI display.
    pub fn difficulty_bits(&self) -> u32 {
        difficulty_bits_from_compact(self.compact_target)
    }

    /// True iff `U256(BLAKE3(header)) <= target(compact_target)`.
    pub fn meets_difficulty(&self) -> bool {
        let Some(target) = self.target() else {
            return false;
        };
        let hash_val = U256::from_be_bytes(*self.pow_hash().as_bytes());
        hash_val <= target
    }

    /// Exact cumulative work contribution of this block: `floor(2^256 / (target + 1))`.
    pub fn work(&self) -> U256 {
        U256::work_from_compact(self.compact_target)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
}

impl Block {
    pub fn hash(&self) -> Hash256 {
        self.header.pow_hash()
    }

    pub fn raw_byte_size(&self) -> usize {
        128 + self
            .transactions
            .iter()
            .map(|tx| tx.raw_byte_size())
            .sum::<usize>()
    }

    /// Total block weight in weight units (`4 * header_bytes + sum(tx.weight())`).
    pub fn weight(&self) -> usize {
        (128usize * 4).saturating_add(
            self.transactions
                .iter()
                .map(|tx| tx.weight())
                .fold(0usize, |acc, w| acc.saturating_add(w)),
        )
    }

    pub fn is_witness_pruned(&self) -> bool {
        self.transactions.iter().any(|tx| tx.is_witness_pruned())
    }

    pub fn pruned_witness_bytes(&self) -> usize {
        self.transactions
            .iter()
            .flat_map(|tx| tx.inputs.iter())
            .filter(|i| i.witness_pruned)
            .map(|i| i.pruned_pk_bytes + i.pruned_sig_bytes)
            .sum()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Utxo {
    pub out_point: OutPoint,
    pub output: TxOutput,
    pub height: u64,
    pub is_coinbase: bool,
}

/// Compute a domain-separated SHA3-256 Merkle root over a list of 256-bit hashes.
pub fn compute_merkle_root(hashes: &[Hash256]) -> Hash256 {
    if hashes.is_empty() {
        return Hash256::ZERO;
    }
    let mut level: Vec<Hash256> = hashes
        .iter()
        .map(|h| {
            let mut hasher = Sha3_256::new();
            hasher.update([0x00]); // Leaf domain separator
            hasher.update(h.as_bytes());
            Hash256(hasher.finalize().into())
        })
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut hasher = Sha3_256::new();
            hasher.update([0x01]); // Internal node domain separator
            hasher.update(left.as_bytes());
            hasher.update(right.as_bytes());
            next.push(Hash256(hasher.finalize().into()));
        }
        level = next;
    }

    level[0]
}

/// Block reward subsidy with Bitcoin-style halving every HALVING_INTERVAL blocks.
pub fn block_subsidy(height: u64) -> u64 {
    let halvings = height / HALVING_INTERVAL;
    if halvings >= 64 {
        0
    } else {
        INITIAL_BLOCK_REWARD >> halvings
    }
}

pub fn format_pqc(quanta: u64) -> String {
    let whole = quanta / COIN;
    let frac = quanta % COIN;
    format!("{whole}.{frac:08} PQC")
}
