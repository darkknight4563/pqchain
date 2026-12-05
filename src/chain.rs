use crate::crypto::{
    SignatureScheme, decode_address, encode_address, pubkey_hash, verify_signature,
};
use crate::error::{PqChainError, Result};
use crate::script::{ScriptContext, execute_script};
use crate::spv::{SpvProof, generate_spv_proof};
use crate::types::{
    Block, BlockHeader, COINBASE_MATURITY, DEFAULT_DIFFICULTY_BITS, DEFAULT_MAX_MEMPOOL_BYTES,
    DIFFICULTY_ADJUSTMENT_INTERVAL, HALVING_INTERVAL, Hash256, INITIAL_BLOCK_REWARD,
    MAX_BLOCK_WEIGHT, MAX_DIFFICULTY_BITS, MAX_FUTURE_BLOCK_TIME_SECS, MAX_TX_RAW_BYTES,
    MIN_DIFFICULTY_BITS, MIN_RELAY_FEE_QUANTA_PER_KW, MTP_WINDOW, OutPoint, PROTOCOL_VERSION,
    TARGET_BLOCK_TIME_SECS, Transaction, TxOutput, U256, Utxo, compact_target_from_difficulty_bits,
    compute_merkle_root, difficulty_bits_from_compact,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Fixed genesis timestamp so all nodes share the identical deterministic genesis block.
pub const GENESIS_TIMESTAMP: u64 = 1_764_871_200; // 2025-12-04T18:00:00Z
pub const GENESIS_MEMO: &str =
    "PQChain v4 Genesis :: ML-DSA-65 + SLH-DSA + ML-KEM-768 + CompactTarget + MTP + BIP143-Sighash";

/// Hard consensus cap on protocol treasury split (25% = 2,500 bps).
pub const MAX_TREASURY_BPS: u16 = 2_500;

fn default_coinbase_maturity() -> u64 {
    COINBASE_MATURITY
}

fn default_network_name() -> String {
    "testnet".to_string()
}

fn default_initial_reward() -> u64 {
    INITIAL_BLOCK_REWARD
}

fn default_halving_interval() -> u64 {
    HALVING_INTERVAL
}

fn default_max_tx_bytes() -> usize {
    MAX_TX_RAW_BYTES
}

fn default_max_block_weight() -> usize {
    MAX_BLOCK_WEIGHT
}

fn default_min_relay_fee_per_kw() -> u64 {
    MIN_RELAY_FEE_QUANTA_PER_KW
}

fn default_max_mempool_bytes() -> usize {
    DEFAULT_MAX_MEMPOOL_BYTES
}

/// Consensus-enforced protocol treasury split paid out of block subsidy (never tx fees).
/// Supports any valid `pq1...` address, including a PQScript 2-of-3 Multisig + CLTV vault.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreasuryConfig {
    /// Destination `pq1...` address (ML-DSA-65, SLH-DSA, or PQScript P2PQSH vault).
    pub address: String,
    /// Share of block subsidy in basis points (e.g., 1000 = 10.00%, max 2500 = 25.00%).
    pub share_bps: u16,
    /// Block height at which the treasury split ends (0 = no sunset; `height <= sunset_height` is active).
    pub sunset_height: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChainConfig {
    #[serde(default = "default_network_name")]
    pub network_name: String,
    pub initial_difficulty_bits: u32,
    pub target_block_time_secs: u64,
    pub difficulty_adjustment_interval: u64,
    /// When true, difficulty stays fixed at `initial_difficulty_bits` (useful for deterministic demos/tests).
    pub fixed_difficulty: bool,
    /// Initial block subsidy in quanta (default 50 PQC = 5,000,000,000 quanta).
    #[serde(default = "default_initial_reward")]
    pub initial_block_reward: u64,
    /// Blocks per halving epoch (default 210,000).
    #[serde(default = "default_halving_interval")]
    pub halving_interval: u64,
    /// Optional consensus-enforced protocol treasury split.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub treasury: Option<TreasuryConfig>,
    /// Required confirmations before a coinbase UTXO can be spent (Protocol v4 default: 100 blocks).
    #[serde(default = "default_coinbase_maturity")]
    pub coinbase_maturity: u64,
    /// Maximum raw serialized byte size of a single transaction (default 128 KiB).
    #[serde(default = "default_max_tx_bytes")]
    pub max_tx_bytes: usize,
    /// Maximum block weight in weight units (4x base + 1x witness, default 4,000,000 WU).
    #[serde(default = "default_max_block_weight")]
    pub max_block_weight: usize,
    /// Minimum relay & block-inclusion fee rate in quanta per 1,000 weight units (default 1,000).
    #[serde(default = "default_min_relay_fee_per_kw")]
    pub min_relay_fee_per_kw: u64,
    /// Maximum mempool footprint in raw bytes before lowest-feerate eviction (default 8 MiB).
    #[serde(default = "default_max_mempool_bytes")]
    pub max_mempool_bytes: usize,
    /// Public bootstrap seed node P2P addresses (`host:port`) for automatic peer discovery.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seed_nodes: Vec<String>,
}

impl Default for ChainConfig {
    fn default() -> Self {
        Self {
            network_name: default_network_name(),
            initial_difficulty_bits: DEFAULT_DIFFICULTY_BITS,
            target_block_time_secs: TARGET_BLOCK_TIME_SECS,
            difficulty_adjustment_interval: DIFFICULTY_ADJUSTMENT_INTERVAL,
            fixed_difficulty: false,
            initial_block_reward: INITIAL_BLOCK_REWARD,
            halving_interval: HALVING_INTERVAL,
            treasury: None,
            coinbase_maturity: COINBASE_MATURITY,
            max_tx_bytes: MAX_TX_RAW_BYTES,
            max_block_weight: MAX_BLOCK_WEIGHT,
            min_relay_fee_per_kw: MIN_RELAY_FEE_QUANTA_PER_KW,
            max_mempool_bytes: DEFAULT_MAX_MEMPOOL_BYTES,
            seed_nodes: Vec::new(),
        }
    }
}

impl ChainConfig {
    /// Validate emission & treasury parameters before initializing a chain.
    pub fn validate(&self) -> Result<()> {
        if self.network_name.trim().is_empty() {
            return Err(PqChainError::InvalidBlock(
                "network_name must not be empty".to_string(),
            ));
        }
        if self.halving_interval == 0 {
            return Err(PqChainError::InvalidBlock(
                "halving_interval must be >= 1".to_string(),
            ));
        }
        if let Some(ref t) = self.treasury {
            decode_address(&t.address)?;
            if t.share_bps > MAX_TREASURY_BPS {
                return Err(PqChainError::InvalidBlock(format!(
                    "treasury share_bps {} exceeds consensus cap {} (25%)",
                    t.share_bps, MAX_TREASURY_BPS
                )));
            }
        }
        Ok(())
    }

    /// Block reward subsidy at `height` under this network's emission schedule.
    pub fn block_subsidy(&self, height: u64) -> u64 {
        let interval = self.halving_interval.max(1);
        let halvings = height / interval;
        if halvings >= 64 {
            0
        } else {
            self.initial_block_reward >> halvings
        }
    }

    /// Theoretical hard supply cap in quanta for this emission schedule (`2 * initial_reward * halving_interval`).
    pub fn max_supply_quanta(&self) -> u128 {
        let mut total = 0u128;
        let mut reward = self.initial_block_reward;
        let interval = self.halving_interval.max(1) as u128;
        while reward > 0 {
            total += (reward as u128) * interval;
            reward >>= 1;
        }
        total
    }

    /// Returns `Some((scheme, recipient_hash, treasury_amount))` when protocol treasury is active at `height`.
    pub fn treasury_payout(&self, height: u64) -> Option<(SignatureScheme, Hash256, u64)> {
        if height == 0 {
            return None;
        }
        let t = self.treasury.as_ref()?;
        if t.share_bps == 0 {
            return None;
        }
        if t.sunset_height > 0 && height > t.sunset_height {
            return None;
        }
        let subsidy = self.block_subsidy(height);
        if subsidy == 0 {
            return None;
        }
        let (scheme, hash) = decode_address(&t.address).ok()?;
        let amount = ((subsidy as u128) * (t.share_bps as u128) / 10_000u128) as u64;
        if amount == 0 {
            return None;
        }
        Some((scheme, hash, amount))
    }

    pub fn genesis_memo(&self) -> String {
        let base = match &self.treasury {
            Some(t) if t.share_bps > 0 => format!(
                "{GENESIS_MEMO} | net={} | reward={} | halving={} | treasury={}:{}bps:sunset={}",
                self.network_name,
                self.initial_block_reward,
                self.halving_interval,
                t.address,
                t.share_bps,
                t.sunset_height
            ),
            _ if self.network_name != "testnet"
                || self.initial_block_reward != INITIAL_BLOCK_REWARD
                || self.halving_interval != HALVING_INTERVAL =>
            {
                format!(
                    "{GENESIS_MEMO} | net={} | reward={} | halving={} | treasury=none",
                    self.network_name, self.initial_block_reward, self.halving_interval
                )
            }
            _ => GENESIS_MEMO.to_string(),
        };
        if self.coinbase_maturity != COINBASE_MATURITY {
            format!("{base} | maturity={}", self.coinbase_maturity)
        } else {
            base
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SchemeUtxoStats {
    pub scheme: SignatureScheme,
    pub display_name: String,
    pub family: String,
    pub utxo_count: usize,
    pub total_quanta: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PruneReport {
    pub keep_recent_blocks: u64,
    pub cutoff_height: u64,
    pub blocks_pruned: usize,
    pub inputs_pruned: usize,
    pub bytes_before: usize,
    pub bytes_after: usize,
    pub bytes_saved: usize,
    pub savings_percent: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChainSummary {
    pub protocol_version: u32,
    pub height: u64,
    pub tip_hash: Hash256,
    pub genesis_hash: Hash256,
    pub next_difficulty_bits: u32,
    pub next_compact_target: String,
    pub total_work: String,
    pub total_transactions: usize,
    pub utxo_count: usize,
    pub total_supply_quanta: u64,
    pub mempool_size: usize,
    pub pruned_blocks_count: usize,
    pub total_witness_bytes_saved: usize,
    pub utxos_by_scheme: Vec<SchemeUtxoStats>,
}

#[derive(Serialize, Deserialize)]
struct PersistedChain {
    config: ChainConfig,
    blocks: Vec<Block>,
}

/// Core crypto-agile post-quantum UTXO Proof-of-Work blockchain state machine.
pub struct Blockchain {
    pub config: ChainConfig,
    pub blocks: Vec<Block>,
    pub utxos: BTreeMap<OutPoint, Utxo>,
    pub mempool: BTreeMap<Hash256, Transaction>,
    pub mempool_fees: BTreeMap<Hash256, u64>,
}

impl Blockchain {
    /// Create a fresh chain initialized with the deterministic genesis block for `config`.
    pub fn new(config: ChainConfig) -> Self {
        let genesis = build_genesis_block_for_config(&config);
        let mut chain = Self {
            config,
            blocks: Vec::new(),
            utxos: BTreeMap::new(),
            mempool: BTreeMap::new(),
            mempool_fees: BTreeMap::new(),
        };
        chain.apply_genesis(genesis);
        chain
    }

    /// Reconstruct a `Blockchain` from already-validated `redb` persisted state without re-running PoW/signatures.
    pub fn from_verified_parts(
        config: ChainConfig,
        blocks: Vec<Block>,
        utxos: BTreeMap<OutPoint, Utxo>,
    ) -> Self {
        Self {
            config,
            blocks,
            utxos,
            mempool: BTreeMap::new(),
            mempool_fees: BTreeMap::new(),
        }
    }

    /// Build a Bitcoin-style exponentially spaced block locator (last 10 tips, then doubling steps to genesis)
    /// for headers-first delta sync (`P2pMessage::GetHeaders`).
    pub fn build_block_locator(&self) -> Vec<Hash256> {
        let mut locator = Vec::new();
        if self.blocks.is_empty() {
            return locator;
        }
        let mut step = 1usize;
        let mut idx = self.blocks.len() - 1;
        loop {
            locator.push(self.blocks[idx].hash());
            if idx == 0 {
                break;
            }
            if locator.len() >= 10 {
                step = step.saturating_mul(2);
            }
            idx = idx.saturating_sub(step);
        }
        locator
    }

    fn apply_genesis(&mut self, genesis: Block) {
        let mut new_utxos = BTreeMap::new();
        for tx in &genesis.transactions {
            let txid = tx.txid();
            for (vout, out) in tx.outputs.iter().enumerate() {
                let op = OutPoint {
                    txid,
                    vout: vout as u32,
                };
                new_utxos.insert(
                    op.clone(),
                    Utxo {
                        out_point: op,
                        output: out.clone(),
                        height: 0,
                        is_coinbase: true,
                    },
                );
            }
        }
        self.blocks = vec![genesis];
        self.utxos = new_utxos;
        self.mempool.clear();
        self.mempool_fees.clear();
    }

    pub fn load_or_create(path: &Path, config: ChainConfig) -> Result<Self> {
        if path.exists() {
            let raw = fs::read_to_string(path)?;
            let persisted: PersistedChain = serde_json::from_str(&raw)?;
            let mut chain = Self::new(persisted.config);
            if persisted.blocks.len() > 1 {
                // Local persisted chain was already signature-validated before any witness pruning.
                chain.try_replace_chain_internal(persisted.blocks, true)?;
            }
            Ok(chain)
        } else {
            let chain = Self::new(config);
            chain.save(path)?;
            Ok(chain)
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let persisted = PersistedChain {
            config: self.config.clone(),
            blocks: self.blocks.clone(),
        };
        let tmp = path.with_extension("json.tmp");
        let data = serde_json::to_string_pretty(&persisted)?;
        fs::write(&tmp, data)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn height(&self) -> u64 {
        self.blocks.last().map(|b| b.header.height).unwrap_or(0)
    }

    pub fn tip(&self) -> &Block {
        self.blocks.last().expect("chain always has genesis")
    }

    pub fn genesis(&self) -> &Block {
        self.blocks.first().expect("chain always has genesis")
    }

    pub fn total_work(&self) -> U256 {
        self.blocks
            .iter()
            .fold(U256::ZERO, |acc, b| acc.saturating_add(&b.header.work()))
    }

    pub fn summary(&self) -> ChainSummary {
        let total_transactions: usize = self.blocks.iter().map(|b| b.transactions.len()).sum();
        let total_supply_quanta: u64 = self.utxos.values().map(|u| u.output.amount).sum();
        let utxos_by_scheme = SignatureScheme::ALL
            .iter()
            .map(|&scheme| {
                let mut count = 0usize;
                let mut total = 0u64;
                for u in self.utxos.values() {
                    if u.output.scheme == scheme && u.output.amount > 0 {
                        count += 1;
                        total = total.saturating_add(u.output.amount);
                    }
                }
                SchemeUtxoStats {
                    scheme,
                    display_name: scheme.display_name().to_string(),
                    family: scheme.security_family().to_string(),
                    utxo_count: count,
                    total_quanta: total,
                }
            })
            .collect();

        let pruned_blocks_count = self.blocks.iter().filter(|b| b.is_witness_pruned()).count();
        let total_witness_bytes_saved: usize =
            self.blocks.iter().map(|b| b.pruned_witness_bytes()).sum();

        let next_compact = self.next_compact_target();
        ChainSummary {
            protocol_version: PROTOCOL_VERSION,
            height: self.height(),
            tip_hash: self.tip().hash(),
            genesis_hash: self.genesis().hash(),
            next_difficulty_bits: difficulty_bits_from_compact(next_compact),
            next_compact_target: format!("0x{next_compact:08x}"),
            total_work: self.total_work().to_string(),
            total_transactions,
            utxo_count: self.utxos.len(),
            total_supply_quanta,
            mempool_size: self.mempool.len(),
            pruned_blocks_count,
            total_witness_bytes_saved,
            utxos_by_scheme,
        }
    }

    /// Generate a compact domain-separated SHA3-256 SPV Merkle inclusion proof for a confirmed tx.
    /// Works identically even after the block's historical PQ witnesses have been pruned!
    pub fn generate_spv_proof(&self, txid: &Hash256) -> Result<SpvProof> {
        let tip_height = self.height();
        for block in self.blocks.iter().rev() {
            if block.transactions.iter().any(|tx| &tx.txid() == txid) {
                return generate_spv_proof(block, txid, tip_height);
            }
        }
        Err(PqChainError::UtxoNotFound(format!(
            "confirmed transaction {txid} not found in blockchain"
        )))
    }

    /// Prune large ML-DSA-65 / SLH-DSA witness payloads from deeply confirmed historical blocks
    /// while keeping the last `keep_recent_blocks` blocks fully unpruned for reorg safety.
    pub fn prune_witnesses(&mut self, keep_recent_blocks: u64) -> PruneReport {
        let tip_height = self.height();
        let cutoff_height = tip_height.saturating_sub(keep_recent_blocks);
        let bytes_before: usize = self.blocks.iter().map(|b| b.raw_byte_size()).sum();

        let mut blocks_pruned = 0usize;
        let mut inputs_pruned = 0usize;
        let mut bytes_saved = 0usize;

        for block in &mut self.blocks {
            if block.header.height == 0 || block.header.height > cutoff_height {
                continue;
            }
            let mut block_touched = false;
            for tx in &mut block.transactions {
                let (inps, freed) = tx.prune_witness();
                if inps > 0 {
                    block_touched = true;
                    inputs_pruned += inps;
                    bytes_saved += freed;
                }
            }
            if block_touched {
                blocks_pruned += 1;
            }
        }

        let bytes_after: usize = self.blocks.iter().map(|b| b.raw_byte_size()).sum();
        let savings_percent = if bytes_before > 0 {
            (bytes_saved as f64 / bytes_before as f64) * 100.0
        } else {
            0.0
        };

        PruneReport {
            keep_recent_blocks,
            cutoff_height,
            blocks_pruned,
            inputs_pruned,
            bytes_before,
            bytes_after,
            bytes_saved,
            savings_percent,
        }
    }

    pub fn next_compact_target(&self) -> u32 {
        expected_compact_target_for_height(&self.blocks, self.height() + 1, &self.config)
    }

    pub fn next_difficulty_bits(&self) -> u32 {
        difficulty_bits_from_compact(self.next_compact_target())
    }

    pub fn utxos_for_owner(&self, scheme: SignatureScheme, recipient_hash: &Hash256) -> Vec<Utxo> {
        self.utxos
            .values()
            .filter(|u| u.output.scheme == scheme && &u.output.recipient_hash == recipient_hash)
            .cloned()
            .collect()
    }

    pub fn balance_for_owner(&self, scheme: SignatureScheme, recipient_hash: &Hash256) -> u64 {
        self.utxos
            .values()
            .filter(|u| u.output.scheme == scheme && &u.output.recipient_hash == recipient_hash)
            .map(|u| u.output.amount)
            .sum()
    }

    pub fn block_by_height(&self, height: u64) -> Option<&Block> {
        self.blocks.get(height as usize)
    }

    pub fn block_by_hash(&self, hash: &Hash256) -> Option<&Block> {
        self.blocks.iter().find(|b| b.hash() == *hash)
    }

    pub fn find_transaction(&self, txid: &Hash256) -> Option<(Option<u64>, Transaction)> {
        if let Some(tx) = self.mempool.get(txid) {
            return Some((None, tx.clone()));
        }
        for block in self.blocks.iter().rev() {
            for tx in &block.transactions {
                if tx.txid() == *txid {
                    return Some((Some(block.header.height), tx.clone()));
                }
            }
        }
        None
    }

    /// Total raw byte footprint currently occupied by mempool transactions.
    pub fn mempool_bytes(&self) -> usize {
        self.mempool.values().map(|t| t.raw_byte_size()).sum()
    }

    /// Validate and insert a transaction into the mempool, enforcing max tx size,
    /// minimum relay fee rate (quanta/kWU), and the mempool byte cap with lowest-feerate eviction.
    /// Returns `Ok(true)` if newly added, `Ok(false)` if already present.
    pub fn add_to_mempool(&mut self, tx: Transaction) -> Result<bool> {
        if tx.is_coinbase() {
            return Err(PqChainError::InvalidTransaction(
                "coinbase transactions cannot enter mempool".to_string(),
            ));
        }
        let tx_size = tx.raw_byte_size();
        if tx_size > self.config.max_tx_bytes {
            return Err(PqChainError::InvalidTransaction(format!(
                "transaction size {tx_size} B exceeds max_tx_bytes ({} B)",
                self.config.max_tx_bytes
            )));
        }
        if tx_size > self.config.max_mempool_bytes {
            return Err(PqChainError::InvalidTransaction(format!(
                "transaction size {tx_size} B exceeds max_mempool_bytes ({} B)",
                self.config.max_mempool_bytes
            )));
        }
        let txid = tx.txid();
        if self.mempool.contains_key(&txid) {
            return Ok(false);
        }

        let mempool_spent: HashSet<OutPoint> = self
            .mempool
            .values()
            .flat_map(|existing| existing.inputs.iter().map(|i| i.prev_out.clone()))
            .collect();
        for inp in &tx.inputs {
            if mempool_spent.contains(&inp.prev_out) {
                return Err(PqChainError::DoubleSpend(inp.prev_out.to_string()));
            }
        }

        let next_height = self.height() + 1;
        let fee = validate_regular_transaction_full(
            &tx,
            &self.utxos,
            next_height,
            self.config.coinbase_maturity,
            false,
        )?;
        let min_fee = tx.min_fee_for_rate(self.config.min_relay_fee_per_kw);
        if fee < min_fee {
            return Err(PqChainError::InvalidTransaction(format!(
                "transaction fee {fee} quanta is below minimum relay fee {min_fee} quanta ({} quanta/kWU, weight {} WU)",
                self.config.min_relay_fee_per_kw,
                tx.weight()
            )));
        }

        // Enforce mempool byte cap via lowest-feerate eviction.
        let current_bytes = self.mempool_bytes();
        if current_bytes.saturating_add(tx_size) > self.config.max_mempool_bytes {
            let new_feerate = tx.fee_rate_per_kw(fee);
            let mut candidates: Vec<(u64, Hash256, usize)> = self
                .mempool
                .iter()
                .map(|(id, existing)| {
                    let f = self.mempool_fees.get(id).copied().unwrap_or(0);
                    (existing.fee_rate_per_kw(f), *id, existing.raw_byte_size())
                })
                .collect();
            candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

            let mut freed = 0usize;
            let mut victims = Vec::new();
            for (cand_rate, cand_id, cand_size) in candidates {
                if cand_rate >= new_feerate {
                    break;
                }
                victims.push(cand_id);
                freed = freed.saturating_add(cand_size);
                if current_bytes.saturating_sub(freed).saturating_add(tx_size)
                    <= self.config.max_mempool_bytes
                {
                    break;
                }
            }

            if current_bytes.saturating_sub(freed).saturating_add(tx_size)
                > self.config.max_mempool_bytes
            {
                return Err(PqChainError::InvalidTransaction(format!(
                    "mempool full ({current_bytes}/{} B): tx fee rate {new_feerate} quanta/kWU too low to evict existing transactions",
                    self.config.max_mempool_bytes
                )));
            }

            for victim_id in victims {
                self.mempool.remove(&victim_id);
                self.mempool_fees.remove(&victim_id);
            }
        }

        self.mempool.insert(txid, tx);
        self.mempool_fees.insert(txid, fee);
        Ok(true)
    }

    /// Validate and append a single block onto the current tip (strictly rejects pruned witnesses).
    pub fn add_block(&mut self, block: Block) -> Result<()> {
        self.add_block_internal(block, false)
    }

    fn add_block_internal(&mut self, block: Block, allow_pruned: bool) -> Result<()> {
        let mut next_utxos = self.utxos.clone();
        validate_block_against_chain_with_mode(
            &block,
            &self.blocks,
            &mut next_utxos,
            &self.config,
            allow_pruned,
        )?;
        self.blocks.push(block);
        self.utxos = next_utxos;
        self.prune_mempool();
        Ok(())
    }

    /// Longest-chain (highest cumulative PoW work) fork resolution & full validation.
    /// Strictly requires full unpruned ML-DSA-65 / SLH-DSA signatures from untrusted peers.
    pub fn try_replace_chain(&mut self, candidate_blocks: Vec<Block>) -> Result<bool> {
        self.try_replace_chain_internal(candidate_blocks, false)
    }

    fn try_replace_chain_internal(
        &mut self,
        candidate_blocks: Vec<Block>,
        allow_pruned: bool,
    ) -> Result<bool> {
        if candidate_blocks.is_empty() {
            return Err(PqChainError::InvalidBlock(
                "candidate chain is empty".to_string(),
            ));
        }
        if candidate_blocks[0].hash() != self.genesis().hash() {
            return Err(PqChainError::InvalidBlock(format!(
                "genesis mismatch: expected {}, got {}",
                self.genesis().hash(),
                candidate_blocks[0].hash()
            )));
        }

        let candidate_work = candidate_blocks
            .iter()
            .fold(U256::ZERO, |acc, b| acc.saturating_add(&b.header.work()));
        if candidate_work <= self.total_work() {
            return Ok(false);
        }

        let mut verified_chain = Blockchain::new(self.config.clone());
        for block in candidate_blocks.into_iter().skip(1) {
            verified_chain.add_block_internal(block, allow_pruned)?;
        }

        let old_mempool = std::mem::take(&mut self.mempool);
        self.mempool_fees.clear();
        self.blocks = verified_chain.blocks;
        self.utxos = verified_chain.utxos;
        for (_, tx) in old_mempool {
            let _ = self.add_to_mempool(tx);
        }
        Ok(true)
    }

    fn prune_mempool(&mut self) {
        let current = std::mem::take(&mut self.mempool);
        self.mempool_fees.clear();
        for (_, tx) in current {
            let _ = self.add_to_mempool(tx);
        }
    }

    /// Build a candidate block template from the current tip and highest-feerate mempool transactions,
    /// strictly honoring `config.max_block_weight`.
    pub fn create_block_template(
        &self,
        miner_scheme: SignatureScheme,
        miner_recipient_hash: Hash256,
        memo: Option<String>,
    ) -> Block {
        let height = self.height() + 1;
        let prev_hash = self.tip().hash();
        let compact_target = self.next_compact_target();

        let memo_str = memo.or_else(|| {
            Some(format!(
                "mined by {} ({})",
                &encode_address(miner_scheme, &miner_recipient_hash)[..14],
                miner_scheme.slug()
            ))
        });

        // Reserve header weight + worst-case coinbase weight (up to 2 outputs + memo).
        let header_weight = 128usize * 4;
        let coinbase_reserve = (20 + 2 * 41 + memo_str.as_ref().map(|m| m.len()).unwrap_or(0)) * 4;
        let mut accumulated_weight = header_weight.saturating_add(coinbase_reserve);

        // Sort mempool transactions by fee rate (quanta/kWU) descending.
        let mut prioritized: Vec<(u64, &Transaction)> = self
            .mempool
            .iter()
            .map(|(id, tx)| {
                let fee = self.mempool_fees.get(id).copied().unwrap_or(0);
                (tx.fee_rate_per_kw(fee), tx)
            })
            .collect();
        prioritized.sort_by_key(|entry| std::cmp::Reverse(entry.0));

        let mut temp_utxos = self.utxos.clone();
        let mut included_txs = Vec::new();
        let mut total_fees = 0u64;

        for (_, tx) in prioritized {
            let tx_weight = tx.weight();
            if accumulated_weight.saturating_add(tx_weight) > self.config.max_block_weight {
                continue;
            }
            if tx.raw_byte_size() > self.config.max_tx_bytes {
                continue;
            }
            if let Ok(fee) = validate_regular_transaction_full(
                tx,
                &temp_utxos,
                height,
                self.config.coinbase_maturity,
                false,
            ) {
                if fee < tx.min_fee_for_rate(self.config.min_relay_fee_per_kw) {
                    continue;
                }
                apply_transaction_utxos(tx, height, &mut temp_utxos);
                total_fees = total_fees.saturating_add(fee);
                accumulated_weight = accumulated_weight.saturating_add(tx_weight);
                included_txs.push(tx.clone());
            }
        }

        let subsidy = self.config.block_subsidy(height);

        let coinbase =
            if let Some((t_scheme, t_hash, t_amount)) = self.config.treasury_payout(height) {
                let miner_amount = subsidy.saturating_sub(t_amount).saturating_add(total_fees);
                let mut outputs = Vec::with_capacity(2);
                if miner_amount > 0 {
                    outputs.push(TxOutput {
                        amount: miner_amount,
                        scheme: miner_scheme,
                        recipient_hash: miner_recipient_hash,
                    });
                }
                outputs.push(TxOutput {
                    amount: t_amount,
                    scheme: t_scheme,
                    recipient_hash: t_hash,
                });
                Transaction::new_coinbase_outputs(height, outputs, memo_str)
            } else {
                Transaction::new_coinbase(
                    height,
                    miner_scheme,
                    miner_recipient_hash,
                    subsidy.saturating_add(total_fees),
                    memo_str,
                )
            };

        let mut transactions = Vec::with_capacity(included_txs.len() + 1);
        transactions.push(coinbase);
        transactions.extend(included_txs);

        let txids: Vec<Hash256> = transactions.iter().map(|t| t.txid()).collect();
        let wtxids: Vec<Hash256> = transactions.iter().map(|t| t.wtxid()).collect();
        let merkle_root = compute_merkle_root(&txids);
        let witness_root = compute_merkle_root(&wtxids);

        let mtp = median_time_past(&self.blocks);
        let now = unix_timestamp_secs().max(mtp.saturating_add(1));

        Block {
            header: BlockHeader {
                version: PROTOCOL_VERSION,
                height,
                prev_hash,
                merkle_root,
                witness_root,
                timestamp: now,
                compact_target,
                nonce: 0,
            },
            transactions,
        }
    }
}

/// Mine a block template using BLAKE3 PoW until `meets_difficulty()` or `cancel` is signaled.
pub fn mine_block_template(mut block: Block, cancel: Option<&AtomicBool>) -> Option<Block> {
    let mut nonce = 0u64;
    loop {
        if nonce & 0x3FFF == 0
            && let Some(flag) = cancel
            && flag.load(Ordering::Relaxed)
        {
            return None;
        }
        block.header.nonce = nonce;
        if block.header.meets_difficulty() {
            return Some(block);
        }
        nonce = nonce.wrapping_add(1);
    }
}

pub fn build_genesis_block(difficulty_bits: u32) -> Block {
    let cfg = ChainConfig {
        initial_difficulty_bits: difficulty_bits,
        ..ChainConfig::default()
    };
    build_genesis_block_for_config(&cfg)
}

pub fn build_genesis_block_for_config(config: &ChainConfig) -> Block {
    let burn_hash = Hash256::ZERO;
    let coinbase = Transaction::new_coinbase(
        0,
        SignatureScheme::MlDsa65,
        burn_hash,
        0,
        Some(config.genesis_memo()),
    );
    let txid = coinbase.txid();
    let wtxid = coinbase.wtxid();
    let merkle_root = compute_merkle_root(&[txid]);
    let witness_root = compute_merkle_root(&[wtxid]);

    let genesis_diff = config.initial_difficulty_bits.min(12);
    let genesis_compact = compact_target_from_difficulty_bits(genesis_diff);
    let mut block = Block {
        header: BlockHeader {
            version: PROTOCOL_VERSION,
            height: 0,
            prev_hash: Hash256::ZERO,
            merkle_root,
            witness_root,
            timestamp: GENESIS_TIMESTAMP,
            compact_target: genesis_compact,
            nonce: 0,
        },
        transactions: vec![coinbase],
    };

    while !block.header.meets_difficulty() {
        block.header.nonce += 1;
    }
    block
}

/// Compute Median-Time-Past (MTP) over up to the last `MTP_WINDOW` (11) blocks in `chain`.
pub fn median_time_past(chain: &[Block]) -> u64 {
    if chain.is_empty() {
        return 0;
    }
    let start = chain.len().saturating_sub(MTP_WINDOW);
    let mut times: Vec<u64> = chain[start..].iter().map(|b| b.header.timestamp).collect();
    times.sort_unstable();
    times[times.len() / 2]
}

/// Compute the expected 256-bit compact PoW target (`nBits`) for `next_height` with smooth
/// ×4 / ÷4 timespan ratio clamping on each retarget interval.
pub fn expected_compact_target_for_height(
    chain: &[Block],
    next_height: u64,
    config: &ChainConfig,
) -> u32 {
    let initial_compact = compact_target_from_difficulty_bits(config.initial_difficulty_bits);
    if config.fixed_difficulty || next_height <= 1 {
        return initial_compact;
    }
    let last = match chain.last() {
        Some(b) => b,
        None => return initial_compact,
    };
    let interval = config.difficulty_adjustment_interval.max(1);
    if !next_height.is_multiple_of(interval) || next_height <= interval {
        return last.header.compact_target;
    }

    let window_start_height = (next_height - interval) as usize;
    let window_start = &chain[window_start_height];
    let actual_secs = last
        .header
        .timestamp
        .saturating_sub(window_start.header.timestamp)
        .max(1);
    let target_secs = config
        .target_block_time_secs
        .saturating_mul(interval)
        .max(1);

    // Bitcoin-style ratio clamp: limit retarget adjustment to [target_secs / 4, target_secs * 4].
    let min_timespan = (target_secs / 4).max(1);
    let max_timespan = target_secs.saturating_mul(4);
    let clamped_actual = actual_secs.clamp(min_timespan, max_timespan);

    let current_target = U256::from_compact(last.header.compact_target).unwrap_or_else(|| {
        U256::from_compact(initial_compact).expect("valid initial compact target")
    });
    let mut next_target = current_target.mul_div_u64(clamped_actual, target_secs);

    let max_target = U256::from_compact(compact_target_from_difficulty_bits(MIN_DIFFICULTY_BITS))
        .expect("valid max target");
    let min_target = U256::from_compact(compact_target_from_difficulty_bits(MAX_DIFFICULTY_BITS))
        .expect("valid min target");
    if next_target > max_target {
        next_target = max_target;
    }
    if next_target < min_target {
        next_target = min_target;
    }
    next_target.to_compact()
}

pub fn expected_difficulty_for_height(
    chain: &[Block],
    next_height: u64,
    config: &ChainConfig,
) -> u32 {
    difficulty_bits_from_compact(expected_compact_target_for_height(
        chain,
        next_height,
        config,
    ))
}

/// Validate a non-coinbase transaction against `utxos` at `eval_height`, enforcing
/// Protocol v4 BIP-143/341-style sighash (committing to spent amounts & schemes),
/// crypto-agile P2PQPKH signatures (FIPS 204/205), PQScript (P2PQSH), and coinbase maturity.
pub fn validate_regular_transaction(
    tx: &Transaction,
    utxos: &BTreeMap<OutPoint, Utxo>,
) -> Result<u64> {
    validate_regular_transaction_full(tx, utxos, u64::MAX, 0, false)
}

pub fn validate_regular_transaction_with_mode(
    tx: &Transaction,
    utxos: &BTreeMap<OutPoint, Utxo>,
    eval_height: u64,
    allow_pruned: bool,
) -> Result<u64> {
    validate_regular_transaction_full(tx, utxos, eval_height, COINBASE_MATURITY, allow_pruned)
}

pub fn validate_regular_transaction_full(
    tx: &Transaction,
    utxos: &BTreeMap<OutPoint, Utxo>,
    eval_height: u64,
    coinbase_maturity: u64,
    allow_pruned: bool,
) -> Result<u64> {
    if tx.is_coinbase() || tx.inputs.is_empty() {
        return Err(PqChainError::InvalidTransaction(
            "regular transaction must have at least one input".to_string(),
        ));
    }
    if !allow_pruned && tx.is_witness_pruned() {
        return Err(PqChainError::InvalidTransaction(
            "pruned witness transactions are not accepted from untrusted network sources"
                .to_string(),
        ));
    }
    if tx.lock_time > 0 && eval_height < tx.lock_time {
        return Err(PqChainError::InvalidTransaction(format!(
            "transaction lock_time {} not yet reached at height {eval_height}",
            tx.lock_time
        )));
    }
    if tx.outputs.is_empty() {
        return Err(PqChainError::InvalidTransaction(
            "transaction must have at least one output".to_string(),
        ));
    }
    for out in &tx.outputs {
        if out.amount == 0 {
            return Err(PqChainError::InvalidTransaction(
                "output amount must be positive".to_string(),
            ));
        }
    }
    let total_out = tx
        .total_output_amount()
        .ok_or_else(|| PqChainError::InvalidTransaction("output sum overflow".to_string()))?;

    // Pass 1: Resolve all spent UTXOs, enforce uniqueness, coinbase maturity, and scheme binding,
    // and collect `spent_outputs` required for BIP-143/341-style v3 sighash verification.
    let mut seen_inputs = HashSet::new();
    let mut spent_outputs = Vec::with_capacity(tx.inputs.len());
    let mut total_in = 0u64;

    for (idx, inp) in tx.inputs.iter().enumerate() {
        if !seen_inputs.insert(inp.prev_out.clone()) {
            return Err(PqChainError::DoubleSpend(inp.prev_out.to_string()));
        }
        let utxo = utxos
            .get(&inp.prev_out)
            .ok_or_else(|| PqChainError::UtxoNotFound(inp.prev_out.to_string()))?;

        // Protocol v4: Enforce coinbase maturity (default 100 confirmations).
        if utxo.is_coinbase && coinbase_maturity > 0 {
            let depth = eval_height.saturating_sub(utxo.height);
            if depth < coinbase_maturity {
                return Err(PqChainError::InvalidTransaction(format!(
                    "input #{idx} spends immature coinbase output from height {} at height {eval_height} (depth {depth} < maturity {coinbase_maturity})",
                    utxo.height
                )));
            }
        }

        // Enforce strict crypto-agility scheme binding (blocks cross-scheme downgrade attacks).
        if inp.scheme != utxo.output.scheme {
            return Err(PqChainError::InvalidTransaction(format!(
                "input #{idx} scheme mismatch: UTXO requires {}, input provided {}",
                utxo.output.scheme, inp.scheme
            )));
        }

        total_in = total_in
            .checked_add(utxo.output.amount)
            .ok_or_else(|| PqChainError::InvalidTransaction("input sum overflow".to_string()))?;
        spent_outputs.push(utxo.output.clone());
    }

    if total_in < total_out {
        return Err(PqChainError::InsufficientFunds {
            needed: total_out,
            available: total_in,
        });
    }

    // Pass 2: Verify PQScript (P2PQSH) or P2PQPKH post-quantum signatures over the v3 sighash.
    for (idx, inp) in tx.inputs.iter().enumerate() {
        let spent = &spent_outputs[idx];
        if inp.witness_pruned {
            if !allow_pruned {
                return Err(PqChainError::InvalidTransaction(format!(
                    "input #{idx} witness is pruned"
                )));
            }
        } else if spent.scheme == SignatureScheme::PqScript {
            let redeem_script = inp.redeem_script.as_ref().ok_or_else(|| {
                PqChainError::InvalidTransaction(format!(
                    "input #{idx} spends a PQScript UTXO but omits redeem_script"
                ))
            })?;
            let computed_script_hash = redeem_script.script_hash();
            if computed_script_hash != spent.recipient_hash {
                return Err(PqChainError::InvalidTransaction(format!(
                    "input #{idx} redeem_script hash does not match P2PQSH UTXO recipient_hash"
                )));
            }
            let ctx = ScriptContext {
                sighash: tx.sighash(idx, &spent_outputs),
                block_height: eval_height,
                tx_lock_time: tx.lock_time,
            };
            execute_script(&inp.script_witness, redeem_script, &ctx)?;
        } else {
            let computed_hash = pubkey_hash(spent.scheme, &inp.public_key);
            if computed_hash != spent.recipient_hash {
                return Err(PqChainError::InvalidTransaction(format!(
                    "input #{idx} public key does not match UTXO recipient hash"
                )));
            }

            let sighash = tx.sighash(idx, &spent_outputs);
            if !verify_signature(
                spent.scheme,
                &inp.public_key,
                sighash.as_bytes(),
                &inp.signature,
            ) {
                return Err(PqChainError::InvalidTransaction(format!(
                    "input #{idx} failed {} signature verification",
                    spent.scheme
                )));
            }
        }
    }

    Ok(total_in - total_out)
}

fn apply_transaction_utxos(tx: &Transaction, height: u64, utxos: &mut BTreeMap<OutPoint, Utxo>) {
    for inp in &tx.inputs {
        utxos.remove(&inp.prev_out);
    }
    let txid = tx.txid();
    let is_cb = tx.is_coinbase();
    for (vout, out) in tx.outputs.iter().enumerate() {
        let op = OutPoint {
            txid,
            vout: vout as u32,
        };
        utxos.insert(
            op.clone(),
            Utxo {
                out_point: op,
                output: out.clone(),
                height,
                is_coinbase: is_cb,
            },
        );
    }
}

pub fn validate_block_against_chain(
    block: &Block,
    chain: &[Block],
    utxos: &mut BTreeMap<OutPoint, Utxo>,
    config: &ChainConfig,
) -> Result<()> {
    validate_block_against_chain_with_mode(block, chain, utxos, config, false)
}

pub fn validate_block_against_chain_with_mode(
    block: &Block,
    chain: &[Block],
    utxos: &mut BTreeMap<OutPoint, Utxo>,
    config: &ChainConfig,
    allow_pruned: bool,
) -> Result<()> {
    let prev = chain
        .last()
        .ok_or_else(|| PqChainError::InvalidBlock("missing previous block".to_string()))?;
    let expected_height = prev.header.height + 1;

    if block.header.height != expected_height {
        return Err(PqChainError::InvalidBlock(format!(
            "expected height {expected_height}, got {}",
            block.header.height
        )));
    }
    if block.header.prev_hash != prev.hash() {
        return Err(PqChainError::InvalidBlock(format!(
            "prev_hash mismatch: expected {}, got {}",
            prev.hash(),
            block.header.prev_hash
        )));
    }
    // Protocol v4 timestamp bounds: strictly greater than 11-block Median-Time-Past (MTP)
    // and at most +2 hours ahead of node wall-clock time.
    let mtp = median_time_past(chain);
    if block.header.timestamp <= mtp {
        return Err(PqChainError::InvalidBlock(format!(
            "block timestamp {} must be strictly greater than 11-block MTP ({mtp})",
            block.header.timestamp
        )));
    }
    let max_future_ts = unix_timestamp_secs().saturating_add(MAX_FUTURE_BLOCK_TIME_SECS);
    if block.header.timestamp > max_future_ts {
        return Err(PqChainError::InvalidBlock(format!(
            "block timestamp {} exceeds maximum future drift (+{}s, limit {max_future_ts})",
            block.header.timestamp, MAX_FUTURE_BLOCK_TIME_SECS
        )));
    }

    let expected_compact = expected_compact_target_for_height(chain, expected_height, config);
    if block.header.compact_target != expected_compact {
        return Err(PqChainError::InvalidBlock(format!(
            "compact target mismatch: expected 0x{expected_compact:08x}, got 0x{:08x}",
            block.header.compact_target
        )));
    }
    if !block.header.meets_difficulty() {
        return Err(PqChainError::InvalidBlock(format!(
            "block PoW hash {} exceeds 256-bit target 0x{:08x}",
            block.hash(),
            block.header.compact_target
        )));
    }
    if block.transactions.is_empty() {
        return Err(PqChainError::InvalidBlock(
            "block must contain at least a coinbase transaction".to_string(),
        ));
    }
    let blk_weight = block.weight();
    if blk_weight > config.max_block_weight {
        return Err(PqChainError::InvalidBlock(format!(
            "block weight {blk_weight} WU exceeds max_block_weight ({} WU)",
            config.max_block_weight
        )));
    }

    let txids: Vec<Hash256> = block.transactions.iter().map(|t| t.txid()).collect();
    let wtxids: Vec<Hash256> = block.transactions.iter().map(|t| t.wtxid()).collect();
    if compute_merkle_root(&txids) != block.header.merkle_root {
        return Err(PqChainError::InvalidBlock(
            "merkle_root mismatch".to_string(),
        ));
    }
    if compute_merkle_root(&wtxids) != block.header.witness_root {
        return Err(PqChainError::InvalidBlock(
            "witness_root mismatch".to_string(),
        ));
    }

    let coinbase = &block.transactions[0];
    if !coinbase.is_coinbase() {
        return Err(PqChainError::InvalidBlock(
            "first transaction must be coinbase".to_string(),
        ));
    }
    if coinbase.coinbase_height != Some(expected_height) {
        return Err(PqChainError::InvalidBlock(
            "coinbase height commitment mismatch".to_string(),
        ));
    }
    if coinbase.outputs.is_empty() {
        return Err(PqChainError::InvalidBlock(
            "coinbase must have at least one output".to_string(),
        ));
    }

    let mut total_fees = 0u64;
    for tx in block.transactions.iter().skip(1) {
        if tx.is_coinbase() {
            return Err(PqChainError::InvalidBlock(
                "multiple coinbase transactions in block".to_string(),
            ));
        }
        let tx_size = tx.raw_byte_size();
        if tx_size > config.max_tx_bytes {
            return Err(PqChainError::InvalidTransaction(format!(
                "block contains oversized transaction ({tx_size} B > max_tx_bytes {} B)",
                config.max_tx_bytes
            )));
        }
        let fee = validate_regular_transaction_full(
            tx,
            utxos,
            expected_height,
            config.coinbase_maturity,
            allow_pruned,
        )?;
        if !allow_pruned {
            let min_fee = tx.min_fee_for_rate(config.min_relay_fee_per_kw);
            if fee < min_fee {
                return Err(PqChainError::InvalidTransaction(format!(
                    "block contains underpriced transaction: fee {fee} quanta < minimum {min_fee} quanta ({} quanta/kWU)",
                    config.min_relay_fee_per_kw
                )));
            }
        }
        apply_transaction_utxos(tx, expected_height, utxos);
        total_fees = total_fees
            .checked_add(fee)
            .ok_or_else(|| PqChainError::InvalidBlock("fee sum overflow".to_string()))?;
    }

    let subsidy = config.block_subsidy(expected_height);
    let max_coinbase = subsidy
        .checked_add(total_fees)
        .ok_or_else(|| PqChainError::InvalidBlock("coinbase reward overflow".to_string()))?;
    let actual_coinbase = coinbase
        .total_output_amount()
        .ok_or_else(|| PqChainError::InvalidBlock("coinbase output overflow".to_string()))?;
    if actual_coinbase > max_coinbase {
        return Err(PqChainError::InvalidBlock(format!(
            "coinbase output {actual_coinbase} exceeds allowed reward+fees {max_coinbase}"
        )));
    }

    // Consensus-enforced protocol treasury split verification.
    if let Some((t_scheme, t_hash, required_treasury)) = config.treasury_payout(expected_height) {
        let paid_to_treasury: u64 = coinbase
            .outputs
            .iter()
            .filter(|o| o.scheme == t_scheme && o.recipient_hash == t_hash)
            .map(|o| o.amount)
            .sum();
        if paid_to_treasury < required_treasury {
            return Err(PqChainError::InvalidBlock(format!(
                "coinbase underpays protocol treasury at height {expected_height}: paid {paid_to_treasury} quanta, required {required_treasury} quanta"
            )));
        }
    }

    apply_transaction_utxos(coinbase, expected_height, utxos);
    Ok(())
}

pub fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
