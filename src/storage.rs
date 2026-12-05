use crate::chain::ChainConfig;
use crate::crypto::encode_address;
use crate::error::{PqChainError, Result};
use crate::types::{Block, Hash256, OutPoint, Transaction, TxOutput, Utxo};
use redb::{Database, ReadableTable, TableDefinition};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;
use tracing::info;

const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const BLOCKS_BY_HASH: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("blocks_by_hash");
const HEIGHT_TO_HASH: TableDefinition<u64, &[u8; 32]> = TableDefinition::new("height_to_hash");
const UTXOS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("utxos");
const TX_INDEX: TableDefinition<&[u8; 32], (u64, u32)> = TableDefinition::new("tx_index");
/// Key: `[addr_utf8 || 0x00 || txid(32) || vout_be(4)]` -> serialized `Utxo`.
const ADDR_OUTPOINTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("addr_outpoints");
/// Key: `[addr_utf8 || 0x00 || height_be(8) || tx_idx_be(4) || txid(32)]` -> empty bytes.
const ADDR_TXS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("addr_txs");
/// Key: `[addr_utf8 || 0x00 || height_be(8)]` -> net signed balance delta (quanta) at `height`.
const ADDR_DELTAS: TableDefinition<&[u8], i64> = TableDefinition::new("addr_deltas");
/// Key: `[txid(32) || vout_be(4)]` -> serialized `TxOutput` (all historical outputs for O(log N) prev-out lookup).
const ALL_OUTPUTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("all_outputs");

fn outpoint_key(op: &OutPoint) -> [u8; 36] {
    let mut k = [0u8; 36];
    k[0..32].copy_from_slice(op.txid.as_bytes());
    k[32..36].copy_from_slice(&op.vout.to_be_bytes());
    k
}

fn addr_outpoint_key(addr: &str, op: &OutPoint) -> Vec<u8> {
    let mut k = Vec::with_capacity(addr.len() + 1 + 36);
    k.extend_from_slice(addr.as_bytes());
    k.push(0x00);
    k.extend_from_slice(&outpoint_key(op));
    k
}

fn addr_tx_key(addr: &str, height: u64, tx_idx: u32, txid: &Hash256) -> Vec<u8> {
    let mut k = Vec::with_capacity(addr.len() + 1 + 8 + 4 + 32);
    k.extend_from_slice(addr.as_bytes());
    k.push(0x00);
    k.extend_from_slice(&height.to_be_bytes());
    k.extend_from_slice(&tx_idx.to_be_bytes());
    k.extend_from_slice(txid.as_bytes());
    k
}

fn addr_delta_key(addr: &str, height: u64) -> Vec<u8> {
    let mut k = Vec::with_capacity(addr.len() + 1 + 8);
    k.extend_from_slice(addr.as_bytes());
    k.push(0x00);
    k.extend_from_slice(&height.to_be_bytes());
    k
}

fn addr_prefix_range(addr: &str) -> (Vec<u8>, Vec<u8>) {
    let mut start = Vec::with_capacity(addr.len() + 1);
    start.extend_from_slice(addr.as_bytes());
    start.push(0x00);
    let mut end = Vec::with_capacity(addr.len() + 1);
    end.extend_from_slice(addr.as_bytes());
    end.push(0x01);
    (start, end)
}

fn map_redb_err(e: impl std::fmt::Display) -> PqChainError {
    PqChainError::Storage(format!("redb error: {e}"))
}

/// Embedded pure-Rust ACID KV store (`redb`) backing blocks, UTXOs, and O(log N) Rosetta/webhook indices.
pub struct ChainStore {
    db: Database,
}

impl ChainStore {
    pub fn open(path: &Path) -> Result<Arc<Self>> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let db = Database::create(path).map_err(map_redb_err)?;
        // Ensure all tables exist upfront.
        let write_txn = db.begin_write().map_err(map_redb_err)?;
        {
            let _ = write_txn.open_table(META_TABLE).map_err(map_redb_err)?;
            let _ = write_txn.open_table(BLOCKS_BY_HASH).map_err(map_redb_err)?;
            let _ = write_txn.open_table(HEIGHT_TO_HASH).map_err(map_redb_err)?;
            let _ = write_txn.open_table(UTXOS_TABLE).map_err(map_redb_err)?;
            let _ = write_txn.open_table(TX_INDEX).map_err(map_redb_err)?;
            let _ = write_txn.open_table(ADDR_OUTPOINTS).map_err(map_redb_err)?;
            let _ = write_txn.open_table(ADDR_TXS).map_err(map_redb_err)?;
            let _ = write_txn.open_table(ADDR_DELTAS).map_err(map_redb_err)?;
            let _ = write_txn.open_table(ALL_OUTPUTS).map_err(map_redb_err)?;
        }
        write_txn.commit().map_err(map_redb_err)?;
        Ok(Arc::new(Self { db }))
    }

    pub fn is_initialized(&self) -> Result<bool> {
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let meta = read_txn.open_table(META_TABLE).map_err(map_redb_err)?;
        Ok(meta.get("tip_height").map_err(map_redb_err)?.is_some())
    }

    pub fn load_config(&self) -> Result<Option<ChainConfig>> {
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let meta = read_txn.open_table(META_TABLE).map_err(map_redb_err)?;
        let Some(val) = meta.get("config").map_err(map_redb_err)? else {
            return Ok(None);
        };
        let cfg: ChainConfig = serde_json::from_slice(val.value())?;
        Ok(Some(cfg))
    }

    pub fn tip_height(&self) -> Result<Option<u64>> {
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let meta = read_txn.open_table(META_TABLE).map_err(map_redb_err)?;
        let Some(val) = meta.get("tip_height").map_err(map_redb_err)? else {
            return Ok(None);
        };
        let bytes: [u8; 8] = val
            .value()
            .try_into()
            .map_err(|_| PqChainError::Storage("corrupt tip_height in redb".to_string()))?;
        Ok(Some(u64::from_be_bytes(bytes)))
    }

    /// Load all canonical blocks and the current UTXO set directly from `redb` (no full re-validation needed on restart).
    #[allow(clippy::type_complexity)]
    pub fn load_chain_state(
        &self,
    ) -> Result<Option<(ChainConfig, Vec<Block>, BTreeMap<OutPoint, Utxo>)>> {
        let Some(cfg) = self.load_config()? else {
            return Ok(None);
        };
        let Some(tip_h) = self.tip_height()? else {
            return Ok(None);
        };
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let h2h = read_txn.open_table(HEIGHT_TO_HASH).map_err(map_redb_err)?;
        let b_tbl = read_txn.open_table(BLOCKS_BY_HASH).map_err(map_redb_err)?;
        let u_tbl = read_txn.open_table(UTXOS_TABLE).map_err(map_redb_err)?;

        let mut blocks = Vec::with_capacity((tip_h + 1) as usize);
        for h in 0..=tip_h {
            let hash_guard = h2h.get(h).map_err(map_redb_err)?.ok_or_else(|| {
                PqChainError::Storage(format!("missing canonical hash at height {h}"))
            })?;
            let blk_guard = b_tbl
                .get(hash_guard.value())
                .map_err(map_redb_err)?
                .ok_or_else(|| {
                    PqChainError::Storage(format!("missing block body at height {h}"))
                })?;
            let block: Block = serde_json::from_slice(blk_guard.value())?;
            blocks.push(block);
        }

        let mut utxos = BTreeMap::new();
        for entry in u_tbl.iter().map_err(map_redb_err)? {
            let (_, val) = entry.map_err(map_redb_err)?;
            let utxo: Utxo = serde_json::from_slice(val.value())?;
            utxos.insert(utxo.out_point.clone(), utxo);
        }

        Ok(Some((cfg, blocks, utxos)))
    }

    /// Atomically append a single validated block onto `redb`, updating blocks, UTXOs, and all O(log N) indices.
    pub fn append_block(&self, block: &Block) -> Result<()> {
        let write_txn = self.db.begin_write().map_err(map_redb_err)?;
        {
            let mut meta = write_txn.open_table(META_TABLE).map_err(map_redb_err)?;
            let mut b_tbl = write_txn.open_table(BLOCKS_BY_HASH).map_err(map_redb_err)?;
            let mut h2h = write_txn.open_table(HEIGHT_TO_HASH).map_err(map_redb_err)?;
            let mut u_tbl = write_txn.open_table(UTXOS_TABLE).map_err(map_redb_err)?;
            let mut tx_tbl = write_txn.open_table(TX_INDEX).map_err(map_redb_err)?;
            let mut ao_tbl = write_txn.open_table(ADDR_OUTPOINTS).map_err(map_redb_err)?;
            let mut at_tbl = write_txn.open_table(ADDR_TXS).map_err(map_redb_err)?;
            let mut ad_tbl = write_txn.open_table(ADDR_DELTAS).map_err(map_redb_err)?;
            let mut all_out_tbl = write_txn.open_table(ALL_OUTPUTS).map_err(map_redb_err)?;

            let hash = block.hash();
            let height = block.header.height;
            let block_bytes = serde_json::to_vec(block)?;
            b_tbl
                .insert(hash.as_bytes(), block_bytes.as_slice())
                .map_err(map_redb_err)?;
            h2h.insert(height, hash.as_bytes()).map_err(map_redb_err)?;

            let mut height_deltas: HashMap<String, i64> = HashMap::new();

            for (tx_idx, tx) in block.transactions.iter().enumerate() {
                let txid = tx.txid();
                tx_tbl
                    .insert(txid.as_bytes(), (height, tx_idx as u32))
                    .map_err(map_redb_err)?;

                let mut touched_addrs: Vec<String> = Vec::new();

                // Spend inputs: remove from UTXOS & ADDR_OUTPOINTS, subtract from ADDR_DELTAS.
                for inp in &tx.inputs {
                    let ok = outpoint_key(&inp.prev_out);
                    let spent_utxo: Option<Utxo> = u_tbl
                        .remove(ok.as_slice())
                        .map_err(map_redb_err)?
                        .and_then(|g| serde_json::from_slice(g.value()).ok());
                    if let Some(u) = spent_utxo {
                        let addr = encode_address(u.output.scheme, &u.output.recipient_hash);
                        let aok = addr_outpoint_key(&addr, &inp.prev_out);
                        let _ = ao_tbl.remove(aok.as_slice()).map_err(map_redb_err)?;
                        *height_deltas.entry(addr.clone()).or_insert(0) -= u.output.amount as i64;
                        touched_addrs.push(addr);
                    }
                }

                // Create outputs: insert into UTXOS, ALL_OUTPUTS, ADDR_OUTPOINTS, and add to ADDR_DELTAS.
                let is_cb = tx.is_coinbase();
                for (vout, out) in tx.outputs.iter().enumerate() {
                    let op = OutPoint {
                        txid,
                        vout: vout as u32,
                    };
                    let ok = outpoint_key(&op);
                    let out_bytes = serde_json::to_vec(out)?;
                    all_out_tbl
                        .insert(ok.as_slice(), out_bytes.as_slice())
                        .map_err(map_redb_err)?;

                    let utxo = Utxo {
                        out_point: op.clone(),
                        output: out.clone(),
                        height,
                        is_coinbase: is_cb,
                    };
                    let utxo_bytes = serde_json::to_vec(&utxo)?;
                    u_tbl
                        .insert(ok.as_slice(), utxo_bytes.as_slice())
                        .map_err(map_redb_err)?;

                    let addr = encode_address(out.scheme, &out.recipient_hash);
                    let aok = addr_outpoint_key(&addr, &op);
                    ao_tbl
                        .insert(aok.as_slice(), utxo_bytes.as_slice())
                        .map_err(map_redb_err)?;
                    *height_deltas.entry(addr.clone()).or_insert(0) += out.amount as i64;
                    touched_addrs.push(addr);
                }

                touched_addrs.sort();
                touched_addrs.dedup();
                for addr in touched_addrs {
                    let atk = addr_tx_key(&addr, height, tx_idx as u32, &txid);
                    at_tbl
                        .insert(atk.as_slice(), &[][..])
                        .map_err(map_redb_err)?;
                }
            }

            for (addr, delta) in height_deltas {
                if delta != 0 {
                    let dk = addr_delta_key(&addr, height);
                    ad_tbl.insert(dk.as_slice(), delta).map_err(map_redb_err)?;
                }
            }

            meta.insert("tip_height", height.to_be_bytes().as_slice())
                .map_err(map_redb_err)?;
            meta.insert("tip_hash", hash.as_bytes().as_slice())
                .map_err(map_redb_err)?;
        }
        write_txn.commit().map_err(map_redb_err)?;
        Ok(())
    }

    /// Atomically replace the canonical chain & rebuild all tables/indices (used on initial genesis,
    /// `chain.json` migration, deep reorgs, and witness pruning).
    pub fn write_full_chain(&self, config: &ChainConfig, blocks: &[Block]) -> Result<()> {
        let write_txn = self.db.begin_write().map_err(map_redb_err)?;
        {
            // Clear and recreate canonical index tables atomically inside one ACID transaction.
            let _ = write_txn.delete_table(BLOCKS_BY_HASH);
            let _ = write_txn.delete_table(HEIGHT_TO_HASH);
            let _ = write_txn.delete_table(UTXOS_TABLE);
            let _ = write_txn.delete_table(TX_INDEX);
            let _ = write_txn.delete_table(ADDR_OUTPOINTS);
            let _ = write_txn.delete_table(ADDR_TXS);
            let _ = write_txn.delete_table(ADDR_DELTAS);
            let _ = write_txn.delete_table(ALL_OUTPUTS);

            let mut meta = write_txn.open_table(META_TABLE).map_err(map_redb_err)?;
            let mut b_tbl = write_txn.open_table(BLOCKS_BY_HASH).map_err(map_redb_err)?;
            let mut h2h = write_txn.open_table(HEIGHT_TO_HASH).map_err(map_redb_err)?;
            let mut u_tbl = write_txn.open_table(UTXOS_TABLE).map_err(map_redb_err)?;
            let mut tx_tbl = write_txn.open_table(TX_INDEX).map_err(map_redb_err)?;
            let mut ao_tbl = write_txn.open_table(ADDR_OUTPOINTS).map_err(map_redb_err)?;
            let mut at_tbl = write_txn.open_table(ADDR_TXS).map_err(map_redb_err)?;
            let mut ad_tbl = write_txn.open_table(ADDR_DELTAS).map_err(map_redb_err)?;
            let mut all_out_tbl = write_txn.open_table(ALL_OUTPUTS).map_err(map_redb_err)?;

            let cfg_bytes = serde_json::to_vec(config)?;
            meta.insert("config", cfg_bytes.as_slice())
                .map_err(map_redb_err)?;

            let mut live_utxos: HashMap<OutPoint, Utxo> = HashMap::new();
            let mut tip_height = 0u64;
            let mut tip_hash = Hash256::ZERO;

            for block in blocks {
                let hash = block.hash();
                let height = block.header.height;
                tip_height = height;
                tip_hash = hash;

                let block_bytes = serde_json::to_vec(block)?;
                b_tbl
                    .insert(hash.as_bytes(), block_bytes.as_slice())
                    .map_err(map_redb_err)?;
                h2h.insert(height, hash.as_bytes()).map_err(map_redb_err)?;

                let mut height_deltas: HashMap<String, i64> = HashMap::new();

                for (tx_idx, tx) in block.transactions.iter().enumerate() {
                    let txid = tx.txid();
                    tx_tbl
                        .insert(txid.as_bytes(), (height, tx_idx as u32))
                        .map_err(map_redb_err)?;

                    let mut touched_addrs: Vec<String> = Vec::new();
                    for inp in &tx.inputs {
                        if let Some(u) = live_utxos.remove(&inp.prev_out) {
                            let addr = encode_address(u.output.scheme, &u.output.recipient_hash);
                            *height_deltas.entry(addr.clone()).or_insert(0) -=
                                u.output.amount as i64;
                            touched_addrs.push(addr);
                        }
                    }

                    let is_cb = tx.is_coinbase();
                    for (vout, out) in tx.outputs.iter().enumerate() {
                        let op = OutPoint {
                            txid,
                            vout: vout as u32,
                        };
                        let ok = outpoint_key(&op);
                        let out_bytes = serde_json::to_vec(out)?;
                        all_out_tbl
                            .insert(ok.as_slice(), out_bytes.as_slice())
                            .map_err(map_redb_err)?;

                        let utxo = Utxo {
                            out_point: op.clone(),
                            output: out.clone(),
                            height,
                            is_coinbase: is_cb,
                        };
                        let addr = encode_address(out.scheme, &out.recipient_hash);
                        *height_deltas.entry(addr.clone()).or_insert(0) += out.amount as i64;
                        touched_addrs.push(addr);
                        live_utxos.insert(op, utxo);
                    }

                    touched_addrs.sort();
                    touched_addrs.dedup();
                    for addr in touched_addrs {
                        let atk = addr_tx_key(&addr, height, tx_idx as u32, &txid);
                        at_tbl
                            .insert(atk.as_slice(), &[][..])
                            .map_err(map_redb_err)?;
                    }
                }

                for (addr, delta) in height_deltas {
                    if delta != 0 {
                        let dk = addr_delta_key(&addr, height);
                        ad_tbl.insert(dk.as_slice(), delta).map_err(map_redb_err)?;
                    }
                }
            }

            for (op, utxo) in live_utxos {
                let ok = outpoint_key(&op);
                let utxo_bytes = serde_json::to_vec(&utxo)?;
                u_tbl
                    .insert(ok.as_slice(), utxo_bytes.as_slice())
                    .map_err(map_redb_err)?;
                let addr = encode_address(utxo.output.scheme, &utxo.output.recipient_hash);
                let aok = addr_outpoint_key(&addr, &op);
                ao_tbl
                    .insert(aok.as_slice(), utxo_bytes.as_slice())
                    .map_err(map_redb_err)?;
            }

            meta.insert("tip_height", tip_height.to_be_bytes().as_slice())
                .map_err(map_redb_err)?;
            meta.insert("tip_hash", tip_hash.as_bytes().as_slice())
                .map_err(map_redb_err)?;
        }
        write_txn.commit().map_err(map_redb_err)?;
        Ok(())
    }

    // =========================================================================
    // O(log N) Indexed Queries for Rosetta, Webhooks, RPC & Delta Sync
    // =========================================================================

    pub fn get_block_by_hash(&self, hash: &Hash256) -> Result<Option<Block>> {
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let b_tbl = read_txn.open_table(BLOCKS_BY_HASH).map_err(map_redb_err)?;
        let Some(val) = b_tbl.get(hash.as_bytes()).map_err(map_redb_err)? else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_slice(val.value())?))
    }

    pub fn get_block_by_height(&self, height: u64) -> Result<Option<Block>> {
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let h2h = read_txn.open_table(HEIGHT_TO_HASH).map_err(map_redb_err)?;
        let Some(hash_val) = h2h.get(height).map_err(map_redb_err)? else {
            return Ok(None);
        };
        let b_tbl = read_txn.open_table(BLOCKS_BY_HASH).map_err(map_redb_err)?;
        let Some(val) = b_tbl.get(hash_val.value()).map_err(map_redb_err)? else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_slice(val.value())?))
    }

    /// O(log N) lookup of `(block_height, tx_index)` by `txid`.
    pub fn get_tx_location(&self, txid: &Hash256) -> Result<Option<(u64, u32)>> {
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let tx_tbl = read_txn.open_table(TX_INDEX).map_err(map_redb_err)?;
        Ok(tx_tbl
            .get(txid.as_bytes())
            .map_err(map_redb_err)?
            .map(|g| g.value()))
    }

    /// O(log N) lookup of a confirmed `(Block, Transaction)` by `txid`.
    pub fn get_confirmed_tx(&self, txid: &Hash256) -> Result<Option<(Block, Transaction)>> {
        let Some((height, tx_idx)) = self.get_tx_location(txid)? else {
            return Ok(None);
        };
        let Some(block) = self.get_block_by_height(height)? else {
            return Ok(None);
        };
        let Some(tx) = block.transactions.get(tx_idx as usize).cloned() else {
            return Ok(None);
        };
        Ok(Some((block, tx)))
    }

    /// O(log N) lookup of any historical or current `TxOutput` by `OutPoint`.
    pub fn get_output(&self, op: &OutPoint) -> Result<Option<TxOutput>> {
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let tbl = read_txn.open_table(ALL_OUTPUTS).map_err(map_redb_err)?;
        let ok = outpoint_key(op);
        let Some(val) = tbl.get(ok.as_slice()).map_err(map_redb_err)? else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_slice(val.value())?))
    }

    /// O(log N + k) lookup of all currently unspent UTXOs belonging to `address`.
    pub fn get_address_utxos(&self, address: &str) -> Result<Vec<Utxo>> {
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let tbl = read_txn.open_table(ADDR_OUTPOINTS).map_err(map_redb_err)?;
        let (start, end) = addr_prefix_range(address);
        let mut out = Vec::new();
        for entry in tbl
            .range(start.as_slice()..end.as_slice())
            .map_err(map_redb_err)?
        {
            let (_, val) = entry.map_err(map_redb_err)?;
            let u: Utxo = serde_json::from_slice(val.value())?;
            out.push(u);
        }
        Ok(out)
    }

    /// O(log N + k_addr) historical balance lookup for `address` at canonical `max_height` (inclusive).
    pub fn get_address_balance_at_height(&self, address: &str, max_height: u64) -> Result<u64> {
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let tbl = read_txn.open_table(ADDR_DELTAS).map_err(map_redb_err)?;
        let start = addr_delta_key(address, 0);
        let end = addr_delta_key(address, max_height);
        let mut balance: i128 = 0;
        for entry in tbl
            .range(start.as_slice()..=end.as_slice())
            .map_err(map_redb_err)?
        {
            let (_, val) = entry.map_err(map_redb_err)?;
            balance += val.value() as i128;
        }
        Ok(balance.max(0) as u64)
    }

    /// O(log N + k_addr) indexed transaction search for `address` up to `max_height` (newest first).
    pub fn search_address_txs(
        &self,
        address: &str,
        max_height: u64,
    ) -> Result<Vec<(u64, u32, Hash256)>> {
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let tbl = read_txn.open_table(ADDR_TXS).map_err(map_redb_err)?;
        let prefix_len = address.len() + 1;
        let start = addr_tx_key(address, 0, 0, &Hash256::ZERO);
        let end = addr_tx_key(address, max_height, u32::MAX, &Hash256([0xff; 32]));
        let mut out = Vec::new();
        for entry in tbl
            .range(start.as_slice()..=end.as_slice())
            .map_err(map_redb_err)?
        {
            let (k_guard, _) = entry.map_err(map_redb_err)?;
            let kb = k_guard.value();
            if kb.len() == prefix_len + 8 + 4 + 32 {
                let h = u64::from_be_bytes(kb[prefix_len..prefix_len + 8].try_into().unwrap());
                let idx =
                    u32::from_be_bytes(kb[prefix_len + 8..prefix_len + 12].try_into().unwrap());
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&kb[prefix_len + 12..prefix_len + 44]);
                out.push((h, idx, Hash256(hash)));
            }
        }
        out.reverse(); // Newest first to match Rosetta search convention.
        Ok(out)
    }
}

/// Open `<data-dir>/chain.redb`, automatically migrating legacy `<data-dir>/chain.json` if present.
pub fn open_or_migrate_store(
    data_dir: &Path,
    default_config: ChainConfig,
) -> Result<(Arc<ChainStore>, crate::chain::Blockchain)> {
    let db_path = data_dir.join("chain.redb");
    let legacy_json_path = data_dir.join("chain.json");
    let store = ChainStore::open(&db_path)?;

    if let Some((cfg, blocks, utxos)) = store.load_chain_state()? {
        let chain = crate::chain::Blockchain::from_verified_parts(cfg, blocks, utxos);
        return Ok((store, chain));
    }

    // One-time migration from legacy `chain.json` if it exists on disk.
    if legacy_json_path.exists() {
        info!(
            from = %legacy_json_path.display(),
            to = %db_path.display(),
            "migrating legacy chain.json into embedded redb KV store"
        );
        let chain = crate::chain::Blockchain::load_or_create(&legacy_json_path, default_config)?;
        store.write_full_chain(&chain.config, &chain.blocks)?;
        let backup = data_dir.join("chain.json.migrated");
        let _ = std::fs::rename(&legacy_json_path, backup);
        return Ok((store, chain));
    }

    // Fresh genesis chain persisted directly to redb.
    let chain = crate::chain::Blockchain::new(default_config);
    store.write_full_chain(&chain.config, &chain.blocks)?;
    Ok((store, chain))
}
