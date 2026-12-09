use crate::crypto::{SignatureScheme, decode_address, encode_address};
use crate::error::{PqChainError, Result};
use crate::mining::{
    HEADER_PREFIX_LEN, build_prefix_hasher, header_prefix_bytes, mine_header_prefix_parallel,
    pow_hash_from_prefix, resolve_mining_threads,
};
use crate::node::NodeState;
use crate::types::{
    Block, Hash256, MAX_DIFFICULTY_BITS, MIN_DIFFICULTY_BITS, U256,
    compact_target_from_difficulty_bits, difficulty_bits_from_compact,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, RwLock, broadcast};
use tracing::{debug, info, warn};

const MAX_STRATUM_LINE_BYTES: usize = 16 * 1024;
const MAX_ACTIVE_JOBS: usize = 32;

/// Configuration for the embedded Stratum v1 TCP mining pool server.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StratumConfig {
    pub listen_addr: String,
    pub pool_address: String,
    pub share_difficulty_bits: u32,
}

/// Per-worker share and block accounting exposed by `/api/stratum/stats`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StratumWorkerStats {
    pub worker: String,
    pub address: String,
    pub accepted_shares: u64,
    pub rejected_shares: u64,
    pub blocks_found: u64,
    pub estimated_hashrate_hps: f64,
    pub last_share_utc: Option<String>,
}

/// Public read-only Stratum pool telemetry exposed by `GET /api/stratum/stats`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StratumStatsView {
    pub enabled: bool,
    pub listen_addr: Option<String>,
    pub pool_address: Option<String>,
    pub share_difficulty_bits: u32,
    pub connected_workers: usize,
    pub current_job_id: Option<String>,
    pub current_height: u64,
    pub total_accepted_shares: u64,
    pub total_rejected_shares: u64,
    pub blocks_found: u64,
    pub workers: Vec<StratumWorkerStats>,
}

#[derive(Clone)]
struct StratumJob {
    job_id: String,
    height: u64,
    prev_hash: Hash256,
    header_prefix_hex: String,
    network_compact_target: u32,
    share_compact_target: u32,
    network_target: U256,
    share_target: U256,
    prefix_hasher: blake3::Hasher,
    block_template: Block,
    submitted_nonces: HashSet<u64>,
}

struct WorkerLedgerEntry {
    worker: String,
    address: String,
    accepted_shares: u64,
    rejected_shares: u64,
    blocks_found: u64,
    first_share_at: Option<Instant>,
    total_share_hashes: f64,
    last_share_utc: Option<String>,
}

#[derive(Default)]
struct StratumLedger {
    workers: HashMap<String, WorkerLedgerEntry>,
    total_accepted_shares: u64,
    total_rejected_shares: u64,
    blocks_found: u64,
}

/// Pure-Rust Stratum v1 TCP mining pool server backed by a live `NodeState`.
pub struct StratumServer {
    pub config: StratumConfig,
    pool_scheme: SignatureScheme,
    pool_recipient_hash: Hash256,
    bound_addr: RwLock<Option<String>>,
    connected_workers: AtomicUsize,
    next_job_seq: AtomicU64,
    next_sub_seq: AtomicU64,
    jobs: RwLock<VecDeque<StratumJob>>,
    ledger: Mutex<StratumLedger>,
    notify_tx: broadcast::Sender<String>,
}

impl StratumServer {
    pub fn init(mut config: StratumConfig) -> Result<Arc<Self>> {
        let (scheme, recipient_hash) = decode_address(&config.pool_address)?;
        config.pool_address = encode_address(scheme, &recipient_hash);
        config.share_difficulty_bits = config
            .share_difficulty_bits
            .clamp(MIN_DIFFICULTY_BITS, MAX_DIFFICULTY_BITS);
        let (notify_tx, _) = broadcast::channel(64);
        Ok(Arc::new(Self {
            config,
            pool_scheme: scheme,
            pool_recipient_hash: recipient_hash,
            bound_addr: RwLock::new(None),
            connected_workers: AtomicUsize::new(0),
            next_job_seq: AtomicU64::new(1),
            next_sub_seq: AtomicU64::new(1),
            jobs: RwLock::new(VecDeque::new()),
            ledger: Mutex::new(StratumLedger::default()),
            notify_tx,
        }))
    }

    pub async fn stats(&self, current_height: u64) -> StratumStatsView {
        let listen_addr = self
            .bound_addr
            .read()
            .await
            .clone()
            .or_else(|| Some(self.config.listen_addr.clone()));
        let current_job_id = self.jobs.read().await.back().map(|j| j.job_id.clone());
        let ledger = self.ledger.lock().await;
        let now = Instant::now();
        let mut workers: Vec<StratumWorkerStats> = ledger
            .workers
            .values()
            .map(|w| {
                let elapsed = w
                    .first_share_at
                    .map(|t| now.duration_since(t).as_secs_f64().max(1.0))
                    .unwrap_or(1.0);
                StratumWorkerStats {
                    worker: w.worker.clone(),
                    address: w.address.clone(),
                    accepted_shares: w.accepted_shares,
                    rejected_shares: w.rejected_shares,
                    blocks_found: w.blocks_found,
                    estimated_hashrate_hps: if w.accepted_shares > 0 {
                        w.total_share_hashes / elapsed
                    } else {
                        0.0
                    },
                    last_share_utc: w.last_share_utc.clone(),
                }
            })
            .collect();
        workers.sort_by(|a, b| {
            b.accepted_shares
                .cmp(&a.accepted_shares)
                .then_with(|| a.worker.cmp(&b.worker))
        });

        StratumStatsView {
            enabled: true,
            listen_addr,
            pool_address: Some(self.config.pool_address.clone()),
            share_difficulty_bits: self.config.share_difficulty_bits,
            connected_workers: self.connected_workers.load(Ordering::Relaxed),
            current_job_id,
            current_height,
            total_accepted_shares: ledger.total_accepted_shares,
            total_rejected_shares: ledger.total_rejected_shares,
            blocks_found: ledger.blocks_found,
            workers,
        }
    }

    async fn build_and_publish_job(&self, state: &NodeState, clean_jobs: bool) -> StratumJob {
        let block_template = {
            let chain = state.chain.read().await;
            chain.create_block_template(
                self.pool_scheme,
                self.pool_recipient_hash,
                Some(format!("stratum pool {}", state.node_id)),
            )
        };
        let network_compact_target = block_template.header.compact_target;
        let network_target = block_template.header.target().unwrap_or(U256::MAX);
        let requested_share_compact =
            compact_target_from_difficulty_bits(self.config.share_difficulty_bits);
        let requested_share_target = U256::from_compact(requested_share_compact).unwrap_or(U256::MAX);

        // Never set share target harder (numerically smaller) than the network target.
        let (share_compact_target, share_target) = if requested_share_target < network_target {
            (network_compact_target, network_target)
        } else {
            (requested_share_compact, requested_share_target)
        };

        let prefix = header_prefix_bytes(&block_template.header);
        let prefix_hasher = build_prefix_hasher(&prefix);
        let seq = self.next_job_seq.fetch_add(1, Ordering::Relaxed);
        let job = StratumJob {
            job_id: format!("{seq:08x}"),
            height: block_template.header.height,
            prev_hash: block_template.header.prev_hash,
            header_prefix_hex: hex::encode(prefix),
            network_compact_target,
            share_compact_target,
            network_target,
            share_target,
            prefix_hasher,
            block_template,
            submitted_nonces: HashSet::new(),
        };

        {
            let mut jobs = self.jobs.write().await;
            if clean_jobs {
                jobs.clear();
            }
            if jobs.len() >= MAX_ACTIVE_JOBS {
                jobs.pop_front();
            }
            jobs.push_back(job.clone());
        }

        let notify_line = format_notify_line(&job, clean_jobs);
        let _ = self.notify_tx.send(notify_line);
        job
    }

    /// Start the Stratum v1 TCP listener and background tip-change job broadcaster.
    pub async fn start(self: &Arc<Self>, state: Arc<NodeState>) -> Result<SocketAddr> {
        let listener = TcpListener::bind(&self.config.listen_addr)
            .await
            .map_err(|e| {
                PqChainError::Network(format!(
                    "failed to bind Stratum v1 server on {}: {e}",
                    self.config.listen_addr
                ))
            })?;
        let local_addr = listener.local_addr()?;
        *self.bound_addr.write().await = Some(local_addr.to_string());

        // Publish initial job immediately.
        let initial_job = self.build_and_publish_job(&state, true).await;
        info!(
            listen = %local_addr,
            pool_address = %self.config.pool_address,
            share_diff = self.config.share_difficulty_bits,
            height = initial_job.height,
            "Stratum v1 mining pool server listening"
        );

        // Tip watcher: publish fresh jobs immediately whenever the canonical tip hash changes.
        let srv_watch = Arc::clone(self);
        let state_watch = Arc::clone(&state);
        tokio::spawn(async move {
            let mut last_tip = state_watch.chain.read().await.tip().hash();
            let mut last_mempool_len = state_watch.chain.read().await.mempool.len();
            loop {
                tokio::time::sleep(Duration::from_millis(500)).await;
                let (cur_tip, cur_mempool_len) = {
                    let chain = state_watch.chain.read().await;
                    (chain.tip().hash(), chain.mempool.len())
                };
                if cur_tip != last_tip {
                    last_tip = cur_tip;
                    last_mempool_len = cur_mempool_len;
                    srv_watch.build_and_publish_job(&state_watch, true).await;
                } else if cur_mempool_len != last_mempool_len {
                    last_mempool_len = cur_mempool_len;
                    srv_watch.build_and_publish_job(&state_watch, false).await;
                }
            }
        });

        // TCP accept loop.
        let srv_accept = Arc::clone(self);
        let state_accept = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, peer_addr)) => {
                        let srv = Arc::clone(&srv_accept);
                        let st = Arc::clone(&state_accept);
                        tokio::spawn(async move {
                            if let Err(e) = srv.handle_client(st, stream, peer_addr).await {
                                debug!(peer = %peer_addr, error = %e, "Stratum worker disconnected");
                            }
                        });
                    }
                    Err(e) => {
                        warn!(error = %e, "Stratum accept error");
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
        });

        Ok(local_addr)
    }

    async fn handle_client(
        self: Arc<Self>,
        state: Arc<NodeState>,
        stream: TcpStream,
        peer_addr: SocketAddr,
    ) -> Result<()> {
        self.connected_workers.fetch_add(1, Ordering::Relaxed);
        let result = self
            .run_client_session(state, stream, peer_addr)
            .await;
        self.connected_workers.fetch_sub(1, Ordering::Relaxed);
        result
    }

    async fn run_client_session(
        &self,
        state: Arc<NodeState>,
        stream: TcpStream,
        peer_addr: SocketAddr,
    ) -> Result<()> {
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let mut notify_rx = self.notify_tx.subscribe();
        let sub_id = format!("{:08x}", self.next_sub_seq.fetch_add(1, Ordering::Relaxed));
        let extranonce1 = sub_id.clone();

        let mut subscribed = false;
        let mut authorized_worker: Option<(String, String)> = None;
        let mut line = String::new();

        loop {
            line.clear();
            tokio::select! {
                read_res = reader.read_line(&mut line) => {
                    let n = read_res?;
                    if n == 0 {
                        return Ok(());
                    }
                    if line.len() > MAX_STRATUM_LINE_BYTES {
                        return Err(PqChainError::Network("Stratum frame exceeds 16 KiB limit".to_string()));
                    }
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let Ok(req) = serde_json::from_str::<Value>(trimmed) else {
                        let err = json!({"id": null, "result": null, "error": [20, "invalid JSON", null]});
                        write_json_line(&mut write_half, &err).await?;
                        continue;
                    };
                    let id = req.get("id").cloned().unwrap_or(Value::Null);
                    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                    let params = req.get("params").and_then(Value::as_array).cloned().unwrap_or_default();

                    match method {
                        "mining.subscribe" => {
                            subscribed = true;
                            let resp = json!({
                                "id": id,
                                "result": [
                                    [["mining.notify", sub_id]],
                                    extranonce1,
                                    4
                                ],
                                "error": null
                            });
                            write_json_line(&mut write_half, &resp).await?;

                            let latest_job = self.jobs.read().await.back().cloned();
                            if let Some(job) = latest_job {
                                let eff_diff = difficulty_bits_from_compact(job.share_compact_target);
                                let diff_msg = json!({
                                    "id": null,
                                    "method": "mining.set_difficulty",
                                    "params": [eff_diff]
                                });
                                write_json_line(&mut write_half, &diff_msg).await?;
                                write_raw_line(&mut write_half, &format_notify_line(&job, true)).await?;
                            }
                        }
                        "mining.authorize" => {
                            let worker_raw = params.first().and_then(Value::as_str).unwrap_or("").trim();
                            let addr_part = worker_raw.split('.').next().unwrap_or("").trim();
                            match decode_address(addr_part) {
                                Ok((scheme, hash)) => {
                                    let canonical = encode_address(scheme, &hash);
                                    let worker_name = if worker_raw.is_empty() {
                                        canonical.clone()
                                    } else {
                                        worker_raw.to_string()
                                    };
                                    authorized_worker = Some((worker_name.clone(), canonical.clone()));
                                    debug!(peer = %peer_addr, worker = %worker_name, "Stratum worker authorized");
                                    let resp = json!({"id": id, "result": true, "error": null});
                                    write_json_line(&mut write_half, &resp).await?;
                                }
                                Err(_) => {
                                    let resp = json!({
                                        "id": id,
                                        "result": false,
                                        "error": [24, "invalid pq1... payout address in worker name", null]
                                    });
                                    write_json_line(&mut write_half, &resp).await?;
                                }
                            }
                        }
                        "mining.submit" => {
                            let Some((ref worker_name, ref worker_addr)) = authorized_worker else {
                                let resp = json!({
                                    "id": id,
                                    "result": false,
                                    "error": [24, "unauthorized worker; call mining.authorize first", null]
                                });
                                write_json_line(&mut write_half, &resp).await?;
                                continue;
                            };
                            let job_id = params.get(1).and_then(Value::as_str).unwrap_or("").trim();
                            let nonce_str = params.get(2).and_then(Value::as_str).unwrap_or("").trim();
                            let Some(nonce) = parse_nonce_hex(nonce_str) else {
                                self.record_rejection(worker_name, worker_addr).await;
                                let resp = json!({
                                    "id": id,
                                    "result": false,
                                    "error": [20, "invalid nonce hex", null]
                                });
                                write_json_line(&mut write_half, &resp).await?;
                                continue;
                            };

                            let submit_outcome = self
                                .validate_and_record_share(&state, worker_name, worker_addr, job_id, nonce)
                                .await;
                            match submit_outcome {
                                Ok(found_block) => {
                                    let resp = json!({"id": id, "result": true, "error": null});
                                    write_json_line(&mut write_half, &resp).await?;
                                    if found_block {
                                        self.build_and_publish_job(&state, true).await;
                                    }
                                }
                                Err((code, msg)) => {
                                    let resp = json!({
                                        "id": id,
                                        "result": false,
                                        "error": [code, msg, null]
                                    });
                                    write_json_line(&mut write_half, &resp).await?;
                                }
                            }
                        }
                        _ => {
                            let resp = json!({
                                "id": id,
                                "result": null,
                                "error": [20, format!("unsupported Stratum method '{method}'"), null]
                            });
                            write_json_line(&mut write_half, &resp).await?;
                        }
                    }
                }
                notify_res = notify_rx.recv(), if subscribed => {
                    if let Ok(notify_line) = notify_res {
                        write_raw_line(&mut write_half, &notify_line).await?;
                    }
                }
            }
        }
    }

    async fn record_rejection(&self, worker_name: &str, worker_addr: &str) {
        let mut ledger = self.ledger.lock().await;
        ledger.total_rejected_shares = ledger.total_rejected_shares.saturating_add(1);
        let entry = ledger
            .workers
            .entry(worker_name.to_string())
            .or_insert_with(|| WorkerLedgerEntry {
                worker: worker_name.to_string(),
                address: worker_addr.to_string(),
                accepted_shares: 0,
                rejected_shares: 0,
                blocks_found: 0,
                first_share_at: None,
                total_share_hashes: 0.0,
                last_share_utc: None,
            });
        entry.rejected_shares = entry.rejected_shares.saturating_add(1);
    }

    async fn validate_and_record_share(
        &self,
        state: &Arc<NodeState>,
        worker_name: &str,
        worker_addr: &str,
        job_id: &str,
        nonce: u64,
    ) -> std::result::Result<bool, (u32, String)> {
        let (candidate_block, share_bits, meets_network) = {
            let mut jobs = self.jobs.write().await;
            let Some(job) = jobs.iter_mut().find(|j| j.job_id == job_id) else {
                drop(jobs);
                self.record_rejection(worker_name, worker_addr).await;
                return Err((21, format!("stale or unknown job '{job_id}'")));
            };
            if !job.submitted_nonces.insert(nonce) {
                drop(jobs);
                self.record_rejection(worker_name, worker_addr).await;
                return Err((22, "duplicate share".to_string()));
            }
            let hash = pow_hash_from_prefix(&job.prefix_hasher, nonce);
            let hash_u256 = U256::from_be_bytes(*hash.as_bytes());
            if hash_u256 > job.share_target {
                drop(jobs);
                self.record_rejection(worker_name, worker_addr).await;
                return Err((23, "low difficulty share".to_string()));
            }
            let meets_network = hash_u256 <= job.network_target;
            let mut block = job.block_template.clone();
            block.header.nonce = nonce;
            let share_bits = difficulty_bits_from_compact(job.share_compact_target);
            (block, share_bits, meets_network)
        };

        let mut accepted_block = false;
        if meets_network {
            let blk_height = candidate_block.header.height;
            match state.accept_block(candidate_block, None).await {
                Ok(_) => {
                    accepted_block = true;
                    info!(
                        worker = %worker_name,
                        height = blk_height,
                        "Stratum worker found valid Protocol v4 block!"
                    );
                }
                Err(e) => {
                    debug!(worker = %worker_name, error = %e, "Stratum candidate block was stale/rejected");
                }
            }
        }

        let share_hashes = 2.0_f64.powi(share_bits.min(63) as i32);
        let now_utc = chrono::Utc::now().to_rfc3339();
        let mut ledger = self.ledger.lock().await;
        ledger.total_accepted_shares = ledger.total_accepted_shares.saturating_add(1);
        if accepted_block {
            ledger.blocks_found = ledger.blocks_found.saturating_add(1);
        }
        let entry = ledger
            .workers
            .entry(worker_name.to_string())
            .or_insert_with(|| WorkerLedgerEntry {
                worker: worker_name.to_string(),
                address: worker_addr.to_string(),
                accepted_shares: 0,
                rejected_shares: 0,
                blocks_found: 0,
                first_share_at: Some(Instant::now()),
                total_share_hashes: 0.0,
                last_share_utc: None,
            });
        if entry.first_share_at.is_none() {
            entry.first_share_at = Some(Instant::now());
        }
        entry.accepted_shares = entry.accepted_shares.saturating_add(1);
        entry.total_share_hashes += share_hashes;
        entry.last_share_utc = Some(now_utc);
        if accepted_block {
            entry.blocks_found = entry.blocks_found.saturating_add(1);
        }

        Ok(accepted_block)
    }
}

fn format_notify_line(job: &StratumJob, clean_jobs: bool) -> String {
    let msg = json!({
        "id": null,
        "method": "mining.notify",
        "params": [
            job.job_id,
            job.height,
            job.prev_hash.to_hex(),
            job.header_prefix_hex,
            format!("{:08x}", job.network_compact_target),
            format!("{:08x}", job.share_compact_target),
            clean_jobs
        ]
    });
    format!("{msg}\n")
}

fn parse_nonce_hex(raw: &str) -> Option<u64> {
    let stripped = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if stripped.is_empty() || stripped.len() > 16 {
        return None;
    }
    u64::from_str_radix(stripped, 16).ok()
}

async fn write_json_line(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    val: &Value,
) -> Result<()> {
    let line = format!("{val}\n");
    write_raw_line(writer, &line).await
}

async fn write_raw_line(writer: &mut tokio::net::tcp::OwnedWriteHalf, line: &str) -> Result<()> {
    writer
        .write_all(line.as_bytes())
        .await
        .map_err(|e| PqChainError::Network(format!("Stratum write failed: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| PqChainError::Network(format!("Stratum flush failed: {e}")))?;
    Ok(())
}

/// Standalone multi-core Stratum v1 miner client (`pqchain miner --stratum ...`).
pub async fn run_stratum_miner_client(
    stratum_url: &str,
    payout_address: &str,
    worker_name: &str,
    threads: usize,
) -> Result<()> {
    let (scheme, hash) = decode_address(payout_address)?;
    let canonical_addr = encode_address(scheme, &hash);
    let worker_id = if worker_name.trim().is_empty() {
        canonical_addr
    } else {
        format!("{canonical_addr}.{}", worker_name.trim())
    };
    let endpoint = stratum_url
        .trim()
        .strip_prefix("stratum+tcp://")
        .or_else(|| stratum_url.trim().strip_prefix("tcp://"))
        .unwrap_or(stratum_url.trim())
        .to_string();
    let thread_count = resolve_mining_threads(threads);

    println!(
        "PQChain Multi-Core Stratum v1 Miner ({thread_count} thread(s)) -> {endpoint} as {worker_id}"
    );

    let stream = TcpStream::connect(&endpoint).await.map_err(|e| {
        PqChainError::Network(format!("failed to connect to Stratum pool {endpoint}: {e}"))
    })?;
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    write_json_line(
        &mut write_half,
        &json!({"id": 1, "method": "mining.subscribe", "params": ["pqchain-miner/0.1"]}),
    )
    .await?;
    write_json_line(
        &mut write_half,
        &json!({"id": 2, "method": "mining.authorize", "params": [worker_id.clone(), "x"]}),
    )
    .await?;

    let (share_tx, mut share_rx) =
        tokio::sync::mpsc::channel::<(String, u64, f64)>(32);
    let mut active_cancel: Option<Arc<AtomicBool>> = None;
    let mut submit_seq = 10u64;
    let mut line = String::new();

    loop {
        line.clear();
        tokio::select! {
            read_res = reader.read_line(&mut line) => {
                let n = read_res?;
                if n == 0 {
                    return Err(PqChainError::Network("Stratum pool closed connection".to_string()));
                }
                let Ok(msg) = serde_json::from_str::<Value>(line.trim()) else {
                    continue;
                };
                if msg.get("method").and_then(Value::as_str) == Some("mining.notify")
                    && let Some(params) = msg.get("params").and_then(Value::as_array)
                    && params.len() >= 6
                {
                    let job_id = params[0].as_str().unwrap_or("").to_string();
                    let height = params[1].as_u64().unwrap_or(0);
                    let prefix_hex = params[3].as_str().unwrap_or("");
                    let share_compact_hex = params[5].as_str().unwrap_or("");
                    let Ok(prefix_vec) = hex::decode(prefix_hex) else { continue };
                    let Ok(prefix): std::result::Result<[u8; HEADER_PREFIX_LEN], _> = prefix_vec.try_into() else { continue };
                    let Ok(share_compact) = u32::from_str_radix(share_compact_hex, 16) else { continue };
                    let Some(share_target) = U256::from_compact(share_compact) else { continue };

                    if let Some(prev) = active_cancel.take() {
                        prev.store(true, Ordering::Relaxed);
                    }
                    let cancel = Arc::new(AtomicBool::new(false));
                    active_cancel = Some(Arc::clone(&cancel));
                    let tx_out = share_tx.clone();
                    let jid = job_id.clone();

                    println!(
                        "New Stratum job #{jid} (height #{height}, share_diff={}b)",
                        difficulty_bits_from_compact(share_compact)
                    );
                    tokio::task::spawn_blocking(move || {
                        let mut start_nonce = 0u64;
                        while !cancel.load(Ordering::Relaxed) {
                            let Some(stats) = mine_header_prefix_parallel(
                                &prefix,
                                share_target,
                                thread_count,
                                start_nonce,
                                Some(cancel.as_ref()),
                                None,
                            ) else {
                                break;
                            };
                            start_nonce = stats.nonce.wrapping_add(1);
                            if tx_out
                                .blocking_send((jid.clone(), stats.nonce, stats.hashrate_hps))
                                .is_err()
                            {
                                break;
                            }
                        }
                    });
                } else if let Some(id) = msg.get("id").and_then(Value::as_u64) {
                    if id == 2 && msg.get("result") == Some(&Value::Bool(false)) {
                        return Err(PqChainError::Network(format!(
                            "Stratum authorization rejected: {}",
                            msg.get("error").cloned().unwrap_or(Value::Null)
                        )));
                    } else if id >= 10 {
                        let ok = msg.get("result") == Some(&Value::Bool(true));
                        if ok {
                            println!("  [ACCEPTED] share req #{id}");
                        } else {
                            println!(
                                "  [REJECTED] share req #{id}: {}",
                                msg.get("error").cloned().unwrap_or(Value::Null)
                            );
                        }
                    }
                }
            }
            Some((job_id, nonce, hashrate_hps)) = share_rx.recv() => {
                submit_seq = submit_seq.saturating_add(1);
                println!(
                    "Submitting share job=#{job_id} nonce=0x{nonce:016x} ({:.2} MH/s)",
                    hashrate_hps / 1_000_000.0
                );
                write_json_line(
                    &mut write_half,
                    &json!({
                        "id": submit_seq,
                        "method": "mining.submit",
                        "params": [worker_id.clone(), job_id, format!("{nonce:016x}")]
                    }),
                )
                .await?;
            }
        }
    }
}
