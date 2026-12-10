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
const MAX_STRATUM_WORKERS: usize = 256;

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
    pub payout_mode: String,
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

#[derive(Clone)]
struct AuthorizedWorker {
    worker_name: String,
    address: String,
    scheme: SignatureScheme,
    recipient_hash: Hash256,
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

/// Pure-Rust Stratum v1 TCP solo-payout mining server backed by a live `NodeState`.
///
/// Every authorized worker receives per-worker block templates whose coinbase pays directly to
/// that worker's own `pq1...` address on-chain (zero-custody direct payouts).
pub struct StratumServer {
    pub config: StratumConfig,
    bound_addr: RwLock<Option<String>>,
    connected_workers: AtomicUsize,
    next_job_seq: AtomicU64,
    next_sub_seq: AtomicU64,
    latest_job_id: RwLock<Option<String>>,
    ledger: Mutex<StratumLedger>,
    notify_tx: broadcast::Sender<bool>,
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
            bound_addr: RwLock::new(None),
            connected_workers: AtomicUsize::new(0),
            next_job_seq: AtomicU64::new(1),
            next_sub_seq: AtomicU64::new(1),
            latest_job_id: RwLock::new(None),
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
        let current_job_id = self.latest_job_id.read().await.clone();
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
            payout_mode: "solo_direct".to_string(),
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

    async fn current_effective_share_bits(&self, state: &NodeState) -> u32 {
        let network_compact = state.chain.read().await.next_compact_target();
        let network_target = U256::from_compact(network_compact).unwrap_or(U256::MAX);
        let requested_share_compact =
            compact_target_from_difficulty_bits(self.config.share_difficulty_bits);
        let requested_share_target =
            U256::from_compact(requested_share_compact).unwrap_or(U256::MAX);
        if requested_share_target < network_target {
            difficulty_bits_from_compact(network_compact)
        } else {
            difficulty_bits_from_compact(requested_share_compact)
        }
    }

    async fn build_worker_job(&self, state: &NodeState, worker: &AuthorizedWorker) -> StratumJob {
        let worker_tag = sanitize_worker_tag(&worker.worker_name);
        let block_template = {
            let chain = state.chain.read().await;
            chain.create_block_template(
                worker.scheme,
                worker.recipient_hash,
                Some(format!("stratum solo {worker_tag} via {}", state.node_id)),
            )
        };
        let network_compact_target = block_template.header.compact_target;
        let network_target = block_template.header.target().unwrap_or(U256::MAX);
        let requested_share_compact =
            compact_target_from_difficulty_bits(self.config.share_difficulty_bits);
        let requested_share_target =
            U256::from_compact(requested_share_compact).unwrap_or(U256::MAX);

        // Never set share target harder (numerically smaller) than the network target.
        let (share_compact_target, share_target) = if requested_share_target < network_target {
            (network_compact_target, network_target)
        } else {
            (requested_share_compact, requested_share_target)
        };

        let prefix = header_prefix_bytes(&block_template.header);
        let prefix_hasher = build_prefix_hasher(&prefix);
        let seq = self.next_job_seq.fetch_add(1, Ordering::Relaxed);
        let job_id = format!("{seq:08x}");
        *self.latest_job_id.write().await = Some(job_id.clone());

        StratumJob {
            job_id,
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
        }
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

        let initial_height = state.chain.read().await.height() + 1;
        info!(
            listen = %local_addr,
            payout_mode = "solo_direct",
            share_diff = self.config.share_difficulty_bits,
            next_height = initial_height,
            "Stratum v1 solo-payout mining server listening"
        );

        // Tip watcher: notify all connected workers immediately whenever the tip or mempool changes.
        let srv_watch = Arc::clone(self);
        let state_watch = Arc::clone(&state);
        tokio::spawn(async move {
            let mut last_tip = state_watch.chain.read().await.tip().hash();
            let mut last_mempool_len = state_watch.chain.read().await.mempool.len();
            loop {
                tokio::time::sleep(Duration::from_millis(250)).await;
                let (cur_tip, cur_mempool_len) = {
                    let chain = state_watch.chain.read().await;
                    (chain.tip().hash(), chain.mempool.len())
                };
                if cur_tip != last_tip {
                    last_tip = cur_tip;
                    last_mempool_len = cur_mempool_len;
                    let _ = srv_watch.notify_tx.send(true);
                } else if cur_mempool_len != last_mempool_len {
                    last_mempool_len = cur_mempool_len;
                    let _ = srv_watch.notify_tx.send(false);
                }
            }
        });

        // TCP accept loop with connection cap.
        let srv_accept = Arc::clone(self);
        let state_accept = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, peer_addr)) => {
                        if srv_accept.connected_workers.load(Ordering::Relaxed)
                            >= MAX_STRATUM_WORKERS
                        {
                            debug!(peer = %peer_addr, "Stratum worker limit reached; dropping connection");
                            drop(stream);
                            continue;
                        }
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
        let result = self.run_client_session(state, stream, peer_addr).await;
        self.connected_workers.fetch_sub(1, Ordering::Relaxed);
        result
    }

    async fn push_worker_job(
        &self,
        state: &NodeState,
        worker: &AuthorizedWorker,
        session_jobs: &mut VecDeque<StratumJob>,
        write_half: &mut tokio::net::tcp::OwnedWriteHalf,
        clean_jobs: bool,
    ) -> Result<()> {
        let job = self.build_worker_job(state, worker).await;
        let eff_diff = difficulty_bits_from_compact(job.share_compact_target);
        let notify_line = format_notify_line(&job, clean_jobs);
        if clean_jobs {
            session_jobs.clear();
        }
        if session_jobs.len() >= MAX_ACTIVE_JOBS {
            session_jobs.pop_front();
        }
        session_jobs.push_back(job);

        let diff_msg = json!({
            "id": null,
            "method": "mining.set_difficulty",
            "params": [eff_diff]
        });
        write_json_line(write_half, &diff_msg).await?;
        write_raw_line(write_half, &notify_line).await?;
        Ok(())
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
        let mut authorized_worker: Option<AuthorizedWorker> = None;
        let mut session_jobs: VecDeque<StratumJob> = VecDeque::new();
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

                            if let Some(ref worker) = authorized_worker {
                                self.push_worker_job(&state, worker, &mut session_jobs, &mut write_half, true).await?;
                            } else {
                                let eff_diff = self.current_effective_share_bits(&state).await;
                                let diff_msg = json!({
                                    "id": null,
                                    "method": "mining.set_difficulty",
                                    "params": [eff_diff]
                                });
                                write_json_line(&mut write_half, &diff_msg).await?;
                            }
                        }
                        "mining.authorize" => {
                            let worker_raw = params.first().and_then(Value::as_str).unwrap_or("").trim();
                            let addr_part = worker_raw.split('.').next().unwrap_or("").trim();
                            match decode_address(addr_part) {
                                Ok((scheme, recipient_hash)) => {
                                    let canonical = encode_address(scheme, &recipient_hash);
                                    let worker_name = if worker_raw.is_empty() {
                                        canonical.clone()
                                    } else {
                                        worker_raw.to_string()
                                    };
                                    let worker = AuthorizedWorker {
                                        worker_name: worker_name.clone(),
                                        address: canonical,
                                        scheme,
                                        recipient_hash,
                                    };
                                    authorized_worker = Some(worker.clone());
                                    debug!(peer = %peer_addr, worker = %worker_name, "Stratum worker authorized (solo direct payout)");
                                    let resp = json!({"id": id, "result": true, "error": null});
                                    write_json_line(&mut write_half, &resp).await?;

                                    if subscribed {
                                        self.push_worker_job(&state, &worker, &mut session_jobs, &mut write_half, true).await?;
                                    }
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
                            let Some(ref worker) = authorized_worker else {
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
                                self.record_rejection(&worker.worker_name, &worker.address).await;
                                let resp = json!({
                                    "id": id,
                                    "result": false,
                                    "error": [20, "invalid nonce hex", null]
                                });
                                write_json_line(&mut write_half, &resp).await?;
                                continue;
                            };

                            let submit_outcome = self
                                .validate_and_record_share(
                                    &state,
                                    &mut session_jobs,
                                    &worker.worker_name,
                                    &worker.address,
                                    job_id,
                                    nonce,
                                )
                                .await;
                            match submit_outcome {
                                Ok(found_block) => {
                                    let resp = json!({"id": id, "result": true, "error": null});
                                    write_json_line(&mut write_half, &resp).await?;
                                    if found_block {
                                        let _ = self.notify_tx.send(true);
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
                notify_res = notify_rx.recv(), if subscribed && authorized_worker.is_some() => {
                    let clean_jobs = match notify_res {
                        Ok(clean) => clean,
                        Err(broadcast::error::RecvError::Lagged(_)) => true,
                        Err(broadcast::error::RecvError::Closed) => return Ok(()),
                    };
                    if let Some(ref worker) = authorized_worker {
                        self.push_worker_job(&state, worker, &mut session_jobs, &mut write_half, clean_jobs).await?;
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
        session_jobs: &mut VecDeque<StratumJob>,
        worker_name: &str,
        worker_addr: &str,
        job_id: &str,
        nonce: u64,
    ) -> std::result::Result<bool, (u32, String)> {
        let (candidate_block, share_bits, meets_network) = {
            let Some(job) = session_jobs.iter_mut().find(|j| j.job_id == job_id) else {
                self.record_rejection(worker_name, worker_addr).await;
                return Err((21, format!("stale or unknown job '{job_id}'")));
            };
            if !job.submitted_nonces.insert(nonce) {
                self.record_rejection(worker_name, worker_addr).await;
                return Err((22, "duplicate share".to_string()));
            }
            let hash = pow_hash_from_prefix(&job.prefix_hasher, nonce);
            let hash_u256 = U256::from_be_bytes(*hash.as_bytes());
            if hash_u256 > job.share_target {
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
                        payout_address = %worker_addr,
                        height = blk_height,
                        "Stratum worker found valid Protocol v4 block (direct on-chain payout)!"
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

fn sanitize_worker_tag(worker_name: &str) -> String {
    let raw = match worker_name.split_once('.') {
        Some((_, suffix)) if !suffix.trim().is_empty() => suffix.trim(),
        _ => worker_name.trim(),
    };
    let clean: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(24)
        .collect();
    if clean.is_empty() {
        "worker".to_string()
    } else {
        clean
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

async fn write_json_line(writer: &mut tokio::net::tcp::OwnedWriteHalf, val: &Value) -> Result<()> {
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

#[derive(Default)]
struct MinerTelemetry {
    accepted_shares: u64,
    rejected_shares: u64,
    blocks_submitted: u64,
    current_height: u64,
    current_share_diff: u32,
    current_net_diff: u32,
    last_hashrate_hps: f64,
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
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
        canonical_addr.clone()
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

    println!("PQChain Multi-Core Solo Stratum v1 Miner ({thread_count} thread(s)) -> {endpoint}");
    println!("  Payout address : {canonical_addr} (direct on-chain coinbase)");
    println!("  Worker         : {worker_id}");
    println!("  Press Ctrl+C to stop cleanly.");

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });

    let mut telemetry = MinerTelemetry::default();
    let mut backoff_secs = 2u64;
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        match run_stratum_miner_session(
            &endpoint,
            &canonical_addr,
            &worker_id,
            thread_count,
            &mut backoff_secs,
            &mut telemetry,
            &mut shutdown_rx,
        )
        .await
        {
            Ok(()) => break,
            Err(PqChainError::InvalidTransaction(msg)) => {
                // Fatal authorization error (bad address/worker) — do not loop forever.
                return Err(PqChainError::Network(msg));
            }
            Err(err) => {
                if *shutdown_rx.borrow() {
                    break;
                }
                eprintln!("Stratum connection lost ({err}); reconnecting in {backoff_secs}s...");
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
                backoff_secs = (backoff_secs * 2).min(10);
            }
        }
    }

    println!(
        "\nMiner stopped cleanly. Accepted shares: {} | Rejected: {} | Blocks found: {}",
        telemetry.accepted_shares, telemetry.rejected_shares, telemetry.blocks_submitted
    );
    Ok(())
}

async fn run_stratum_miner_session(
    endpoint: &str,
    canonical_addr: &str,
    worker_id: &str,
    thread_count: usize,
    backoff_secs: &mut u64,
    telemetry: &mut MinerTelemetry,
    shutdown_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let stream = tokio::select! {
        res = TcpStream::connect(endpoint) => {
            res.map_err(|e| {
                PqChainError::Network(format!("failed to connect to Stratum pool {endpoint}: {e}"))
            })?
        }
        _ = shutdown_rx.changed() => {
            return Ok(());
        }
    };
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    write_json_line(
        &mut write_half,
        &json!({"id": 1, "method": "mining.subscribe", "params": ["pqchain-miner/0.1"]}),
    )
    .await?;
    write_json_line(
        &mut write_half,
        &json!({"id": 2, "method": "mining.authorize", "params": [worker_id, "x"]}),
    )
    .await?;

    let (share_tx, mut share_rx) = tokio::sync::mpsc::channel::<(String, u64, u64, f64, bool)>(64);
    let mut active_cancel: Option<Arc<AtomicBool>> = None;
    let mut submit_seq = 10u64;
    let mut line = String::new();
    let mut last_printed_height = 0u64;
    let mut status_ticker = tokio::time::interval(Duration::from_secs(5));
    status_ticker.tick().await;

    let session_res: Result<()> = loop {
        line.clear();
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break Ok(());
                }
            }
            _ = status_ticker.tick() => {
                if telemetry.current_height > 0 {
                    println!(
                        "[status] height=#{} (net={}b, share={}b) | {:.2} MH/s | shares: {} accepted / {} rejected | blocks found: {}",
                        telemetry.current_height,
                        telemetry.current_net_diff,
                        telemetry.current_share_diff,
                        telemetry.last_hashrate_hps / 1_000_000.0,
                        telemetry.accepted_shares,
                        telemetry.rejected_shares,
                        telemetry.blocks_submitted
                    );
                }
            }
            read_res = reader.read_line(&mut line) => {
                let n = match read_res {
                    Ok(n) => n,
                    Err(e) => break Err(PqChainError::Io(e)),
                };
                if n == 0 {
                    break Err(PqChainError::Network("Stratum pool closed connection".to_string()));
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
                    let net_compact_hex = params[4].as_str().unwrap_or("");
                    let share_compact_hex = params[5].as_str().unwrap_or("");
                    let Ok(prefix_vec) = hex::decode(prefix_hex) else { continue };
                    let Ok(prefix): std::result::Result<[u8; HEADER_PREFIX_LEN], _> = prefix_vec.try_into() else { continue };
                    let Ok(net_compact) = u32::from_str_radix(net_compact_hex, 16) else { continue };
                    let Some(net_target) = U256::from_compact(net_compact) else { continue };
                    let Ok(share_compact) = u32::from_str_radix(share_compact_hex, 16) else { continue };
                    let Some(share_target) = U256::from_compact(share_compact) else { continue };

                    *backoff_secs = 2;
                    telemetry.current_height = height;
                    telemetry.current_share_diff = difficulty_bits_from_compact(share_compact);
                    telemetry.current_net_diff = difficulty_bits_from_compact(net_compact);

                    if let Some(prev) = active_cancel.take() {
                        prev.store(true, Ordering::Relaxed);
                    }
                    let cancel = Arc::new(AtomicBool::new(false));
                    active_cancel = Some(Arc::clone(&cancel));
                    let tx_out = share_tx.clone();
                    let jid = job_id.clone();

                    if height != last_printed_height {
                        last_printed_height = height;
                        println!(
                            "Mining block #{height} (job=#{jid}, net_diff={}b, share_diff={}b)",
                            telemetry.current_net_diff,
                            telemetry.current_share_diff
                        );
                    }
                    tokio::task::spawn_blocking(move || {
                        let prefix_hasher = build_prefix_hasher(&prefix);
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
                            let h = pow_hash_from_prefix(&prefix_hasher, stats.nonce);
                            let meets_net = U256::from_be_bytes(*h.as_bytes()) <= net_target;
                            start_nonce = stats.nonce.wrapping_add(1);
                            if tx_out
                                .blocking_send((jid.clone(), height, stats.nonce, stats.hashrate_hps, meets_net))
                                .is_err()
                            {
                                break;
                            }
                        }
                    });
                } else if let Some(id) = msg.get("id").and_then(Value::as_u64) {
                    if id == 2 && msg.get("result") == Some(&Value::Bool(false)) {
                        break Err(PqChainError::InvalidTransaction(format!(
                            "Stratum authorization rejected: {}",
                            msg.get("error").cloned().unwrap_or(Value::Null)
                        )));
                    } else if id >= 10 {
                        let ok = msg.get("result") == Some(&Value::Bool(true));
                        if ok {
                            telemetry.accepted_shares = telemetry.accepted_shares.saturating_add(1);
                        } else {
                            telemetry.rejected_shares = telemetry.rejected_shares.saturating_add(1);
                        }
                    }
                }
            }
            Some((job_id, height, nonce, hashrate_hps, meets_net)) = share_rx.recv() => {
                submit_seq = submit_seq.saturating_add(1);
                telemetry.last_hashrate_hps = hashrate_hps;
                if meets_net {
                    telemetry.blocks_submitted = telemetry.blocks_submitted.saturating_add(1);
                    println!(
                        "*** BLOCK FOUND at height #{height}! job=#{job_id} nonce=0x{nonce:016x} ({:.2} MH/s) -> direct payout to {canonical_addr} ***",
                        hashrate_hps / 1_000_000.0
                    );
                }
                if let Err(e) = write_json_line(
                    &mut write_half,
                    &json!({
                        "id": submit_seq,
                        "method": "mining.submit",
                        "params": [worker_id, job_id, format!("{nonce:016x}")]
                    }),
                )
                .await
                {
                    break Err(e);
                }
            }
        }
    };

    if let Some(prev) = active_cancel.take() {
        prev.store(true, Ordering::Relaxed);
    }
    session_res
}
