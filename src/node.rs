use crate::chain::{Blockchain, ChainConfig, PruneReport};
use crate::crypto::{NodeIdentity, SignatureScheme, decode_address, encode_address};
use crate::error::{PqChainError, Result};
use crate::faucet::{FaucetConfig, FaucetService};
use crate::mining::{mine_block_template_parallel, resolve_mining_threads};
use crate::p2p::{P2pMessage, PeerInfo, connect_to_peer, start_p2p_listener};
use crate::spv::SpvProof;
use crate::storage::{ChainStore, open_or_migrate_store};
use crate::stratum::{StratumConfig, StratumServer};
use crate::types::{Block, Hash256, Transaction};
use crate::webhooks::{WebhookManager, lookup_mempool_spent};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{RwLock, broadcast};
use tracing::{debug, info, warn};

/// Maximum number of peer addresses retained in the local address book (`peers.json`).
pub const MAX_ADDRESS_BOOK_ENTRIES: usize = 512;
/// Maximum number of peer addresses returned in a single `P2pMessage::Peers` gossip response.
pub const MAX_PEERS_PER_GOSSIP: usize = 32;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerAddressEntry {
    pub addr: String,
    pub last_seen_unix: u64,
    pub source: String,
}

/// Runtime security, RPC, webhook, faucet, and P2P discovery/DoS options for a PQChain node.
#[derive(Clone, Debug)]
pub struct NodeOptions {
    /// Optional passphrase to encrypt/decrypt `<data-dir>/node_identity.json` at rest.
    pub node_key_passphrase: Option<String>,
    /// Optional map of `peer_addr -> expected_node_id` for strict P2P identity pinning.
    pub pinned_peers: HashMap<String, String>,
    /// Optional bearer token protecting mutating/admin RPC routes (`Authorization: Bearer <token>`).
    pub admin_token: Option<String>,
    /// Explicitly enable hot-wallet RPC routes (`/api/wallets*`, `/api/contracts*`) for local dev.
    /// Off by default in production.
    pub enable_dev_wallet: bool,
    /// Allow webhook subscriptions targeting private/loopback/link-local IPs.
    /// Off by default (blocks SSRF in production).
    pub allow_private_webhooks: bool,
    /// Maximum P2P messages allowed from a single peer within `p2p_rate_limit_window_secs`.
    pub p2p_rate_limit_max_msgs: usize,
    /// Sliding window length in seconds for per-peer P2P message rate limiting.
    pub p2p_rate_limit_window_secs: u64,
    /// Duration in seconds for temporary IP bans after peer misbehavior score reaches 100.
    pub p2p_ban_duration_secs: u64,
    /// Interval in seconds between P2P `Ping(local_height)` keepalive heartbeats.
    pub p2p_heartbeat_secs: u64,
    /// Idle read timeout in seconds before closing a stalled/half-open P2P TCP session.
    pub p2p_read_timeout_secs: u64,
    /// Optional externally routable P2P address advertised in `Hello` (e.g. `seed1.pqchain.org:19001`).
    pub advertise_p2p_addr: Option<String>,
    /// Target maximum concurrent peer connections for automatic `GetPeers`/`Peers` discovery.
    pub max_outbound_peers: usize,
    /// Optional rate-limited testnet faucet configuration (disabled when `None`).
    pub faucet: Option<FaucetConfig>,
    /// Number of CPU worker threads for built-in BLAKE3 mining (`0` = auto-detect all cores).
    pub mining_threads: usize,
    /// Optional embedded Stratum v1 TCP mining pool server (disabled when `None`).
    pub stratum: Option<StratumConfig>,
}

impl Default for NodeOptions {
    fn default() -> Self {
        Self {
            node_key_passphrase: None,
            pinned_peers: HashMap::new(),
            admin_token: None,
            enable_dev_wallet: false,
            allow_private_webhooks: false,
            p2p_rate_limit_max_msgs: 600,
            p2p_rate_limit_window_secs: 10,
            p2p_ban_duration_secs: 600,
            p2p_heartbeat_secs: 30,
            p2p_read_timeout_secs: 90,
            advertise_p2p_addr: None,
            max_outbound_peers: 8,
            faucet: None,
            mining_threads: 1,
            stratum: None,
        }
    }
}

pub struct NodeState {
    pub node_id: String,
    pub node_identity: NodeIdentity,
    pub options: NodeOptions,
    pub data_dir: PathBuf,
    pub chain_path: PathBuf,
    pub peers_path: PathBuf,
    pub p2p_listen_addr: String,
    pub rpc_listen_addr: String,
    pub store: Arc<ChainStore>,
    pub chain: RwLock<Blockchain>,
    pub peers: RwLock<HashMap<String, PeerInfo>>,
    pub address_book: RwLock<HashMap<String, PeerAddressEntry>>,
    pub banned_ips: RwLock<HashMap<IpAddr, Instant>>,
    pub mining_rpc_windows: tokio::sync::Mutex<HashMap<String, VecDeque<Instant>>>,
    pub p2p_tx: broadcast::Sender<(Option<String>, P2pMessage)>,
    pub mining_cancel: Arc<AtomicBool>,
    pub auto_mine_address: RwLock<Option<String>>,
    pub last_hashrate_hps: RwLock<f64>,
    pub total_hashes_mined: Arc<AtomicU64>,
    pub webhooks: Arc<WebhookManager>,
    pub faucet: Option<Arc<FaucetService>>,
    pub stratum: Option<Arc<StratumServer>>,
}

fn load_address_book(path: &Path) -> HashMap<String, PeerAddressEntry> {
    if !path.exists() {
        return HashMap::new();
    }
    let Ok(raw) = std::fs::read_to_string(path) else {
        return HashMap::new();
    };
    let entries = serde_json::from_str::<Vec<PeerAddressEntry>>(&raw).unwrap_or_default();
    let mut map = HashMap::new();
    for e in entries.into_iter().take(MAX_ADDRESS_BOOK_ENTRIES) {
        map.insert(e.addr.clone(), e);
    }
    map
}

fn is_valid_gossip_addr(addr: &str) -> bool {
    let trimmed = addr.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return false;
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return sock.port() != 0 && !sock.ip().is_unspecified();
    }
    // Allow `hostname:port` for public DNS seed nodes.
    let Some((host, port_str)) = trimmed.rsplit_once(':') else {
        return false;
    };
    if host.is_empty() || host.contains(char::is_whitespace) || host == "0.0.0.0" || host == "::" {
        return false;
    }
    matches!(port_str.parse::<u16>(), Ok(p) if p > 0)
}

impl NodeState {
    pub fn new(
        data_dir: PathBuf,
        p2p_listen_addr: String,
        rpc_listen_addr: String,
        config: ChainConfig,
        auto_mine_address: Option<String>,
    ) -> Result<Arc<Self>> {
        Self::new_with_options(
            data_dir,
            p2p_listen_addr,
            rpc_listen_addr,
            config,
            auto_mine_address,
            NodeOptions::default(),
        )
    }

    pub fn new_with_options(
        data_dir: PathBuf,
        p2p_listen_addr: String,
        rpc_listen_addr: String,
        config: ChainConfig,
        auto_mine_address: Option<String>,
        options: NodeOptions,
    ) -> Result<Arc<Self>> {
        config.validate()?;
        std::fs::create_dir_all(&data_dir)?;
        let chain_path = data_dir.join("chain.redb");
        let peers_path = data_dir.join("peers.json");
        let (store, chain) = open_or_migrate_store(&data_dir, config)?;
        let node_identity =
            NodeIdentity::load_or_create(&data_dir, options.node_key_passphrase.as_deref())?;
        let node_id = node_identity.node_id.clone();
        let (p2p_tx, _) = broadcast::channel(256);
        let webhooks =
            WebhookManager::load_or_create_with_policy(&data_dir, options.allow_private_webhooks)?;
        let faucet = match options.faucet.clone() {
            Some(f_cfg) => Some(FaucetService::init(&data_dir, f_cfg)?),
            None => None,
        };
        let stratum = match options.stratum.clone() {
            Some(s_cfg) => Some(StratumServer::init(s_cfg)?),
            None => None,
        };
        let address_book = load_address_book(&peers_path);

        Ok(Arc::new(Self {
            node_id,
            node_identity,
            options,
            data_dir,
            chain_path,
            peers_path,
            p2p_listen_addr,
            rpc_listen_addr,
            store,
            chain: RwLock::new(chain),
            peers: RwLock::new(HashMap::new()),
            address_book: RwLock::new(address_book),
            banned_ips: RwLock::new(HashMap::new()),
            mining_rpc_windows: tokio::sync::Mutex::new(HashMap::new()),
            p2p_tx,
            mining_cancel: Arc::new(AtomicBool::new(false)),
            auto_mine_address: RwLock::new(auto_mine_address),
            last_hashrate_hps: RwLock::new(0.0),
            total_hashes_mined: Arc::new(AtomicU64::new(0)),
            webhooks,
            faucet,
            stratum,
        }))
    }

    /// Bounded per-IP sliding-window rate limiter for public mining RPC endpoints.
    pub async fn check_mining_rpc_rate_limit(
        &self,
        bucket: &str,
        client_ip: &str,
        max_requests: usize,
        window_secs: u64,
    ) -> Result<()> {
        let key = format!("{bucket}:{}", client_ip.trim());
        let now = Instant::now();
        let window = Duration::from_secs(window_secs.max(1));
        let mut map = self.mining_rpc_windows.lock().await;
        if map.len() >= 4096 && !map.contains_key(&key) {
            map.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if now.duration_since(front) >= window {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
            if map.len() >= 4096
                && let Some(oldest) = map.keys().next().cloned()
            {
                map.remove(&oldest);
            }
        }
        let q = map.entry(key).or_default();
        while let Some(&front) = q.front() {
            if now.duration_since(front) >= window {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= max_requests.max(1) {
            return Err(PqChainError::RateLimited(format!(
                "mining RPC rate limit exceeded ({max_requests} req/{window_secs}s per IP)"
            )));
        }
        q.push_back(now);
        Ok(())
    }

    /// Address this node advertises to peers in `Hello` (prefers `--advertise-p2p` over bind addr).
    pub fn advertised_p2p_addr(&self) -> String {
        self.options
            .advertise_p2p_addr
            .clone()
            .unwrap_or_else(|| self.p2p_listen_addr.clone())
    }

    /// Record a discovered peer address in the bounded address book (`MAX_ADDRESS_BOOK_ENTRIES`).
    /// Returns `true` if the address was newly added.
    pub async fn record_known_peer(&self, addr: &str, source: &str) -> bool {
        let trimmed = addr.trim();
        if !is_valid_gossip_addr(trimmed) {
            return false;
        }
        let my_adv = self.advertised_p2p_addr();
        if trimmed == self.p2p_listen_addr || trimmed == my_adv {
            return false;
        }
        let now = crate::chain::unix_timestamp_secs();
        let (is_new, snapshot) = {
            let mut book = self.address_book.write().await;
            let existed = book.contains_key(trimmed);
            if !existed && book.len() >= MAX_ADDRESS_BOOK_ENTRIES {
                // Evict oldest entry to keep address book bounded against memory DoS.
                if let Some(oldest_key) = book
                    .iter()
                    .min_by_key(|(_, v)| v.last_seen_unix)
                    .map(|(k, _)| k.clone())
                {
                    book.remove(&oldest_key);
                }
            }
            book.insert(
                trimmed.to_string(),
                PeerAddressEntry {
                    addr: trimmed.to_string(),
                    last_seen_unix: now,
                    source: source.to_string(),
                },
            );
            let snap: Vec<PeerAddressEntry> = book.values().cloned().collect();
            (!existed, snap)
        };
        if is_new {
            let tmp = self.peers_path.with_extension("json.tmp");
            if let Ok(json) = serde_json::to_string_pretty(&snapshot)
                && std::fs::write(&tmp, json).is_ok()
            {
                let _ = std::fs::rename(&tmp, &self.peers_path);
            }
        }
        is_new
    }

    /// Return up to `limit` freshest known routable peer addresses (for `P2pMessage::Peers` gossip).
    pub async fn known_peer_addrs(&self, limit: usize) -> Vec<String> {
        let my_adv = self.advertised_p2p_addr();
        let mut combined: HashMap<String, u64> = HashMap::new();
        {
            let book = self.address_book.read().await;
            for entry in book.values() {
                if entry.addr != self.p2p_listen_addr && entry.addr != my_adv {
                    combined.insert(entry.addr.clone(), entry.last_seen_unix);
                }
            }
        }
        let now = crate::chain::unix_timestamp_secs();
        {
            let peers = self.peers.read().await;
            for info in peers.values() {
                if is_valid_gossip_addr(&info.listen_addr)
                    && info.listen_addr != self.p2p_listen_addr
                    && info.listen_addr != my_adv
                {
                    combined.insert(info.listen_addr.clone(), now);
                }
            }
        }
        let mut sorted: Vec<(String, u64)> = combined.into_iter().collect();
        sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        sorted
            .into_iter()
            .take(limit)
            .map(|(addr, _)| addr)
            .collect()
    }

    /// Check whether we are already connected to `addr` (by remote or advertised listen address).
    pub async fn is_connected_to_addr(&self, addr: &str) -> bool {
        let peers = self.peers.read().await;
        peers
            .values()
            .any(|p| p.remote_addr == addr || p.listen_addr == addr)
    }

    /// Dial up to `max_outbound_peers` unconnected peers from the local address book.
    pub fn dial_known_peers<'a>(
        self: &'a Arc<Self>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            let current_count = self.peers.read().await.len();
            if current_count >= self.options.max_outbound_peers {
                return;
            }
            let needed = self
                .options
                .max_outbound_peers
                .saturating_sub(current_count);
            let candidates = self.known_peer_addrs(MAX_PEERS_PER_GOSSIP).await;
            let mut dialed = 0usize;
            for addr in candidates {
                if dialed >= needed {
                    break;
                }
                if self.is_connected_to_addr(&addr).await {
                    continue;
                }
                if let Ok(sock) = addr.parse::<SocketAddr>()
                    && self.is_ip_banned(sock.ip()).await
                {
                    continue;
                }
                let st = Arc::clone(self);
                let target = addr.clone();
                tokio::spawn(async move {
                    if let Err(e) = connect_to_peer(st, target.clone()).await {
                        debug!(peer = %target, error = %e, "discovered peer dial attempt failed");
                    }
                });
                dialed += 1;
            }
        })
    }

    /// Return the pinned expected `node_id` for a given peer address, if configured.
    pub fn expected_pinned_peer(&self, remote_addr: &str) -> Option<&str> {
        self.options
            .pinned_peers
            .get(remote_addr)
            .map(String::as_str)
    }

    /// Check whether an IP address is currently banned for P2P misbehavior.
    pub async fn is_ip_banned(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        {
            let bans = self.banned_ips.read().await;
            if let Some(&until) = bans.get(&ip) {
                if now < until {
                    return true;
                }
            } else {
                return false;
            }
        }
        // Clean up expired entry.
        let mut bans = self.banned_ips.write().await;
        if let Some(&until) = bans.get(&ip) {
            if now >= until {
                bans.remove(&ip);
                return false;
            }
            return true;
        }
        false
    }

    /// Temporarily ban a misbehaving peer IP address.
    pub async fn ban_ip(&self, ip: IpAddr, reason: &str) {
        let dur = Duration::from_secs(self.options.p2p_ban_duration_secs.max(1));
        let until = Instant::now() + dur;
        warn!(%ip, duration_secs = dur.as_secs(), reason, "banning misbehaving P2P peer IP");
        self.banned_ips.write().await.insert(ip, until);
    }

    /// List currently active IP bans as `(ip_string, remaining_secs)`.
    pub async fn list_banned_ips(&self) -> Vec<(String, u64)> {
        let now = Instant::now();
        let bans = self.banned_ips.read().await;
        bans.iter()
            .filter_map(|(ip, &until)| {
                if until > now {
                    Some((ip.to_string(), (until - now).as_secs()))
                } else {
                    None
                }
            })
            .collect()
    }

    pub async fn persist_chain(&self) -> Result<()> {
        let chain = self.chain.read().await;
        self.store.write_full_chain(&chain.config, &chain.blocks)
    }

    /// Submit a signed transaction locally (RPC/CLI) and broadcast to P2P peers.
    pub async fn submit_transaction(
        &self,
        tx: Transaction,
        origin_peer: Option<String>,
    ) -> Result<(Hash256, bool)> {
        let txid = tx.txid();
        let (added, network, spent) = {
            let mut chain = self.chain.write().await;
            let spent = lookup_mempool_spent(&tx, &chain.utxos);
            let added = chain.add_to_mempool(tx.clone())?;
            (added, chain.config.network_name.clone(), spent)
        };
        if added {
            info!(%txid, "accepted ML-DSA-65 transaction into mempool");
            let _ = self
                .p2p_tx
                .send((origin_peer, P2pMessage::NewTx(tx.clone())));
            self.webhooks.notify_mempool_tx(network, tx, spent);
        }
        Ok((txid, added))
    }

    /// Accept a newly mined or received block, persist incrementally into redb, cancel stale mining, and relay.
    pub async fn accept_block(&self, block: Block, origin_peer: Option<String>) -> Result<bool> {
        let hash = block.hash();
        let height = block.header.height;
        let network = {
            let mut chain = self.chain.write().await;
            if chain.block_by_hash(&hash).is_some() {
                return Ok(false);
            }
            chain.add_block(block.clone())?;
            self.store.append_block(&block)?;
            chain.config.network_name.clone()
        };
        self.mining_cancel.store(true, Ordering::Relaxed);
        info!(height, %hash, "accepted new block onto chain tip");
        let _ = self
            .p2p_tx
            .send((origin_peer, P2pMessage::NewBlock(block.clone())));
        self.webhooks
            .notify_new_block(network, block, Arc::clone(&self.store));
        Ok(true)
    }

    /// Attempt to adopt a longer valid chain from a peer (fork resolution / IBD), computing the exact
    /// common ancestor height so reorg webhooks emit re-confirmations & deduplicated finality events.
    #[allow(clippy::needless_range_loop)]
    pub async fn accept_chain(
        &self,
        blocks: Vec<Block>,
        origin_peer: Option<String>,
    ) -> Result<bool> {
        let outcome = {
            let mut chain = self.chain.write().await;
            let old_height = chain.height();
            let old_tip = chain.tip().hash();
            // Compute common ancestor height before switching.
            let mut common_ancestor = 0u64;
            let min_len = chain.blocks.len().min(blocks.len());
            for i in 0..min_len {
                if chain.blocks[i].hash() == blocks[i].hash() {
                    common_ancestor = i as u64;
                } else {
                    break;
                }
            }
            let switched = chain.try_replace_chain(blocks)?;
            if switched {
                self.store.write_full_chain(&chain.config, &chain.blocks)?;
                Some((
                    chain.config.network_name.clone(),
                    old_height,
                    old_tip,
                    common_ancestor,
                    chain.tip().clone(),
                ))
            } else {
                None
            }
        };
        if let Some((network, old_height, old_tip, common_ancestor, tip)) = outcome {
            self.mining_cancel.store(true, Ordering::Relaxed);
            info!(
                height = tip.header.height,
                hash = %tip.hash(),
                common_ancestor,
                "synchronized to heavier valid chain"
            );
            self.webhooks.notify_reorg_and_sync(
                network,
                old_height,
                old_tip,
                common_ancestor,
                tip.header.height,
                tip.hash(),
                Arc::clone(&self.store),
            );
            let _ = self.p2p_tx.send((origin_peer, P2pMessage::NewBlock(tip)));
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Mine one block on a blocking worker thread and append + broadcast it.
    pub async fn mine_one_block(
        self: &Arc<Self>,
        miner_address: &str,
        memo: Option<String>,
    ) -> Result<Block> {
        let (miner_scheme, recipient_hash) = decode_address(miner_address)?;
        let template = {
            let chain = self.chain.read().await;
            chain.create_block_template(miner_scheme, recipient_hash, memo)
        };

        let threads = resolve_mining_threads(self.options.mining_threads);
        let hashes_counter = Arc::clone(&self.total_hashes_mined);
        let (mined, stats) = tokio::task::spawn_blocking(move || {
            mine_block_template_parallel(template, threads, None, Some(hashes_counter.as_ref()))
        })
        .await
        .map_err(|e| PqChainError::Network(format!("mining task join error: {e}")))?
        .ok_or_else(|| PqChainError::InvalidBlock("mining cancelled".to_string()))?;

        *self.last_hashrate_hps.write().await = stats.hashrate_hps;
        self.accept_block(mined.clone(), None).await?;
        Ok(mined)
    }

    /// Start the P2P listener, dial bootstrap peers, and optionally run the background miner.
    pub async fn start_background_services(
        self: &Arc<Self>,
        bootstrap_peers: Vec<String>,
    ) -> Result<()> {
        start_p2p_listener(Arc::clone(self)).await?;

        // Merge CLI bootstrap peers with network config `seed_nodes` and seed the address book.
        let mut initial_peers = bootstrap_peers;
        {
            let seeds = self.chain.read().await.config.seed_nodes.clone();
            for s in seeds {
                if !initial_peers.contains(&s) {
                    initial_peers.push(s);
                }
            }
        }
        let has_bootstrap_peers = !initial_peers.is_empty();
        for peer_addr in &initial_peers {
            self.record_known_peer(peer_addr, "seed").await;
        }
        for peer_addr in initial_peers {
            let state = Arc::clone(self);
            tokio::spawn(async move {
                if let Err(e) = connect_to_peer(state, peer_addr.clone()).await {
                    warn!(peer = %peer_addr, error = %e, "initial bootstrap peer connection failed");
                }
            });
        }

        // Background peer-discovery maintenance loop: periodically dials known addresses if below target.
        let discovery_state = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(15)).await;
                discovery_state.dial_known_peers().await;
            }
        });

        // Start optional embedded Stratum v1 TCP mining pool server.
        if let Some(ref stratum) = self.stratum {
            stratum.start(Arc::clone(self)).await?;
        }

        // Background auto-miner loop (active whenever `auto_mine_address` is Some)
        let state = Arc::clone(self);
        tokio::spawn(async move {
            let started_at = std::time::Instant::now();
            loop {
                let maybe_addr = state.auto_mine_address.read().await.clone();
                let Some(addr) = maybe_addr else {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    continue;
                };
                let (miner_scheme, recipient_hash) = match decode_address(&addr) {
                    Ok(pair) => pair,
                    Err(e) => {
                        warn!(error = %e, "invalid auto-mine address; pausing miner");
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                        continue;
                    }
                };

                // Wait for initial seed handshake and IBD catch-up before mining so fresh nodes
                // do not mine orphan blocks off genesis while syncing the canonical chain.
                let local_height = state.chain.read().await.height();
                let max_peer_height = state
                    .peers
                    .read()
                    .await
                    .values()
                    .map(|p| p.height)
                    .max()
                    .unwrap_or(0);
                if (has_bootstrap_peers
                    && local_height == 0
                    && started_at.elapsed() < Duration::from_secs(4))
                    || max_peer_height > local_height
                {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    continue;
                }

                state.mining_cancel.store(false, Ordering::Relaxed);
                let template = {
                    let chain = state.chain.read().await;
                    chain.create_block_template(
                        miner_scheme,
                        recipient_hash,
                        Some(format!("auto-mined by {}", state.node_id)),
                    )
                };
                let cancel_flag = Arc::clone(&state.mining_cancel);
                let hashes_counter = Arc::clone(&state.total_hashes_mined);
                let threads = resolve_mining_threads(state.options.mining_threads);
                let mined = tokio::task::spawn_blocking(move || {
                    mine_block_template_parallel(
                        template,
                        threads,
                        Some(cancel_flag.as_ref()),
                        Some(hashes_counter.as_ref()),
                    )
                })
                .await
                .ok()
                .flatten();

                if let Some((block, stats)) = mined {
                    *state.last_hashrate_hps.write().await = stats.hashrate_hps;
                    match state.accept_block(block, None).await {
                        Ok(_) => {}
                        Err(e) => {
                            warn!(error = %e, "stale mined block discarded");
                        }
                    }
                }
                // Brief pause between auto-mined blocks so devnet stays readable and peers sync smoothly
                tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
            }
        });

        Ok(())
    }

    pub async fn connect_peer(self: &Arc<Self>, addr: String) -> Result<()> {
        connect_to_peer(Arc::clone(self), addr).await
    }

    pub async fn list_peers(&self) -> Vec<PeerInfo> {
        let peers = self.peers.read().await;
        let mut list: Vec<PeerInfo> = peers.values().cloned().collect();
        list.sort_by(|a, b| a.remote_addr.cmp(&b.remote_addr));
        list
    }

    pub async fn address_info(
        &self,
        address: &str,
    ) -> Result<(
        String,
        SignatureScheme,
        Hash256,
        u64,
        Vec<crate::types::Utxo>,
    )> {
        let (scheme, hash) = decode_address(address)?;
        let chain = self.chain.read().await;
        let utxos = chain.utxos_for_owner(scheme, &hash);
        let balance = chain.balance_for_owner(scheme, &hash);
        Ok((encode_address(scheme, &hash), scheme, hash, balance, utxos))
    }

    pub async fn prune_witnesses(&self, keep_recent_blocks: u64) -> Result<PruneReport> {
        let mut chain = self.chain.write().await;
        let report = chain.prune_witnesses(keep_recent_blocks);
        if report.blocks_pruned > 0 {
            self.store.write_full_chain(&chain.config, &chain.blocks)?;
        }
        Ok(report)
    }

    pub async fn generate_spv_proof(&self, txid: &Hash256) -> Result<SpvProof> {
        let chain = self.chain.read().await;
        chain.generate_spv_proof(txid)
    }
}
