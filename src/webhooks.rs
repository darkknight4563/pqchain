use crate::crypto::encode_address;
use crate::error::{PqChainError, Result};
use crate::storage::ChainStore;
use crate::types::{Block, Hash256, Transaction, TxOutput};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

const MAX_DELIVERY_LOG: usize = 200;

/// Returns true if `ip` is a loopback, RFC1918 private, link-local, ULA, CGNAT,
/// unspecified, multicast, broadcast, reserved, or IPv4-mapped private address
/// that must be blocked for outbound webhooks unless `--allow-private-webhooks` is set.
pub fn is_forbidden_webhook_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || oct[0] == 0 // 0.0.0.0/8 ("this network")
                || (oct[0] == 100 && (oct[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT
                || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19)) // 198.18.0.0/15 benchmarking
                || oct[0] >= 240 // 240.0.0.0/4 reserved
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_webhook_ip(IpAddr::V4(mapped));
            }
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 Unique Local
                || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
                || (seg[0] & 0xffc0) == 0xfec0 // fec0::/10 Site-Local
                || (seg[0] == 0x2001 && seg[1] == 0x0db8) // 2001:db8::/32 documentation
        }
    }
}

/// Validate a webhook target URL against SSRF rules. Resolves DNS and rejects private,
/// loopback, link-local, and metadata endpoints unless `allow_private` is true.
pub async fn validate_webhook_url(raw_url: &str, allow_private: bool) -> Result<()> {
    let trimmed = raw_url.trim();
    let parsed = reqwest::Url::parse(trimmed).map_err(|e| {
        PqChainError::InvalidAddress(format!("invalid webhook url '{trimmed}': {e}"))
    })?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(PqChainError::InvalidAddress(format!(
                "webhook url scheme '{other}' not allowed (must be http or https)"
            )));
        }
    }
    let host_str = parsed
        .host_str()
        .ok_or_else(|| PqChainError::InvalidAddress("webhook url is missing a host".to_string()))?;
    let port = parsed.port_or_known_default().ok_or_else(|| {
        PqChainError::InvalidAddress("webhook url is missing a valid port".to_string())
    })?;

    if allow_private {
        return Ok(());
    }

    // Check literal IPv4 / IPv6 host directly first (strip brackets for IPv6 literals).
    let stripped = host_str.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = stripped.parse::<IpAddr>() {
        if is_forbidden_webhook_ip(ip) {
            return Err(PqChainError::InvalidAddress(format!(
                "webhook target IP {ip} is blocked by SSRF protection (pass --allow-private-webhooks for local testing)"
            )));
        }
        return Ok(());
    }

    let lower = host_str.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
    {
        return Err(PqChainError::InvalidAddress(format!(
            "webhook host '{host_str}' is blocked by SSRF protection (pass --allow-private-webhooks for local testing)"
        )));
    }

    // Resolve DNS and verify EVERY returned address is publicly routable.
    let addrs = tokio::net::lookup_host((host_str, port))
        .await
        .map_err(|e| {
            PqChainError::InvalidAddress(format!(
                "failed to resolve webhook host '{host_str}': {e}"
            ))
        })?;

    let mut count = 0usize;
    for addr in addrs {
        count += 1;
        if is_forbidden_webhook_ip(addr.ip()) {
            return Err(PqChainError::InvalidAddress(format!(
                "webhook host '{host_str}' resolved to private/loopback/link-local IP {} (blocked by SSRF protection)",
                addr.ip()
            )));
        }
    }
    if count == 0 {
        return Err(PqChainError::InvalidAddress(format!(
            "webhook host '{host_str}' resolved to no IP addresses"
        )));
    }

    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WebhookSubscription {
    pub id: String,
    pub url: String,
    pub secret: String,
    /// Watched `pq1...` addresses, or empty / `["*"]` to receive all transactions.
    #[serde(default)]
    pub addresses: Vec<String>,
    /// Subscribed event names: "tx.mempool", "tx.confirmed", "tx.finalized", "chain.reorg".
    #[serde(default = "default_events")]
    pub events: Vec<String>,
    /// Confirmation depth at which `tx.finalized` fires (e.g. 6 for exchange credit).
    #[serde(default = "default_min_confirmations")]
    pub min_confirmations: u64,
    pub created_at_utc: String,
}

fn default_events() -> Vec<String> {
    vec![
        "tx.mempool".to_string(),
        "tx.confirmed".to_string(),
        "tx.finalized".to_string(),
        "chain.reorg".to_string(),
    ]
}

fn default_min_confirmations() -> u64 {
    6
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WebhookPublicView {
    pub id: String,
    pub url: String,
    pub addresses: Vec<String>,
    pub events: Vec<String>,
    pub min_confirmations: u64,
    pub created_at_utc: String,
}

impl WebhookSubscription {
    pub fn public_view(&self) -> WebhookPublicView {
        WebhookPublicView {
            id: self.id.clone(),
            url: self.url.clone(),
            addresses: self.addresses.clone(),
            events: self.events.clone(),
            min_confirmations: self.min_confirmations,
            created_at_utc: self.created_at_utc.clone(),
        }
    }

    pub fn wants_event(&self, event: &str) -> bool {
        self.events.is_empty() || self.events.iter().any(|e| e == "*" || e == event)
    }

    pub fn matches_addresses(&self, involved: &HashSet<String>) -> bool {
        if self.addresses.is_empty() || self.addresses.iter().any(|a| a == "*") {
            return true;
        }
        self.addresses.iter().any(|a| involved.contains(a))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WebhookDeliveryRecord {
    pub delivery_id: String,
    pub subscription_id: String,
    pub event: String,
    pub url: String,
    pub attempts: u32,
    pub status_code: Option<u16>,
    pub success: bool,
    pub error: Option<String>,
    pub timestamp_utc: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WebhookEventPayload {
    pub delivery_id: String,
    pub event: String,
    pub network: String,
    pub timestamp_unix: u64,
    pub data: serde_json::Value,
}

/// Compute RFC 2104 HMAC-SHA3-256 over `"{timestamp}.{body}"` using `secret`.
/// Block size for SHA3-256 (Keccak-f[1600], rate r = 1088 bits) is 136 bytes.
pub fn compute_hmac_sha3_256(secret: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 136;
    let mut key_block = [0u8; BLOCK_SIZE];
    if secret.len() > BLOCK_SIZE {
        let hashed = Sha3_256::digest(secret);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha3_256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha3_256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

pub fn sign_webhook_payload(secret: &str, timestamp_unix: u64, raw_body: &[u8]) -> String {
    let mut msg = Vec::with_capacity(24 + raw_body.len());
    msg.extend_from_slice(timestamp_unix.to_string().as_bytes());
    msg.push(b'.');
    msg.extend_from_slice(raw_body);
    let mac = compute_hmac_sha3_256(secret.as_bytes(), &msg);
    format!("sha3-256={}", hex::encode(mac))
}

pub struct WebhookManager {
    path: PathBuf,
    finality_path: PathBuf,
    allow_private_webhooks: bool,
    subscriptions: RwLock<Vec<WebhookSubscription>>,
    /// Persisted map of `"{sub_id}:{txid}" -> finalized_block_hash_hex` to guarantee zero missed
    /// or duplicated `tx.finalized` webhook deliveries across restarts and chain reorgs.
    finalized_state: RwLock<HashMap<String, String>>,
    deliveries: RwLock<VecDeque<WebhookDeliveryRecord>>,
    client: reqwest::Client,
}

impl WebhookManager {
    pub fn load_or_create(data_dir: &Path) -> Result<Arc<Self>> {
        Self::load_or_create_with_policy(data_dir, false)
    }

    pub fn load_or_create_with_policy(
        data_dir: &Path,
        allow_private_webhooks: bool,
    ) -> Result<Arc<Self>> {
        let path = data_dir.join("webhooks.json");
        let finality_path = data_dir.join("webhook_finality.json");
        let subs = if path.exists() {
            let raw = fs::read_to_string(&path)?;
            serde_json::from_str::<Vec<WebhookSubscription>>(&raw).unwrap_or_default()
        } else {
            Vec::new()
        };
        let finalized_state = if finality_path.exists() {
            let raw = fs::read_to_string(&finality_path)?;
            serde_json::from_str::<HashMap<String, String>>(&raw).unwrap_or_default()
        } else {
            HashMap::new()
        };
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            // Block HTTP redirects to prevent SSRF redirect bypasses to private/metadata IPs.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| PqChainError::Network(e.to_string()))?;

        Ok(Arc::new(Self {
            path,
            finality_path,
            allow_private_webhooks,
            subscriptions: RwLock::new(subs),
            finalized_state: RwLock::new(finalized_state),
            deliveries: RwLock::new(VecDeque::with_capacity(MAX_DELIVERY_LOG)),
            client,
        }))
    }

    async fn persist_finality(&self) {
        let map = self.finalized_state.read().await;
        if let Some(parent) = self.finality_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let tmp = self.finality_path.with_extension("json.tmp");
        if let Ok(json) = serde_json::to_string_pretty(&*map)
            && fs::write(&tmp, json).is_ok()
        {
            let _ = fs::rename(&tmp, &self.finality_path);
        }
    }

    /// Returns true if `(sub_id, txid)` has not yet been finalized at `block_hash`, and records it.
    async fn claim_finalized_delivery(
        &self,
        sub_id: &str,
        txid: &Hash256,
        block_hash: &Hash256,
    ) -> bool {
        let key = format!("{sub_id}:{}", txid.to_hex());
        let val = block_hash.to_hex();
        let should_emit = {
            let mut state = self.finalized_state.write().await;
            match state.get(&key) {
                Some(existing) if existing == &val => false,
                _ => {
                    state.insert(key, val);
                    true
                }
            }
        };
        if should_emit {
            self.persist_finality().await;
        }
        should_emit
    }

    async fn persist(&self) -> Result<()> {
        let subs = self.subscriptions.read().await;
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        fs::write(&tmp, serde_json::to_string_pretty(&*subs)?)?;
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    pub async fn register(
        &self,
        url: String,
        secret: String,
        addresses: Vec<String>,
        events: Option<Vec<String>>,
        min_confirmations: Option<u64>,
    ) -> Result<WebhookPublicView> {
        let trimmed_url = url.trim().to_string();
        validate_webhook_url(&trimmed_url, self.allow_private_webhooks).await?;
        if secret.trim().len() < 8 {
            return Err(PqChainError::Crypto(
                "webhook secret must be at least 8 characters".to_string(),
            ));
        }
        for addr in &addresses {
            if addr != "*" {
                crate::crypto::decode_address(addr)?;
            }
        }

        let now = chrono::Utc::now();
        let id = format!(
            "wh_{}",
            &Hash256(
                *blake3::hash(
                    format!("{trimmed_url}-{}", now.timestamp_nanos_opt().unwrap_or(0)).as_bytes()
                )
                .as_bytes()
            )
            .to_hex()[..12]
        );

        let sub = WebhookSubscription {
            id,
            url: trimmed_url,
            secret,
            addresses,
            events: events.unwrap_or_else(default_events),
            min_confirmations: min_confirmations
                .unwrap_or_else(default_min_confirmations)
                .max(1),
            created_at_utc: now.to_rfc3339(),
        };
        let view = sub.public_view();
        self.subscriptions.write().await.push(sub);
        self.persist().await?;
        info!(id = %view.id, url = %view.url, "registered exchange webhook subscription");
        Ok(view)
    }

    pub async fn list(&self) -> Vec<WebhookPublicView> {
        self.subscriptions
            .read()
            .await
            .iter()
            .map(WebhookSubscription::public_view)
            .collect()
    }

    pub async fn delete(&self, id: &str) -> Result<bool> {
        let removed = {
            let mut subs = self.subscriptions.write().await;
            let before = subs.len();
            subs.retain(|s| s.id != id);
            subs.len() != before
        };
        if removed {
            self.persist().await?;
        }
        Ok(removed)
    }

    pub async fn recent_deliveries(&self) -> Vec<WebhookDeliveryRecord> {
        self.deliveries.read().await.iter().cloned().collect()
    }

    pub async fn send_test(
        self: &Arc<Self>,
        id: &str,
        network: &str,
    ) -> Result<WebhookDeliveryRecord> {
        let sub = self
            .subscriptions
            .read()
            .await
            .iter()
            .find(|s| s.id == id)
            .cloned()
            .ok_or_else(|| PqChainError::UtxoNotFound(format!("webhook '{id}' not found")))?;

        let data = serde_json::json!({
            "message": "PQChain exchange webhook verification ping",
            "subscription_id": sub.id,
        });
        Ok(self.deliver_one(&sub, "webhook.test", network, data).await)
    }

    /// Dispatch a `tx.mempool` notification for a newly accepted mempool transaction.
    pub fn notify_mempool_tx(
        self: &Arc<Self>,
        network: String,
        tx: Transaction,
        spent_outputs: Vec<(String, u64)>,
    ) {
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            let subs = mgr.subscriptions.read().await.clone();
            if subs.is_empty() {
                return;
            }
            let (involved, data) = build_tx_event_data(&tx, None, 0, &spent_outputs);
            for sub in subs {
                if sub.wants_event("tx.mempool") && sub.matches_addresses(&involved) {
                    let _ = mgr
                        .deliver_one(&sub, "tx.mempool", &network, data.clone())
                        .await;
                }
            }
        });
    }

    /// Dispatch `tx.confirmed` for transactions in `new_block`, and deduplicated, persisted
    /// `tx.finalized` for any canonical block that has reached a subscriber's `min_confirmations` depth.
    /// Uses O(log N) `ChainStore` lookups instead of scanning full blocks in memory.
    pub fn notify_new_block(
        self: &Arc<Self>,
        network: String,
        new_block: Block,
        store: Arc<ChainStore>,
    ) {
        if let Ok(subs) = self.subscriptions.try_read()
            && subs.is_empty()
        {
            return;
        }
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            let subs = mgr.subscriptions.read().await.clone();
            if subs.is_empty() {
                return;
            }
            let tip_height = new_block.header.height;
            let new_block_hash = new_block.hash();

            // 1. Emit `tx.confirmed` (1 confirmation) for transactions inside `new_block`.
            for tx in &new_block.transactions {
                let spent = resolve_spent_outputs_indexed(tx, &store);
                let (involved, data) =
                    build_tx_event_data(tx, Some((tip_height, new_block_hash)), 1, &spent);
                for sub in &subs {
                    if sub.wants_event("tx.confirmed") && sub.matches_addresses(&involved) {
                        let _ = mgr
                            .deliver_one(sub, "tx.confirmed", &network, data.clone())
                            .await;
                    }
                    if sub.min_confirmations == 1
                        && sub.wants_event("tx.finalized")
                        && sub.matches_addresses(&involved)
                        && mgr
                            .claim_finalized_delivery(&sub.id, &tx.txid(), &new_block_hash)
                            .await
                    {
                        let _ = mgr
                            .deliver_one(sub, "tx.finalized", &network, data.clone())
                            .await;
                    }
                }
            }

            // 2. Emit deduplicated `tx.finalized` for blocks that just hit `min_confirmations` (> 1).
            for sub in &subs {
                if sub.min_confirmations <= 1 || !sub.wants_event("tx.finalized") {
                    continue;
                }
                let target_offset = sub.min_confirmations - 1;
                if tip_height <= target_offset {
                    continue;
                }
                let finalized_height = tip_height - target_offset;
                let Ok(Some(finalized_block)) = store.get_block_by_height(finalized_height) else {
                    continue;
                };
                let finalized_hash = finalized_block.hash();
                for tx in &finalized_block.transactions {
                    let spent = resolve_spent_outputs_indexed(tx, &store);
                    let (involved, data) = build_tx_event_data(
                        tx,
                        Some((finalized_height, finalized_hash)),
                        sub.min_confirmations,
                        &spent,
                    );
                    if sub.matches_addresses(&involved)
                        && mgr
                            .claim_finalized_delivery(&sub.id, &tx.txid(), &finalized_hash)
                            .await
                    {
                        let _ = mgr.deliver_one(sub, "tx.finalized", &network, data).await;
                    }
                }
            }
        });
    }

    /// Dispatch `chain.reorg`, re-confirmations for every newly adopted block above
    /// `common_ancestor_height`, and persisted, deduplicated `tx.finalized` sweeps so
    /// reorgs never miss or duplicate finality events.
    #[allow(clippy::too_many_arguments)]
    pub fn notify_reorg_and_sync(
        self: &Arc<Self>,
        network: String,
        old_height: u64,
        old_tip: Hash256,
        common_ancestor_height: u64,
        new_height: u64,
        new_tip: Hash256,
        store: Arc<ChainStore>,
    ) {
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            let subs = mgr.subscriptions.read().await.clone();
            if subs.is_empty() {
                return;
            }
            if old_height > 0 {
                let data = serde_json::json!({
                    "old_height": old_height,
                    "old_tip_hash": old_tip.to_hex(),
                    "common_ancestor_height": common_ancestor_height,
                    "new_height": new_height,
                    "new_tip_hash": new_tip.to_hex(),
                    "action_recommended": "Re-verify unfinalized deposits via /rosetta/block and /rosetta/account/balance"
                });
                for sub in &subs {
                    if sub.wants_event("chain.reorg") {
                        let _ = mgr
                            .deliver_one(sub, "chain.reorg", &network, data.clone())
                            .await;
                    }
                }
            }

            // Emit `tx.confirmed` for every newly adopted canonical block above `common_ancestor_height`.
            for h in (common_ancestor_height.saturating_add(1))..=new_height {
                let Ok(Some(blk)) = store.get_block_by_height(h) else {
                    continue;
                };
                let blk_hash = blk.hash();
                let confs = new_height.saturating_sub(h).saturating_add(1);
                for tx in &blk.transactions {
                    let spent = resolve_spent_outputs_indexed(tx, &store);
                    let (involved, data) =
                        build_tx_event_data(tx, Some((h, blk_hash)), confs, &spent);
                    for sub in &subs {
                        if sub.wants_event("tx.confirmed") && sub.matches_addresses(&involved) {
                            let _ = mgr
                                .deliver_one(sub, "tx.confirmed", &network, data.clone())
                                .await;
                        }
                    }
                }
            }

            // Sweep all canonical blocks that have now reached each subscriber's `min_confirmations`,
            // emitting `tx.finalized` strictly once per `(subscription_id, txid, canonical_block_hash)`.
            for sub in &subs {
                if !sub.wants_event("tx.finalized") {
                    continue;
                }
                let offset = sub.min_confirmations.saturating_sub(1);
                if new_height <= offset {
                    continue;
                }
                let max_finalized_h = new_height - offset;
                for h in 1..=max_finalized_h {
                    let Ok(Some(blk)) = store.get_block_by_height(h) else {
                        continue;
                    };
                    let blk_hash = blk.hash();
                    let confs = new_height.saturating_sub(h).saturating_add(1);
                    for tx in &blk.transactions {
                        let spent = resolve_spent_outputs_indexed(tx, &store);
                        let (involved, data) =
                            build_tx_event_data(tx, Some((h, blk_hash)), confs, &spent);
                        if sub.matches_addresses(&involved)
                            && mgr
                                .claim_finalized_delivery(&sub.id, &tx.txid(), &blk_hash)
                                .await
                        {
                            let _ = mgr.deliver_one(sub, "tx.finalized", &network, data).await;
                        }
                    }
                }
            }
        });
    }

    async fn deliver_one(
        &self,
        sub: &WebhookSubscription,
        event: &str,
        network: &str,
        data: serde_json::Value,
    ) -> WebhookDeliveryRecord {
        let ts = crate::chain::unix_timestamp_secs();
        let delivery_id = format!(
            "dlv_{}",
            &Hash256(
                *blake3::hash(format!("{}-{event}-{ts}-{}", sub.id, data).as_bytes()).as_bytes()
            )
            .to_hex()[..16]
        );
        let payload = WebhookEventPayload {
            delivery_id: delivery_id.clone(),
            event: event.to_string(),
            network: network.to_string(),
            timestamp_unix: ts,
            data,
        };
        let body = serde_json::to_vec(&payload).unwrap_or_default();
        let sig_header = sign_webhook_payload(&sub.secret, ts, &body);

        let mut last_status = None;
        let mut last_err = None;
        let mut success = false;
        let mut attempts = 0u32;

        // Re-validate DNS/IP at delivery time to defend against DNS rebinding SSRF attacks.
        if let Err(e) = validate_webhook_url(&sub.url, self.allow_private_webhooks).await {
            last_err = Some(e.to_string());
        } else {
            for attempt in 1..=3 {
                attempts = attempt;
                match self
                    .client
                    .post(&sub.url)
                    .header("Content-Type", "application/json")
                    .header("X-PQChain-Event", event)
                    .header("X-PQChain-Delivery-Id", &delivery_id)
                    .header("X-PQChain-Timestamp", ts.to_string())
                    .header("X-PQChain-Signature", &sig_header)
                    .body(body.clone())
                    .send()
                    .await
                {
                    Ok(resp) => {
                        let code = resp.status().as_u16();
                        last_status = Some(code);
                        if resp.status().is_success() {
                            success = true;
                            last_err = None;
                            break;
                        } else {
                            last_err = Some(format!("HTTP {code}"));
                        }
                    }
                    Err(e) => {
                        last_err = Some(e.to_string());
                    }
                }
                if attempt < 3 {
                    tokio::time::sleep(std::time::Duration::from_millis(150 * (1u64 << attempt)))
                        .await;
                }
            }
        }

        if success {
            debug!(url = %sub.url, event, delivery_id, "delivered exchange webhook");
        } else {
            warn!(url = %sub.url, event, error = ?last_err, "exchange webhook delivery failed after retries");
        }

        let record = WebhookDeliveryRecord {
            delivery_id,
            subscription_id: sub.id.clone(),
            event: event.to_string(),
            url: sub.url.clone(),
            attempts,
            status_code: last_status,
            success,
            error: last_err,
            timestamp_utc: chrono::Utc::now().to_rfc3339(),
        };

        let mut log = self.deliveries.write().await;
        if log.len() >= MAX_DELIVERY_LOG {
            log.pop_front();
        }
        log.push_back(record.clone());
        record
    }
}

fn resolve_spent_outputs_indexed(tx: &Transaction, store: &ChainStore) -> Vec<(String, u64)> {
    let mut out = Vec::with_capacity(tx.inputs.len());
    for inp in &tx.inputs {
        if let Ok(Some(prev_out)) = store.get_output(&inp.prev_out) {
            out.push((
                encode_address(prev_out.scheme, &prev_out.recipient_hash),
                prev_out.amount,
            ));
        }
    }
    out
}

fn build_tx_event_data(
    tx: &Transaction,
    block_info: Option<(u64, Hash256)>,
    confirmations: u64,
    spent_outputs: &[(String, u64)],
) -> (HashSet<String>, serde_json::Value) {
    let mut involved = HashSet::new();
    let mut debits = Vec::new();
    for (addr, amt) in spent_outputs {
        involved.insert(addr.clone());
        debits.push(serde_json::json!({
            "address": addr,
            "amount_quanta": amt,
        }));
    }

    let mut credits = Vec::new();
    for (vout, out) in tx.outputs.iter().enumerate() {
        let addr = encode_address(out.scheme, &out.recipient_hash);
        involved.insert(addr.clone());
        credits.push(serde_json::json!({
            "vout": vout,
            "address": addr,
            "scheme": out.scheme.slug(),
            "amount_quanta": out.amount,
        }));
    }

    let data = serde_json::json!({
        "txid": tx.txid().to_hex(),
        "wtxid": tx.wtxid().to_hex(),
        "is_coinbase": tx.is_coinbase(),
        "block_height": block_info.map(|(h, _)| h),
        "block_hash": block_info.map(|(_, hash)| hash.to_hex()),
        "confirmations": confirmations,
        "debits": debits,
        "credits": credits,
    });
    (involved, data)
}

pub fn lookup_mempool_spent(
    tx: &Transaction,
    utxos: &std::collections::BTreeMap<crate::types::OutPoint, crate::types::Utxo>,
) -> Vec<(String, u64)> {
    let mut res = Vec::new();
    for inp in &tx.inputs {
        if let Some(u) = utxos.get(&inp.prev_out) {
            res.push((
                encode_address(u.output.scheme, &u.output.recipient_hash),
                u.output.amount,
            ));
        }
    }
    res
}

#[allow(dead_code)]
fn _keep_import(_: &TxOutput) {}
