use crate::crypto::{SignatureScheme, decode_address, encode_address};
use crate::error::{PqChainError, Result};
use crate::node::NodeState;
use crate::types::{COIN, Hash256, format_pqc};
use crate::wallet::{build_and_sign_transaction, create_wallet, load_wallet};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tracing::info;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FaucetConfig {
    pub wallet_name: String,
    pub drip_amount_quanta: u64,
    pub fee_quanta: u64,
    pub cooldown_secs: u64,
    pub max_drips_per_ip: usize,
    pub max_daily_quanta: u64,
}

impl Default for FaucetConfig {
    fn default() -> Self {
        Self {
            wallet_name: "faucet".to_string(),
            drip_amount_quanta: 5 * COIN,
            fee_quanta: COIN / 1000,
            cooldown_secs: 3600,
            max_drips_per_ip: 3,
            max_daily_quanta: 500 * COIN,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FaucetDripReceipt {
    pub txid: Hash256,
    pub faucet_address: String,
    pub recipient: String,
    pub amount_quanta: u64,
    pub amount_formatted: String,
    pub fee_quanta: u64,
    pub cooldown_secs: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FaucetStatusView {
    pub enabled: bool,
    pub faucet_address: Option<String>,
    pub balance_quanta: u64,
    pub balance_formatted: String,
    pub mature_balance_quanta: u64,
    pub mature_balance_formatted: String,
    pub current_height: u64,
    pub coinbase_maturity: u64,
    pub unlock_height: Option<u64>,
    pub drip_amount_quanta: u64,
    pub drip_amount_formatted: String,
    pub cooldown_secs: u64,
    pub max_drips_per_ip: usize,
    pub max_daily_quanta: u64,
    pub total_drips: u64,
    pub total_dispensed_quanta: u64,
}

struct FaucetTracker {
    address_last_drip: HashMap<String, Instant>,
    ip_drips: HashMap<String, VecDeque<Instant>>,
    daily_drips: VecDeque<(Instant, u64)>,
    total_drips: u64,
    total_dispensed_quanta: u64,
}

/// Rate-limited post-quantum testnet faucet enforcing per-address cooldowns,
/// per-IP sliding-window quotas, and a 24-hour global drain cap.
pub struct FaucetService {
    pub config: FaucetConfig,
    pub faucet_address: String,
    tracker: Mutex<FaucetTracker>,
}

impl FaucetService {
    /// Load (or auto-create an ML-DSA-65) faucet wallet in `data_dir`.
    pub fn init(data_dir: &Path, config: FaucetConfig) -> Result<Arc<Self>> {
        let wf = match load_wallet(data_dir, &config.wallet_name) {
            Ok(existing) => existing,
            Err(_) => create_wallet(data_dir, &config.wallet_name, SignatureScheme::MlDsa65)?,
        };
        info!(
            wallet = %config.wallet_name,
            address = %wf.address,
            drip_pqc = (config.drip_amount_quanta as f64) / (COIN as f64),
            cooldown_secs = config.cooldown_secs,
            "initialized rate-limited testnet faucet"
        );
        Ok(Arc::new(Self {
            config,
            faucet_address: wf.address,
            tracker: Mutex::new(FaucetTracker {
                address_last_drip: HashMap::new(),
                ip_drips: HashMap::new(),
                daily_drips: VecDeque::new(),
                total_drips: 0,
                total_dispensed_quanta: 0,
            }),
        }))
    }

    pub async fn status(&self, state: &NodeState) -> FaucetStatusView {
        let (
            balance_quanta,
            mature_balance_quanta,
            current_height,
            coinbase_maturity,
            unlock_height,
        ) = {
            let chain = state.chain.read().await;
            let cur_h = chain.height();
            let maturity = chain.config.coinbase_maturity;
            let eval_h = cur_h.saturating_add(1);
            let required = self
                .config
                .drip_amount_quanta
                .saturating_add(self.config.fee_quanta);
            if let Ok((sc, h)) = decode_address(&self.faucet_address) {
                let utxos = chain.utxos_for_owner(sc, &h);
                let total: u64 = utxos.iter().map(|u| u.output.amount).sum();
                let mature: u64 = utxos
                    .iter()
                    .filter(|u| !u.is_coinbase || eval_h.saturating_sub(u.height) >= maturity)
                    .map(|u| u.output.amount)
                    .sum();
                let earliest_unlock = if mature < required {
                    utxos
                        .iter()
                        .filter(|u| u.is_coinbase && eval_h.saturating_sub(u.height) < maturity)
                        .map(|u| u.height.saturating_add(maturity))
                        .min()
                } else {
                    None
                };
                (total, mature, cur_h, maturity, earliest_unlock)
            } else {
                (0, 0, cur_h, maturity, None)
            }
        };
        let t = self.tracker.lock().await;
        FaucetStatusView {
            enabled: true,
            faucet_address: Some(self.faucet_address.clone()),
            balance_quanta,
            balance_formatted: format_pqc(balance_quanta),
            mature_balance_quanta,
            mature_balance_formatted: format_pqc(mature_balance_quanta),
            current_height,
            coinbase_maturity,
            unlock_height,
            drip_amount_quanta: self.config.drip_amount_quanta,
            drip_amount_formatted: format_pqc(self.config.drip_amount_quanta),
            cooldown_secs: self.config.cooldown_secs,
            max_drips_per_ip: self.config.max_drips_per_ip,
            max_daily_quanta: self.config.max_daily_quanta,
            total_drips: t.total_drips,
            total_dispensed_quanta: t.total_dispensed_quanta,
        }
    }

    /// Dispense a fixed testnet drip to `recipient_address`, enforcing per-address, per-IP,
    /// and 24-hour global rate limits before signing and broadcasting the transaction.
    pub async fn drip(
        &self,
        state: &Arc<NodeState>,
        recipient_address: &str,
        client_ip: &str,
    ) -> Result<FaucetDripReceipt> {
        let (dest_scheme, dest_hash) = decode_address(recipient_address)?;
        let canonical_recipient = encode_address(dest_scheme, &dest_hash);
        if canonical_recipient == self.faucet_address {
            return Err(PqChainError::InvalidAddress(
                "cannot request a faucet drip to the faucet's own address".to_string(),
            ));
        }

        // Hold the tracker mutex across rate-limit check, UTXO selection, and mempool submission
        // so concurrent faucet requests never double-spend the same faucet UTXO.
        let mut tracker = self.tracker.lock().await;
        let now = Instant::now();
        let cooldown = Duration::from_secs(self.config.cooldown_secs.max(1));
        let day_window = Duration::from_secs(86_400);

        // 1. Per-address cooldown check.
        if let Some(&last) = tracker.address_last_drip.get(&canonical_recipient) {
            let elapsed = now.duration_since(last);
            if elapsed < cooldown {
                let remaining = (cooldown - elapsed).as_secs().max(1);
                return Err(PqChainError::RateLimited(format!(
                    "faucet cooldown active for {canonical_recipient}; retry in {remaining}s"
                )));
            }
        }

        // 2. Per-IP sliding-window quota check.
        let ip_key = client_ip.trim().to_string();
        if !ip_key.is_empty() {
            let entry = tracker.ip_drips.entry(ip_key.clone()).or_default();
            while let Some(&front) = entry.front() {
                if now.duration_since(front) >= cooldown {
                    entry.pop_front();
                } else {
                    break;
                }
            }
            if entry.len() >= self.config.max_drips_per_ip.max(1) {
                return Err(PqChainError::RateLimited(format!(
                    "faucet IP quota reached ({} drips per {}s window)",
                    self.config.max_drips_per_ip, self.config.cooldown_secs
                )));
            }
        }

        // 3. Global 24-hour budget check.
        while let Some(&(ts, _)) = tracker.daily_drips.front() {
            if now.duration_since(ts) >= day_window {
                tracker.daily_drips.pop_front();
            } else {
                break;
            }
        }
        let dispensed_today: u64 = tracker.daily_drips.iter().map(|(_, amt)| *amt).sum();
        if dispensed_today.saturating_add(self.config.drip_amount_quanta)
            > self.config.max_daily_quanta
        {
            return Err(PqChainError::RateLimited(
                "faucet 24-hour global budget exhausted; try again later".to_string(),
            ));
        }

        // 4. Load faucet keypair and collect spendable (mature, non-mempool) UTXOs.
        let wf = load_wallet(&state.data_dir, &self.config.wallet_name)?;
        let kp = wf.to_keypair()?;
        let pkh = kp.pubkey_hash();
        let scheme = kp.scheme;
        let amount = self.config.drip_amount_quanta;
        let fee = self.config.fee_quanta;
        let required = amount.saturating_add(fee);

        let (utxos, next_unlock_height, cur_height) = {
            let chain = state.chain.read().await;
            let cur_h = chain.height();
            let eval_h = cur_h.saturating_add(1);
            let maturity = chain.config.coinbase_maturity;
            let spent_in_mempool: HashSet<_> = chain
                .mempool
                .values()
                .flat_map(|t| t.inputs.iter().map(|i| i.prev_out.clone()))
                .collect();
            let all_unspent: Vec<_> = chain
                .utxos_for_owner(scheme, &pkh)
                .into_iter()
                .filter(|u| !spent_in_mempool.contains(&u.out_point))
                .collect();
            let mature: Vec<_> = all_unspent
                .iter()
                .filter(|u| !u.is_coinbase || eval_h.saturating_sub(u.height) >= maturity)
                .cloned()
                .collect();
            let earliest_unlock = all_unspent
                .iter()
                .filter(|u| u.is_coinbase && eval_h.saturating_sub(u.height) < maturity)
                .map(|u| u.height.saturating_add(maturity))
                .min();
            (mature, earliest_unlock, cur_h)
        };

        let mature_available: u64 = utxos.iter().map(|u| u.output.amount).sum();
        if mature_available < required
            && let Some(unlock_h) = next_unlock_height
        {
            return Err(PqChainError::Wallet(format!(
                "faucet funds are not yet mature; coinbase rewards unlock at block #{unlock_h} (current height #{cur_height})"
            )));
        }

        let to_addr = canonical_recipient.clone();
        let tx = tokio::task::spawn_blocking(move || {
            build_and_sign_transaction(&kp, &utxos, &to_addr, amount, fee)
        })
        .await
        .map_err(|e| PqChainError::Crypto(format!("faucet signing task failed: {e}")))??;

        let (txid, _) = state.submit_transaction(tx, None).await?;

        // 5. Commit rate-limit records only after transaction is accepted into mempool.
        tracker
            .address_last_drip
            .insert(canonical_recipient.clone(), now);
        if !ip_key.is_empty() {
            tracker.ip_drips.entry(ip_key).or_default().push_back(now);
        }
        tracker.daily_drips.push_back((now, amount));
        tracker.total_drips += 1;
        tracker.total_dispensed_quanta = tracker.total_dispensed_quanta.saturating_add(amount);

        info!(
            %txid,
            recipient = %canonical_recipient,
            amount_pqc = (amount as f64) / (COIN as f64),
            "dispensed testnet faucet drip"
        );

        Ok(FaucetDripReceipt {
            txid,
            faucet_address: self.faucet_address.clone(),
            recipient: canonical_recipient,
            amount_quanta: amount,
            amount_formatted: format_pqc(amount),
            fee_quanta: fee,
            cooldown_secs: self.config.cooldown_secs,
        })
    }
}
