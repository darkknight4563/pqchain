use crate::crypto::{
    ML_KEM_768_CT_LEN, ML_KEM_768_EK_LEN, SignatureScheme, constant_time_eq, decode_address,
    encode_address, run_crypto_benchmarks,
};
use crate::error::PqChainError;
use crate::mining::{header_prefix_bytes, resolve_mining_threads};
use crate::node::NodeState;
use crate::rosetta::rosetta_router;
use crate::script::{PqScript, sha3_hash_lock};
use crate::spv::{SpvProof, verify_spv_proof};
use crate::types::{Block, COIN, Hash256, PROTOCOL_VERSION, Transaction, format_pqc};
use crate::wallet::{
    build_and_sign_transaction, build_script_spend_transaction, create_wallet, list_wallets,
    load_wallet,
};
use axum::extract::{Path, Query, Request, State};
use axum::http::{Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tower_http::cors::{Any, CorsLayer};
use tracing::info;

const EXPLORER_HTML: &str = include_str!("../web/index.html");
const LAUNCH_SITE_HTML: &str = include_str!("../site/index.html");
const WHITEPAPER_HTML: &str = include_str!("../site/whitepaper.html");
const WALLET_HTML: &str = include_str!("../site/wallet.html");
const WALLET_WASM: &[u8] = include_bytes!("../site/pqchain_wallet.wasm");

struct ApiError(PqChainError);

impl From<PqChainError> for ApiError {
    fn from(e: PqChainError) -> Self {
        Self(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match &self.0 {
            PqChainError::InvalidAddress(_)
            | PqChainError::InvalidTransaction(_)
            | PqChainError::InvalidBlock(_)
            | PqChainError::InsufficientFunds { .. }
            | PqChainError::DoubleSpend(_)
            | PqChainError::Wallet(_)
            | PqChainError::Crypto(_) => StatusCode::BAD_REQUEST,
            PqChainError::UtxoNotFound(_) => StatusCode::NOT_FOUND,
            PqChainError::RateLimited(_) => StatusCode::TOO_MANY_REQUESTS,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        let body = Json(serde_json::json!({ "error": self.0.to_string() }));
        (status, body).into_response()
    }
}

fn unauthorized_response(msg: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer realm=\"pqchain-admin\"")],
        Json(serde_json::json!({ "error": msg })),
    )
        .into_response()
}

fn forbidden_response(msg: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({ "error": msg })),
    )
        .into_response()
}

fn verify_bearer_header(req: &Request, expected_token: &str) -> bool {
    let Some(val) = req.headers().get(header::AUTHORIZATION) else {
        return false;
    };
    let Ok(s) = val.to_str() else {
        return false;
    };
    let Some(provided) = s.strip_prefix("Bearer ") else {
        return false;
    };
    constant_time_eq(provided.as_bytes(), expected_token.as_bytes())
}

/// Middleware protecting mutating/admin routes with `Authorization: Bearer <admin_token>`.
/// Without an admin token (and unless `--enable-dev-wallet` is explicitly set for local dev),
/// mutating routes fail closed with `401 Unauthorized`.
async fn require_admin_auth(
    State(state): State<Arc<NodeState>>,
    req: Request,
    next: Next,
) -> Response {
    match state
        .options
        .admin_token
        .as_deref()
        .filter(|t| !t.is_empty())
    {
        Some(expected) => {
            if !verify_bearer_header(&req, expected) {
                return unauthorized_response(
                    "unauthorized: valid Authorization: Bearer <admin_token> required",
                );
            }
            next.run(req).await
        }
        None => {
            if state.options.enable_dev_wallet {
                next.run(req).await
            } else {
                unauthorized_response(
                    "unauthorized: admin endpoint locked (configure --admin-token / PQCHAIN_ADMIN_TOKEN)",
                )
            }
        }
    }
}

/// Middleware gating server-side hot-wallet and contract-signing routes behind `--enable-dev-wallet`
/// (off by default) AND requiring admin bearer auth whenever an admin token is configured.
async fn require_dev_wallet_and_auth(
    State(state): State<Arc<NodeState>>,
    req: Request,
    next: Next,
) -> Response {
    if let Some(expected) = state
        .options
        .admin_token
        .as_deref()
        .filter(|t| !t.is_empty())
    {
        if !verify_bearer_header(&req, expected) {
            return unauthorized_response(
                "unauthorized: valid Authorization: Bearer <admin_token> required",
            );
        }
        if !state.options.enable_dev_wallet {
            return forbidden_response(
                "server-side hot-wallet routes are disabled (restart with --enable-dev-wallet for local dev)",
            );
        }
        return next.run(req).await;
    }

    if !state.options.enable_dev_wallet {
        return unauthorized_response(
            "unauthorized: hot-wallet endpoint disabled by default (requires --enable-dev-wallet)",
        );
    }

    next.run(req).await
}

pub fn build_router(state: Arc<NodeState>) -> Router {
    // Public read-only, static asset, signed-tx broadcast, and Rosetta routes:
    // CORS is restricted to these public routes only (never applied to admin/wallet routes).
    let public_cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers([header::CONTENT_TYPE]);

    let public_routes = Router::new()
        .route("/", get(serve_explorer))
        .route("/launch", get(serve_launch_site))
        .route("/whitepaper", get(serve_whitepaper))
        .route("/wallet", get(serve_wallet))
        .route("/wallet/pqchain_wallet.wasm", get(serve_wallet_wasm))
        .route("/api/status", get(get_status))
        .route("/api/blocks", get(get_blocks))
        .route("/api/blocks/{id}", get(get_block_detail))
        .route("/api/mempool", get(get_mempool))
        .route("/api/tx", post(post_transaction))
        .route("/api/tx/{txid}", get(get_transaction))
        .route("/api/address/{address}", get(get_address))
        .route("/api/peers", get(get_peers))
        .route("/api/spv/proof/{txid}", get(get_spv_proof))
        .route("/api/spv/verify", post(post_spv_verify))
        .route("/api/webhooks", get(get_webhooks))
        .route("/api/webhooks/deliveries", get(get_webhook_deliveries))
        .route("/api/faucet/status", get(get_faucet_status))
        .route(
            "/api/mining/template",
            get(get_mining_template).post(post_mining_template),
        )
        .route("/api/mining/submit", post(post_submit_block))
        .route("/api/submitblock", post(post_submit_block))
        .route("/api/stratum/stats", get(get_stratum_stats))
        .route("/api/bench", get(get_bench))
        .merge(rosetta_router())
        .layer(public_cors);

    // Admin-protected mutating RPC routes (no wildcard CORS).
    let admin_routes = Router::new()
        .route("/api/mine", post(post_mine))
        .route("/api/prune", post(post_prune))
        .route("/api/peers/connect", post(post_connect_peer))
        .route("/api/webhooks", post(post_webhook))
        .route("/api/webhooks/{id}", delete(delete_webhook))
        .route("/api/webhooks/{id}/test", post(post_test_webhook))
        .route("/api/faucet", post(post_faucet))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            require_admin_auth,
        ));

    // Server-side hot-wallet & contract workbench routes: disabled by default unless `--enable-dev-wallet`.
    let dev_wallet_routes = Router::new()
        .route("/api/wallets", get(get_wallets))
        .route("/api/wallets/new", post(post_new_wallet))
        .route("/api/wallets/send", post(post_wallet_send))
        .route("/api/contracts/multisig", post(post_contract_multisig))
        .route("/api/contracts/timelock", post(post_contract_timelock))
        .route("/api/contracts/htlc", post(post_contract_htlc))
        .route("/api/contracts/spend", post(post_contract_spend))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            require_dev_wallet_and_auth,
        ));

    Router::new()
        .merge(public_routes)
        .merge(admin_routes)
        .merge(dev_wallet_routes)
        .with_state(state)
}

pub async fn start_rpc_server(state: Arc<NodeState>) -> crate::error::Result<()> {
    let addr = state.rpc_listen_addr.clone();
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    info!(addr = %addr, "HTTP RPC & Block Explorer listening at http://{addr}");
    axum::serve(listener, app).await?;
    Ok(())
}

async fn serve_explorer() -> Html<&'static str> {
    Html(EXPLORER_HTML)
}

async fn serve_launch_site() -> Html<&'static str> {
    Html(LAUNCH_SITE_HTML)
}

async fn serve_whitepaper() -> Html<&'static str> {
    Html(WHITEPAPER_HTML)
}

async fn serve_wallet() -> Html<&'static str> {
    Html(WALLET_HTML)
}

async fn serve_wallet_wasm() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "application/wasm")], WALLET_WASM)
}

#[derive(Serialize)]
struct SupportedSchemeInfo {
    slug: &'static str,
    display_name: &'static str,
    family: &'static str,
    version_hex: String,
    pk_bytes: usize,
    sk_bytes: usize,
    sig_bytes: usize,
}

async fn get_status(State(state): State<Arc<NodeState>>) -> impl IntoResponse {
    let (summary, cfg, treasury_balance_quanta) = {
        let chain = state.chain.read().await;
        let bal = chain
            .config
            .treasury
            .as_ref()
            .and_then(|t| crate::crypto::decode_address(&t.address).ok())
            .map(|(sc, h)| chain.balance_for_owner(sc, &h))
            .unwrap_or(0);
        (chain.summary(), chain.config.clone(), bal)
    };
    let peers = state.list_peers().await;
    let auto_mine = state.auto_mine_address.read().await.clone();
    let mining_hashrate_hps = *state.last_hashrate_hps.read().await;
    let mining_threads = resolve_mining_threads(state.options.mining_threads);

    let signature_schemes: Vec<SupportedSchemeInfo> = SignatureScheme::SIGNING_SCHEMES
        .iter()
        .map(|&s| SupportedSchemeInfo {
            slug: s.slug(),
            display_name: s.display_name(),
            family: s.security_family(),
            version_hex: format!("0x{:02x}", s.version_byte()),
            pk_bytes: s.pk_len(),
            sk_bytes: s.sk_len(),
            sig_bytes: s.sig_len(),
        })
        .collect();

    let next_height = summary.height + 1;
    let next_subsidy = cfg.block_subsidy(next_height);
    let treasury_active = cfg.treasury_payout(next_height).is_some();

    Json(serde_json::json!({
        "node_id": state.node_id,
        "identity_public_key_hex": hex::encode(&state.node_identity.keypair.public_key),
        "network": cfg.network_name,
        "p2p_addr": state.p2p_listen_addr,
        "rpc_addr": state.rpc_listen_addr,
        "auto_mine_address": auto_mine,
        "mining_threads": mining_threads,
        "mining_hashrate_hps": mining_hashrate_hps,
        "stratum_enabled": state.stratum.is_some(),
        "peer_count": peers.len(),
        "rpc_security": {
            "admin_auth_configured": state.options.admin_token.as_deref().is_some_and(|t| !t.is_empty()),
            "dev_wallet_enabled": state.options.enable_dev_wallet,
            "private_webhooks_allowed": state.options.allow_private_webhooks,
        },
        "chain": summary,
        "total_supply_formatted": format_pqc(summary.total_supply_quanta),
        "emission": {
            "network_name": cfg.network_name,
            "initial_block_reward_quanta": cfg.initial_block_reward,
            "initial_block_reward_formatted": format_pqc(cfg.initial_block_reward),
            "next_block_subsidy_quanta": next_subsidy,
            "next_block_subsidy_formatted": format_pqc(next_subsidy),
            "halving_interval": cfg.halving_interval,
            "target_block_time_secs": cfg.target_block_time_secs,
            "max_supply_pqc": (cfg.max_supply_quanta() as f64) / (COIN as f64),
            "treasury_active_at_next_block": treasury_active,
            "treasury": cfg.treasury.as_ref().map(|t| serde_json::json!({
                "address": t.address,
                "share_bps": t.share_bps,
                "share_percent": (t.share_bps as f64) / 100.0,
                "sunset_height": t.sunset_height,
                "balance_quanta": treasury_balance_quanta,
                "balance_formatted": format_pqc(treasury_balance_quanta),
            })),
        },
        "crypto_suite": {
            "crypto_agile": true,
            "signature_schemes": signature_schemes,
            "p2p_kem": "ML-KEM-768 (NIST FIPS 203 / Kyber768)",
            "p2p_auth": "ML-DSA-65 (NIST FIPS 204) Transcript Authentication",
            "p2p_aead": "ChaCha20-Poly1305",
            "tx_merkle_hash": "SHA3-256 (NIST FIPS 202)",
            "pow_hash": "BLAKE3-256",
            "address_format": "Versioned Bech32m pq1 (1B scheme + 32B SHA3-256 P2PQPKH)",
            "ml_kem_ek_bytes": ML_KEM_768_EK_LEN,
            "ml_kem_ct_bytes": ML_KEM_768_CT_LEN,
        }
    }))
}

#[derive(Deserialize)]
struct BlocksQuery {
    limit: Option<usize>,
}

#[derive(Serialize)]
struct BlockSummaryView {
    height: u64,
    hash: Hash256,
    prev_hash: Hash256,
    merkle_root: Hash256,
    witness_root: Hash256,
    timestamp: u64,
    difficulty_bits: u32,
    compact_target: String,
    nonce: u64,
    tx_count: usize,
    size_bytes: usize,
    witness_pruned: bool,
    pruned_witness_bytes: usize,
    coinbase_memo: Option<String>,
}

fn summarize_block(b: &Block) -> BlockSummaryView {
    BlockSummaryView {
        height: b.header.height,
        hash: b.hash(),
        prev_hash: b.header.prev_hash,
        merkle_root: b.header.merkle_root,
        witness_root: b.header.witness_root,
        timestamp: b.header.timestamp,
        difficulty_bits: b.header.difficulty_bits(),
        compact_target: format!("0x{:08x}", b.header.compact_target),
        nonce: b.header.nonce,
        tx_count: b.transactions.len(),
        size_bytes: b.raw_byte_size(),
        witness_pruned: b.is_witness_pruned(),
        pruned_witness_bytes: b.pruned_witness_bytes(),
        coinbase_memo: b
            .transactions
            .first()
            .and_then(|tx| tx.coinbase_memo.clone()),
    }
}

#[derive(Serialize)]
struct TxOutputView {
    vout: usize,
    amount_quanta: u64,
    amount_formatted: String,
    scheme: SignatureScheme,
    scheme_slug: &'static str,
    scheme_name: &'static str,
    recipient_address: String,
    recipient_hash: Hash256,
}

#[derive(Serialize)]
struct TxInputView {
    prev_txid: Hash256,
    prev_vout: u32,
    scheme: SignatureScheme,
    scheme_slug: &'static str,
    scheme_name: &'static str,
    security_family: &'static str,
    public_key_bytes: usize,
    signature_bytes: usize,
    witness_pruned: bool,
    pruned_pk_bytes: usize,
    pruned_sig_bytes: usize,
    script_disassembly: Option<Vec<String>>,
}

#[derive(Serialize)]
struct TransactionView {
    txid: Hash256,
    wtxid: Hash256,
    is_coinbase: bool,
    witness_pruned: bool,
    coinbase_height: Option<u64>,
    coinbase_memo: Option<String>,
    size_bytes: usize,
    inputs: Vec<TxInputView>,
    outputs: Vec<TxOutputView>,
}

fn view_tx(tx: &Transaction) -> TransactionView {
    TransactionView {
        txid: tx.txid(),
        wtxid: tx.wtxid(),
        is_coinbase: tx.is_coinbase(),
        witness_pruned: tx.is_witness_pruned(),
        coinbase_height: tx.coinbase_height,
        coinbase_memo: tx.coinbase_memo.clone(),
        size_bytes: tx.raw_byte_size(),
        inputs: tx
            .inputs
            .iter()
            .map(|i| TxInputView {
                prev_txid: i.prev_out.txid,
                prev_vout: i.prev_out.vout,
                scheme: i.scheme,
                scheme_slug: i.scheme.slug(),
                scheme_name: i.scheme.display_name(),
                security_family: i.scheme.security_family(),
                public_key_bytes: i.public_key.len(),
                signature_bytes: i.signature.len(),
                witness_pruned: i.witness_pruned,
                pruned_pk_bytes: i.pruned_pk_bytes,
                pruned_sig_bytes: i.pruned_sig_bytes,
                script_disassembly: i.redeem_script.as_ref().map(|s| s.disassemble()),
            })
            .collect(),
        outputs: tx
            .outputs
            .iter()
            .enumerate()
            .map(|(vout, o)| TxOutputView {
                vout,
                amount_quanta: o.amount,
                amount_formatted: format_pqc(o.amount),
                scheme: o.scheme,
                scheme_slug: o.scheme.slug(),
                scheme_name: o.scheme.display_name(),
                recipient_address: encode_address(o.scheme, &o.recipient_hash),
                recipient_hash: o.recipient_hash,
            })
            .collect(),
    }
}

async fn get_blocks(
    State(state): State<Arc<NodeState>>,
    Query(q): Query<BlocksQuery>,
) -> impl IntoResponse {
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let chain = state.chain.read().await;
    let blocks: Vec<BlockSummaryView> = chain
        .blocks
        .iter()
        .rev()
        .take(limit)
        .map(summarize_block)
        .collect();
    Json(blocks)
}

async fn get_block_detail(
    State(state): State<Arc<NodeState>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let chain = state.chain.read().await;
    let block = if let Ok(height) = id.parse::<u64>() {
        chain.block_by_height(height)
    } else if let Ok(hash) = Hash256::from_hex(&id) {
        chain.block_by_hash(&hash)
    } else {
        None
    }
    .ok_or_else(|| PqChainError::UtxoNotFound(format!("block '{id}' not found")))?;

    let summary = summarize_block(block);
    let txs: Vec<TransactionView> = block.transactions.iter().map(view_tx).collect();
    Ok(Json(serde_json::json!({
        "summary": summary,
        "transactions": txs,
    })))
}

async fn get_mempool(State(state): State<Arc<NodeState>>) -> impl IntoResponse {
    let chain = state.chain.read().await;
    let txs: Vec<TransactionView> = chain.mempool.values().map(view_tx).collect();
    Json(txs)
}

async fn post_transaction(
    State(state): State<Arc<NodeState>>,
    Json(tx): Json<Transaction>,
) -> Result<impl IntoResponse, ApiError> {
    let (txid, added) = state.submit_transaction(tx, None).await?;
    Ok(Json(serde_json::json!({
        "txid": txid,
        "accepted": added,
        "status": if added { "queued_in_mempool" } else { "already_known" }
    })))
}

async fn get_transaction(
    State(state): State<Arc<NodeState>>,
    Path(txid_str): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let txid = Hash256::from_hex(&txid_str)
        .map_err(|e| PqChainError::InvalidTransaction(format!("invalid txid: {e}")))?;
    let chain = state.chain.read().await;
    let (block_height, tx) = chain
        .find_transaction(&txid)
        .ok_or_else(|| PqChainError::UtxoNotFound(format!("transaction {txid} not found")))?;
    Ok(Json(serde_json::json!({
        "confirmed": block_height.is_some(),
        "block_height": block_height,
        "transaction": view_tx(&tx),
    })))
}

async fn get_address(
    State(state): State<Arc<NodeState>>,
    Path(address): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let (normalized, scheme, pubkey_hash, balance_quanta, utxos) =
        state.address_info(&address).await?;
    Ok(Json(serde_json::json!({
        "address": normalized,
        "scheme": scheme,
        "scheme_slug": scheme.slug(),
        "algorithm": scheme.display_name(),
        "security_family": scheme.security_family(),
        "pubkey_hash": pubkey_hash,
        "balance_quanta": balance_quanta,
        "balance_formatted": format_pqc(balance_quanta),
        "utxo_count": utxos.len(),
        "utxos": utxos,
    })))
}

#[derive(Deserialize)]
struct MineRequest {
    address: String,
    blocks: Option<usize>,
    memo: Option<String>,
}

async fn post_mine(
    State(state): State<Arc<NodeState>>,
    Json(req): Json<MineRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let count = req.blocks.unwrap_or(1).clamp(1, 20);
    let mut mined = Vec::with_capacity(count);
    for _ in 0..count {
        let block = state.mine_one_block(&req.address, req.memo.clone()).await?;
        mined.push(summarize_block(&block));
    }
    Ok(Json(serde_json::json!({
        "mined_count": mined.len(),
        "blocks": mined,
    })))
}

async fn get_peers(State(state): State<Arc<NodeState>>) -> impl IntoResponse {
    Json(state.list_peers().await)
}

#[derive(Deserialize)]
struct ConnectPeerRequest {
    addr: String,
}

async fn post_connect_peer(
    State(state): State<Arc<NodeState>>,
    Json(req): Json<ConnectPeerRequest>,
) -> Result<impl IntoResponse, ApiError> {
    state.connect_peer(req.addr.clone()).await?;
    Ok(Json(serde_json::json!({
        "status": "connecting",
        "addr": req.addr,
    })))
}

async fn get_wallets(State(state): State<Arc<NodeState>>) -> Result<impl IntoResponse, ApiError> {
    let summaries = list_wallets(&state.data_dir)?;
    let chain = state.chain.read().await;
    let mut enriched = Vec::with_capacity(summaries.len());
    for w in summaries {
        let hash = Hash256::from_hex(&w.pubkey_hash).unwrap_or(Hash256::ZERO);
        let bal = chain.balance_for_owner(w.scheme, &hash);
        let utxo_count = chain.utxos_for_owner(w.scheme, &hash).len();
        enriched.push(serde_json::json!({
            "name": w.name,
            "scheme": w.scheme,
            "scheme_slug": w.scheme_slug,
            "algorithm": w.algorithm,
            "security_family": w.security_family,
            "address": w.address,
            "pubkey_hash": w.pubkey_hash,
            "public_key_bytes": w.public_key_bytes,
            "signature_bytes": w.signature_bytes,
            "balance_quanta": bal,
            "balance_formatted": format_pqc(bal),
            "utxo_count": utxo_count,
            "created_at_utc": w.created_at_utc,
        }));
    }
    Ok(Json(enriched))
}

#[derive(Deserialize)]
struct NewWalletRequest {
    name: String,
    scheme: Option<String>,
}

async fn post_new_wallet(
    State(state): State<Arc<NodeState>>,
    Json(req): Json<NewWalletRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let scheme = match req.scheme {
        Some(ref s) if !s.trim().is_empty() => SignatureScheme::parse_str(s)?,
        _ => SignatureScheme::MlDsa65,
    };
    let wf = create_wallet(&state.data_dir, &req.name, scheme)?;
    Ok(Json(wf.summary()))
}

#[derive(Deserialize)]
struct WalletSendRequest {
    from_wallet: String,
    to_address: String,
    amount_pqc: f64,
    fee_pqc: Option<f64>,
}

async fn post_wallet_send(
    State(state): State<Arc<NodeState>>,
    Json(req): Json<WalletSendRequest>,
) -> Result<impl IntoResponse, ApiError> {
    if !req.amount_pqc.is_finite() || req.amount_pqc <= 0.0 {
        return Err(ApiError(PqChainError::InvalidTransaction(
            "amount_pqc must be positive".to_string(),
        )));
    }
    let fee_pqc = req.fee_pqc.unwrap_or(0.001);
    if !fee_pqc.is_finite() || fee_pqc < 0.0 {
        return Err(ApiError(PqChainError::InvalidTransaction(
            "fee_pqc must be non-negative".to_string(),
        )));
    }
    let amount_quanta = (req.amount_pqc * COIN as f64).round() as u64;
    let fee_quanta = (fee_pqc * COIN as f64).round() as u64;

    let wf = load_wallet(&state.data_dir, &req.from_wallet)?;
    let kp = wf.to_keypair()?;
    let pkh = kp.pubkey_hash();
    let scheme = kp.scheme;

    let utxos = {
        let chain = state.chain.read().await;
        let spent_in_mempool: std::collections::HashSet<_> = chain
            .mempool
            .values()
            .flat_map(|t| t.inputs.iter().map(|i| i.prev_out.clone()))
            .collect();
        chain
            .utxos_for_owner(scheme, &pkh)
            .into_iter()
            .filter(|u| !spent_in_mempool.contains(&u.out_point))
            .collect::<Vec<_>>()
    };

    let to_addr = req.to_address.clone();
    // Run signing on a blocking thread so SLH-DSA-128s hashing never stalls Tokio workers.
    let tx = tokio::task::spawn_blocking(move || {
        build_and_sign_transaction(&kp, &utxos, &to_addr, amount_quanta, fee_quanta)
    })
    .await
    .map_err(|e| PqChainError::Crypto(format!("signing worker failed: {e}")))??;

    let raw_size = tx.raw_byte_size();
    let (txid, added) = state.submit_transaction(tx, None).await?;
    Ok(Json(serde_json::json!({
        "txid": txid,
        "accepted": added,
        "size_bytes": raw_size,
        "signature_scheme": scheme.display_name(),
        "scheme_slug": scheme.slug(),
    })))
}

async fn get_spv_proof(
    State(state): State<Arc<NodeState>>,
    Path(txid_str): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let txid = Hash256::from_hex(&txid_str)
        .map_err(|e| PqChainError::InvalidTransaction(format!("invalid txid: {e}")))?;
    let proof = state.generate_spv_proof(&txid).await?;
    Ok(Json(proof))
}

async fn post_spv_verify(Json(proof): Json<SpvProof>) -> Result<impl IntoResponse, ApiError> {
    let result = verify_spv_proof(&proof)?;
    Ok(Json(result))
}

#[derive(Deserialize)]
struct PruneRequest {
    keep_recent_blocks: Option<u64>,
}

async fn post_prune(
    State(state): State<Arc<NodeState>>,
    Json(req): Json<PruneRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let keep = req.keep_recent_blocks.unwrap_or(2);
    let report = state.prune_witnesses(keep).await?;
    Ok(Json(report))
}

#[derive(Deserialize)]
struct MultisigContractRequest {
    threshold: u8,
    wallets: Vec<String>,
}

async fn post_contract_multisig(
    State(state): State<Arc<NodeState>>,
    Json(req): Json<MultisigContractRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let mut keys = Vec::with_capacity(req.wallets.len());
    for name in &req.wallets {
        let wf = load_wallet(&state.data_dir, name)?;
        keys.push((wf.scheme, wf.public_key_bytes()?));
    }
    let script = PqScript::multisig(req.threshold, keys)?;
    Ok(Json(serde_json::json!({
        "kind": "multisig",
        "address": script.address(),
        "script_hash": script.script_hash(),
        "disassembly": script.disassemble(),
        "script": script,
    })))
}

#[derive(Deserialize)]
struct TimelockContractRequest {
    owner_wallet: String,
    unlock_height: u64,
}

async fn post_contract_timelock(
    State(state): State<Arc<NodeState>>,
    Json(req): Json<TimelockContractRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let wf = load_wallet(&state.data_dir, &req.owner_wallet)?;
    let script = PqScript::timelock(req.unlock_height, wf.scheme, wf.public_key_bytes()?)?;
    Ok(Json(serde_json::json!({
        "kind": "timelock",
        "address": script.address(),
        "script_hash": script.script_hash(),
        "unlock_height": req.unlock_height,
        "disassembly": script.disassemble(),
        "script": script,
    })))
}

#[derive(Deserialize)]
struct HtlcContractRequest {
    sender_wallet: String,
    recipient_wallet: String,
    secret: String,
    refund_height: u64,
}

async fn post_contract_htlc(
    State(state): State<Arc<NodeState>>,
    Json(req): Json<HtlcContractRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let s_wf = load_wallet(&state.data_dir, &req.sender_wallet)?;
    let r_wf = load_wallet(&state.data_dir, &req.recipient_wallet)?;
    let secret_hash = sha3_hash_lock(req.secret.as_bytes());
    let script = PqScript::htlc(
        secret_hash,
        r_wf.scheme,
        r_wf.public_key_bytes()?,
        req.refund_height,
        s_wf.scheme,
        s_wf.public_key_bytes()?,
    )?;
    Ok(Json(serde_json::json!({
        "kind": "htlc",
        "address": script.address(),
        "script_hash": script.script_hash(),
        "secret_hash": secret_hash,
        "refund_height": req.refund_height,
        "disassembly": script.disassemble(),
        "script": script,
    })))
}

#[derive(Deserialize)]
struct ContractSignerRef {
    index: Option<u8>,
    wallet: String,
}

#[derive(Deserialize)]
struct SpendContractRequest {
    /// "multisig" | "timelock" | "htlc_claim" | "htlc_refund"
    mode: String,
    script: PqScript,
    signers: Vec<ContractSignerRef>,
    preimage: Option<String>,
    lock_time: Option<u64>,
    to_address: String,
    amount_pqc: f64,
    fee_pqc: Option<f64>,
}

async fn post_contract_spend(
    State(state): State<Arc<NodeState>>,
    Json(req): Json<SpendContractRequest>,
) -> Result<impl IntoResponse, ApiError> {
    if !req.amount_pqc.is_finite() || req.amount_pqc <= 0.0 {
        return Err(ApiError(PqChainError::InvalidTransaction(
            "amount_pqc must be positive".to_string(),
        )));
    }
    let fee_pqc = req.fee_pqc.unwrap_or(0.001);
    let amount_quanta = (req.amount_pqc * COIN as f64).round() as u64;
    let fee_quanta = (fee_pqc * COIN as f64).round() as u64;

    let mut loaded_signers = Vec::with_capacity(req.signers.len());
    for s in &req.signers {
        let wf = load_wallet(&state.data_dir, &s.wallet)?;
        loaded_signers.push((s.index.unwrap_or(0), wf.to_keypair()?));
    }

    let script_hash = req.script.script_hash();
    let contract_utxos = {
        let chain = state.chain.read().await;
        let spent_in_mempool: std::collections::HashSet<_> = chain
            .mempool
            .values()
            .flat_map(|t| t.inputs.iter().map(|i| i.prev_out.clone()))
            .collect();
        chain
            .utxos_for_owner(SignatureScheme::PqScript, &script_hash)
            .into_iter()
            .filter(|u| !spent_in_mempool.contains(&u.out_point))
            .collect::<Vec<_>>()
    };

    let mode = req.mode.clone();
    let script = req.script.clone();
    let preimage = req.preimage.clone().unwrap_or_default();
    let lock_time = req.lock_time.unwrap_or(0);
    let to_addr = req.to_address.clone();

    let tx = tokio::task::spawn_blocking(move || {
        build_script_spend_transaction(
            &contract_utxos,
            &script,
            &to_addr,
            amount_quanta,
            fee_quanta,
            lock_time,
            |sighash| match mode.as_str() {
                "multisig" => {
                    let mut sigs = Vec::with_capacity(loaded_signers.len());
                    for (idx, kp) in &loaded_signers {
                        let sig = kp.sign(sighash.as_bytes())?;
                        sigs.push((*idx, sig));
                    }
                    Ok(PqScript::witness_for_multisig(sigs))
                }
                "timelock" => {
                    let (_, kp) = loaded_signers.first().ok_or_else(|| {
                        PqChainError::InvalidTransaction(
                            "timelock spend requires owner signer".to_string(),
                        )
                    })?;
                    Ok(PqScript::witness_for_timelock(kp.sign(sighash.as_bytes())?))
                }
                "htlc_claim" => {
                    let (_, kp) = loaded_signers.first().ok_or_else(|| {
                        PqChainError::InvalidTransaction(
                            "htlc_claim requires recipient signer".to_string(),
                        )
                    })?;
                    Ok(PqScript::witness_for_htlc_claim(
                        kp.sign(sighash.as_bytes())?,
                        preimage.as_bytes().to_vec(),
                    ))
                }
                "htlc_refund" => {
                    let (_, kp) = loaded_signers.first().ok_or_else(|| {
                        PqChainError::InvalidTransaction(
                            "htlc_refund requires sender signer".to_string(),
                        )
                    })?;
                    Ok(PqScript::witness_for_htlc_refund(
                        kp.sign(sighash.as_bytes())?,
                    ))
                }
                other => Err(PqChainError::InvalidTransaction(format!(
                    "unknown contract spend mode '{other}'"
                ))),
            },
        )
    })
    .await
    .map_err(|e| PqChainError::Crypto(format!("contract signing task failed: {e}")))??;

    let raw_size = tx.raw_byte_size();
    let (txid, added) = state.submit_transaction(tx, None).await?;
    Ok(Json(serde_json::json!({
        "txid": txid,
        "accepted": added,
        "size_bytes": raw_size,
        "mode": req.mode,
    })))
}

#[derive(Deserialize)]
struct RegisterWebhookRequest {
    url: String,
    secret: String,
    #[serde(default)]
    addresses: Vec<String>,
    events: Option<Vec<String>>,
    min_confirmations: Option<u64>,
}

async fn get_webhooks(State(state): State<Arc<NodeState>>) -> impl IntoResponse {
    Json(state.webhooks.list().await)
}

async fn post_webhook(
    State(state): State<Arc<NodeState>>,
    Json(req): Json<RegisterWebhookRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let view = state
        .webhooks
        .register(
            req.url,
            req.secret,
            req.addresses,
            req.events,
            req.min_confirmations,
        )
        .await?;
    Ok(Json(view))
}

async fn delete_webhook(
    State(state): State<Arc<NodeState>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let removed = state.webhooks.delete(&id).await?;
    if !removed {
        return Err(ApiError(PqChainError::UtxoNotFound(format!(
            "webhook '{id}' not found"
        ))));
    }
    Ok(Json(serde_json::json!({ "deleted": true, "id": id })))
}

async fn get_webhook_deliveries(State(state): State<Arc<NodeState>>) -> impl IntoResponse {
    Json(state.webhooks.recent_deliveries().await)
}

async fn post_test_webhook(
    State(state): State<Arc<NodeState>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let network = state.chain.read().await.config.network_name.clone();
    let record = state.webhooks.send_test(&id, &network).await?;
    Ok(Json(record))
}

async fn get_faucet_status(State(state): State<Arc<NodeState>>) -> impl IntoResponse {
    if let Some(ref faucet) = state.faucet {
        Json(serde_json::to_value(faucet.status(&state).await).unwrap_or_default())
    } else {
        let (current_height, coinbase_maturity) = {
            let chain = state.chain.read().await;
            (chain.height(), chain.config.coinbase_maturity)
        };
        Json(serde_json::json!({
            "enabled": false,
            "faucet_address": null,
            "balance_quanta": 0,
            "balance_formatted": format_pqc(0),
            "mature_balance_quanta": 0,
            "mature_balance_formatted": format_pqc(0),
            "current_height": current_height,
            "coinbase_maturity": coinbase_maturity,
            "unlock_height": null,
            "drip_amount_quanta": 0,
            "drip_amount_formatted": format_pqc(0),
            "cooldown_secs": 0,
            "max_drips_per_ip": 0,
            "max_daily_quanta": 0,
            "total_drips": 0,
            "total_dispensed_quanta": 0
        }))
    }
}

#[derive(Deserialize)]
struct FaucetRequest {
    address: String,
    #[serde(default)]
    client_ip: Option<String>,
}

async fn post_faucet(
    State(state): State<Arc<NodeState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<FaucetRequest>,
) -> Response {
    let Some(ref faucet) = state.faucet else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "testnet faucet is not enabled on this node (start with --faucet-wallet)"
            })),
        )
            .into_response();
    };
    let ip = req
        .client_ip
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            headers
                .get("cf-connecting-ip")
                .or_else(|| headers.get("x-forwarded-for"))
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.split(',').next())
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_else(|| "direct".to_string());

    match faucet.drip(&state, &req.address, &ip).await {
        Ok(receipt) => (StatusCode::OK, Json(receipt)).into_response(),
        Err(e) => ApiError(e).into_response(),
    }
}

async fn get_bench() -> Result<impl IntoResponse, ApiError> {
    let report = tokio::task::spawn_blocking(|| run_crypto_benchmarks(8))
        .await
        .map_err(|e| PqChainError::Crypto(format!("benchmark task failed: {e}")))??;
    Ok(Json(report))
}

#[derive(Deserialize)]
struct MiningTemplateQuery {
    address: String,
    #[serde(default)]
    memo: Option<String>,
}

async fn build_mining_template_json(
    state: &Arc<NodeState>,
    address: &str,
    memo: Option<String>,
) -> Result<serde_json::Value, ApiError> {
    let (scheme, recipient_hash) = decode_address(address.trim())?;
    let (block, subsidy_quanta) = {
        let chain = state.chain.read().await;
        let blk = chain.create_block_template(scheme, recipient_hash, memo);
        let sub = chain.config.block_subsidy(blk.header.height);
        (blk, sub)
    };
    let prefix = header_prefix_bytes(&block.header);
    let target_hex = block
        .header
        .target()
        .map(|t| hex::encode(t.to_be_bytes()))
        .unwrap_or_default();
    let coinbase_total: u64 = block
        .transactions
        .first()
        .map(|tx| tx.outputs.iter().map(|o| o.amount).sum())
        .unwrap_or(0);
    let total_fees_quanta = coinbase_total.saturating_sub(subsidy_quanta);
    Ok(serde_json::json!({
        "protocol_version": PROTOCOL_VERSION,
        "height": block.header.height,
        "prev_hash": block.header.prev_hash,
        "compact_target": format!("0x{:08x}", block.header.compact_target),
        "difficulty_bits": block.header.difficulty_bits(),
        "target_hex": target_hex,
        "header_prefix_hex": hex::encode(prefix),
        "subsidy_quanta": subsidy_quanta,
        "total_fees_quanta": total_fees_quanta,
        "tx_count": block.transactions.len(),
        "block": block,
    }))
}

fn client_ip_from_headers(headers: &axum::http::HeaderMap) -> String {
    headers
        .get("cf-connecting-ip")
        .or_else(|| headers.get("x-forwarded-for"))
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "direct".to_string())
}

async fn get_mining_template(
    State(state): State<Arc<NodeState>>,
    headers: axum::http::HeaderMap,
    Query(q): Query<MiningTemplateQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let ip = client_ip_from_headers(&headers);
    state
        .check_mining_rpc_rate_limit("gbt", &ip, 30, 60)
        .await?;
    Ok(Json(
        build_mining_template_json(&state, &q.address, q.memo).await?,
    ))
}

async fn post_mining_template(
    State(state): State<Arc<NodeState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<MiningTemplateQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let ip = client_ip_from_headers(&headers);
    state
        .check_mining_rpc_rate_limit("gbt", &ip, 30, 60)
        .await?;
    Ok(Json(
        build_mining_template_json(&state, &req.address, req.memo).await?,
    ))
}

async fn post_submit_block(
    State(state): State<Arc<NodeState>>,
    headers: axum::http::HeaderMap,
    Json(block): Json<Block>,
) -> Result<impl IntoResponse, ApiError> {
    let ip = client_ip_from_headers(&headers);
    state
        .check_mining_rpc_rate_limit("submit", &ip, 20, 60)
        .await?;

    // Cheap O(1) pre-validation BEFORE acquiring write lock or running any PQ signature checks:
    // reject blocks whose header PoW fails compact_target or does not extend the current tip.
    if !block.header.meets_difficulty() {
        return Err(PqChainError::InvalidBlock(
            "block header PoW does not meet compact_target".to_string(),
        )
        .into());
    }
    {
        let chain = state.chain.read().await;
        let expected_height = chain.height() + 1;
        let expected_prev = chain.tip().hash();
        let expected_target = chain.next_compact_target();
        if block.header.height != expected_height
            || block.header.prev_hash != expected_prev
            || block.header.compact_target != expected_target
        {
            return Err(PqChainError::InvalidBlock(format!(
                "stale or mismatched block header (got height={}, compact=0x{:08x}; expected height={}, compact=0x{:08x})",
                block.header.height,
                block.header.compact_target,
                expected_height,
                expected_target
            ))
            .into());
        }
    }

    let height = block.header.height;
    let hash = block.hash();
    let tx_count = block.transactions.len();
    state.accept_block(block, None).await?;
    Ok(Json(serde_json::json!({
        "accepted": true,
        "height": height,
        "hash": hash,
        "tx_count": tx_count,
    })))
}

async fn get_stratum_stats(State(state): State<Arc<NodeState>>) -> impl IntoResponse {
    let cur_h = state.chain.read().await.height();
    if let Some(ref stratum) = state.stratum {
        Json(serde_json::to_value(stratum.stats(cur_h).await).unwrap_or_default())
    } else {
        Json(serde_json::json!({
            "enabled": false,
            "listen_addr": null,
            "pool_address": null,
            "share_difficulty_bits": 0,
            "connected_workers": 0,
            "current_job_id": null,
            "current_height": cur_h,
            "total_accepted_shares": 0,
            "total_rejected_shares": 0,
            "blocks_found": 0,
            "workers": []
        }))
    }
}
