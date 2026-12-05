use crate::crypto::{SignatureScheme, decode_address, encode_address, pubkey_hash};
use crate::error::{PqChainError, Result};
use crate::node::NodeState;
use crate::types::{Block, Hash256, PROTOCOL_VERSION, Transaction, TxInput, TxOutput, Utxo};
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::Arc;

pub const ROSETTA_VERSION: &str = "1.4.13";
pub const BLOCKCHAIN_NAME: &str = "pqchain";
pub const NETWORK_NAME: &str = "testnet";
pub const DEFAULT_FEE_QUANTA: u64 = 100_000; // 0.001 PQC

/// Mount Coinbase Mesh (Rosetta) Data & Construction API v1.4 endpoints under `/rosetta/...`.
pub fn rosetta_router() -> Router<Arc<NodeState>> {
    Router::new()
        // Data API
        .route("/rosetta/network/list", post(network_list))
        .route("/rosetta/network/options", post(network_options))
        .route("/rosetta/network/status", post(network_status))
        .route("/rosetta/block", post(get_block))
        .route("/rosetta/block/transaction", post(get_block_transaction))
        .route("/rosetta/account/balance", post(account_balance))
        .route("/rosetta/account/coins", post(account_coins))
        .route("/rosetta/mempool", post(get_mempool))
        .route(
            "/rosetta/mempool/transaction",
            post(get_mempool_transaction),
        )
        // Indexer / Search & Node Extension API
        .route("/rosetta/search/transactions", post(search_transactions))
        .route("/rosetta/call", post(rosetta_call))
        // Construction API (offline HSM / cold-wallet signing workflow)
        .route("/rosetta/construction/derive", post(construction_derive))
        .route(
            "/rosetta/construction/preprocess",
            post(construction_preprocess),
        )
        .route(
            "/rosetta/construction/metadata",
            post(construction_metadata),
        )
        .route(
            "/rosetta/construction/payloads",
            post(construction_payloads),
        )
        .route("/rosetta/construction/combine", post(construction_combine))
        .route("/rosetta/construction/parse", post(construction_parse))
        .route("/rosetta/construction/hash", post(construction_hash))
        .route("/rosetta/construction/submit", post(construction_submit))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RosettaError {
    pub code: u32,
    pub message: String,
    pub retriable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

impl RosettaError {
    fn new(code: u32, message: impl Into<String>, retriable: bool) -> Self {
        Self {
            code,
            message: message.into(),
            retriable,
            details: None,
        }
    }
}

impl From<PqChainError> for RosettaError {
    fn from(e: PqChainError) -> Self {
        let (code, retriable) = match &e {
            PqChainError::InvalidAddress(_) => (10, false),
            PqChainError::InvalidTransaction(_) => (11, false),
            PqChainError::InsufficientFunds { .. } => (12, false),
            PqChainError::UtxoNotFound(_) => (13, false),
            PqChainError::DoubleSpend(_) => (14, false),
            PqChainError::Crypto(_) => (15, false),
            _ => (50, true),
        };
        Self::new(code, e.to_string(), retriable)
    }
}

impl IntoResponse for RosettaError {
    fn into_response(self) -> Response {
        (StatusCode::INTERNAL_SERVER_ERROR, Json(self)).into_response()
    }
}

type RResult<T> = std::result::Result<Json<T>, RosettaError>;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkIdentifier {
    pub blockchain: String,
    pub network: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockIdentifier {
    pub index: u64,
    pub hash: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PartialBlockIdentifier {
    pub index: Option<u64>,
    pub hash: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransactionIdentifier {
    pub hash: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountIdentifier {
    pub address: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Currency {
    pub symbol: String,
    pub decimals: u32,
}

fn pqc_currency() -> Currency {
    Currency {
        symbol: "PQC".to_string(),
        decimals: 8,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Amount {
    pub value: String,
    pub currency: Currency,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OperationIdentifier {
    pub index: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CoinIdentifier {
    pub identifier: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CoinChange {
    pub coin_identifier: CoinIdentifier,
    pub coin_action: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Coin {
    pub coin_identifier: CoinIdentifier,
    pub amount: Amount,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Operation {
    pub operation_identifier: OperationIdentifier,
    #[serde(rename = "type")]
    pub op_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<AccountIdentifier>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount: Option<Amount>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coin_change: Option<CoinChange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RosettaTransaction {
    pub transaction_identifier: TransactionIdentifier,
    pub operations: Vec<Operation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RosettaBlock {
    pub block_identifier: BlockIdentifier,
    pub parent_block_identifier: BlockIdentifier,
    pub timestamp: u64,
    pub transactions: Vec<RosettaTransaction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublicKey {
    pub hex_bytes: String,
    /// Post-quantum signature scheme: "ml-dsa-65" | "slh-dsa-128f" | "slh-dsa-128s"
    pub curve_type: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SigningPayload {
    pub account_identifier: AccountIdentifier,
    pub hex_bytes: String,
    pub signature_type: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Signature {
    pub signing_payload: SigningPayload,
    pub public_key: PublicKey,
    pub signature_type: String,
    pub hex_bytes: String,
}

fn validate_network(net: &NetworkIdentifier) -> std::result::Result<(), RosettaError> {
    if net.blockchain != BLOCKCHAIN_NAME {
        return Err(RosettaError::new(
            1,
            format!(
                "unsupported blockchain '{}', expected '{BLOCKCHAIN_NAME}'",
                net.blockchain
            ),
            false,
        ));
    }
    if net.network.trim().is_empty() {
        return Err(RosettaError::new(2, "network name cannot be empty", false));
    }
    Ok(())
}

fn block_id(b: &Block) -> BlockIdentifier {
    BlockIdentifier {
        index: b.header.height,
        hash: b.hash().to_hex(),
    }
}

fn tx_to_rosetta(
    tx: &Transaction,
    status: Option<&str>,
    lookup_prev_output: impl Fn(&crate::types::OutPoint) -> Option<TxOutput>,
) -> RosettaTransaction {
    let mut ops = Vec::new();
    let mut op_idx = 0u64;
    let txid = tx.txid();

    for inp in &tx.inputs {
        let prev = lookup_prev_output(&inp.prev_out);
        let (addr, amt) = match prev {
            Some(o) => (
                Some(AccountIdentifier {
                    address: encode_address(o.scheme, &o.recipient_hash),
                }),
                Some(Amount {
                    value: format!("-{}", o.amount),
                    currency: pqc_currency(),
                }),
            ),
            None => (None, None),
        };
        ops.push(Operation {
            operation_identifier: OperationIdentifier { index: op_idx },
            op_type: "TRANSFER".to_string(),
            status: status.map(|s| s.to_string()),
            account: addr,
            amount: amt,
            coin_change: Some(CoinChange {
                coin_identifier: CoinIdentifier {
                    identifier: inp.prev_out.to_string(),
                },
                coin_action: "coin_spent".to_string(),
            }),
            metadata: Some(serde_json::json!({
                "scheme": inp.scheme.slug(),
                "witness_pruned": inp.witness_pruned,
            })),
        });
        op_idx += 1;
    }

    let out_type = if tx.is_coinbase() {
        "COINBASE"
    } else {
        "TRANSFER"
    };
    for (vout, out) in tx.outputs.iter().enumerate() {
        ops.push(Operation {
            operation_identifier: OperationIdentifier { index: op_idx },
            op_type: out_type.to_string(),
            status: status.map(|s| s.to_string()),
            account: Some(AccountIdentifier {
                address: encode_address(out.scheme, &out.recipient_hash),
            }),
            amount: Some(Amount {
                value: out.amount.to_string(),
                currency: pqc_currency(),
            }),
            coin_change: Some(CoinChange {
                coin_identifier: CoinIdentifier {
                    identifier: format!("{txid}:{vout}"),
                },
                coin_action: "coin_created".to_string(),
            }),
            metadata: Some(serde_json::json!({
                "scheme": out.scheme.slug(),
            })),
        });
        op_idx += 1;
    }

    RosettaTransaction {
        transaction_identifier: TransactionIdentifier {
            hash: txid.to_hex(),
        },
        operations: ops,
        metadata: Some(serde_json::json!({
            "wtxid": tx.wtxid().to_hex(),
            "size_bytes": tx.raw_byte_size(),
            "lock_time": tx.lock_time,
        })),
    }
}

// ============================================================================
// DATA API HANDLERS
// ============================================================================

async fn network_list(State(state): State<Arc<NodeState>>) -> RResult<serde_json::Value> {
    let net_name = state.chain.read().await.config.network_name.clone();
    Ok(Json(serde_json::json!({
        "network_identifiers": [
            { "blockchain": BLOCKCHAIN_NAME, "network": net_name }
        ]
    })))
}

#[derive(Deserialize)]
struct NetworkRequest {
    network_identifier: NetworkIdentifier,
}

async fn network_options(Json(req): Json<NetworkRequest>) -> RResult<serde_json::Value> {
    validate_network(&req.network_identifier)?;
    Ok(Json(serde_json::json!({
        "version": {
            "rosetta_version": ROSETTA_VERSION,
            "node_version": env!("CARGO_PKG_VERSION"),
            "metadata": {
                "protocol_version": PROTOCOL_VERSION,
                "post_quantum_schemes": ["ml-dsa-65", "slh-dsa-128f", "slh-dsa-128s", "pq-script"],
                "p2p_kem": "ml-kem-768"
            }
        },
        "allow": {
            "operation_statuses": [
                { "status": "SUCCESS", "successful": true },
                { "status": "PENDING", "successful": true }
            ],
            "operation_types": ["TRANSFER", "COINBASE"],
            "errors": [
                RosettaError::new(1, "unsupported blockchain", false),
                RosettaError::new(2, "unsupported network", false),
                RosettaError::new(10, "invalid pq1 address", false),
                RosettaError::new(11, "invalid transaction", false),
                RosettaError::new(12, "insufficient funds", false),
                RosettaError::new(13, "block, tx, or UTXO not found", false),
                RosettaError::new(14, "double spend detected", false),
                RosettaError::new(15, "post-quantum cryptographic verification failed", false)
            ],
            "historical_balance_lookup": true,
            "mempool_coins": false
        }
    })))
}

async fn network_status(
    State(state): State<Arc<NodeState>>,
    Json(req): Json<NetworkRequest>,
) -> RResult<serde_json::Value> {
    validate_network(&req.network_identifier)?;
    let (tip, genesis) = {
        let chain = state.chain.read().await;
        (chain.tip().clone(), chain.genesis().clone())
    };
    let peers: Vec<serde_json::Value> = state
        .list_peers()
        .await
        .into_iter()
        .map(|p| {
            serde_json::json!({
                "peer_id": p.peer_id,
                "metadata": {
                    "remote_addr": p.remote_addr,
                    "height": p.height,
                    "transport_security": p.transport_security
                }
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "current_block_identifier": block_id(&tip),
        "current_block_timestamp": tip.header.timestamp * 1000,
        "genesis_block_identifier": block_id(&genesis),
        "sync_status": {
            "current_index": tip.header.height,
            "synced": true
        },
        "peers": peers
    })))
}

#[derive(Deserialize)]
struct BlockRequest {
    network_identifier: NetworkIdentifier,
    block_identifier: PartialBlockIdentifier,
}

async fn get_block(
    State(state): State<Arc<NodeState>>,
    Json(req): Json<BlockRequest>,
) -> RResult<serde_json::Value> {
    validate_network(&req.network_identifier)?;
    let block = if let Some(idx) = req.block_identifier.index {
        state.store.get_block_by_height(idx)?
    } else if let Some(ref h) = req.block_identifier.hash {
        let hash = Hash256::from_hex(h)
            .map_err(|e| RosettaError::new(11, format!("invalid block hash: {e}"), false))?;
        state.store.get_block_by_hash(&hash)?
    } else {
        let chain = state.chain.read().await;
        Some(chain.tip().clone())
    }
    .ok_or_else(|| RosettaError::new(13, "block not found", false))?;

    let parent = if block.header.height == 0 {
        block.clone()
    } else {
        state
            .store
            .get_block_by_height(block.header.height - 1)?
            .unwrap_or_else(|| block.clone())
    };

    let lookup_prev = |op: &crate::types::OutPoint| -> Option<TxOutput> {
        state.store.get_output(op).ok().flatten()
    };

    let txs: Vec<RosettaTransaction> = block
        .transactions
        .iter()
        .map(|tx| tx_to_rosetta(tx, Some("SUCCESS"), lookup_prev))
        .collect();

    let rb = RosettaBlock {
        block_identifier: block_id(&block),
        parent_block_identifier: block_id(&parent),
        timestamp: block.header.timestamp * 1000,
        transactions: txs,
        metadata: Some(serde_json::json!({
            "merkle_root": block.header.merkle_root.to_hex(),
            "witness_root": block.header.witness_root.to_hex(),
            "difficulty_bits": block.header.difficulty_bits(),
            "compact_target": format!("0x{:08x}", block.header.compact_target),
            "nonce": block.header.nonce,
            "witness_pruned": block.is_witness_pruned(),
        })),
    };

    Ok(Json(serde_json::json!({ "block": rb })))
}

#[derive(Deserialize)]
struct BlockTxRequest {
    network_identifier: NetworkIdentifier,
    block_identifier: BlockIdentifier,
    transaction_identifier: TransactionIdentifier,
}

async fn get_block_transaction(
    State(state): State<Arc<NodeState>>,
    Json(req): Json<BlockTxRequest>,
) -> RResult<serde_json::Value> {
    validate_network(&req.network_identifier)?;
    let txid = Hash256::from_hex(&req.transaction_identifier.hash)
        .map_err(|e| RosettaError::new(11, format!("invalid txid: {e}"), false))?;
    let (block, tx) = state
        .store
        .get_confirmed_tx(&txid)?
        .filter(|(b, _)| b.header.height == req.block_identifier.index)
        .ok_or_else(|| RosettaError::new(13, "transaction not found in block", false))?;
    let _ = block;

    let lookup_prev = |op: &crate::types::OutPoint| -> Option<TxOutput> {
        state.store.get_output(op).ok().flatten()
    };

    Ok(Json(serde_json::json!({
        "transaction": tx_to_rosetta(&tx, Some("SUCCESS"), lookup_prev)
    })))
}

#[derive(Deserialize)]
struct AccountRequest {
    network_identifier: NetworkIdentifier,
    account_identifier: AccountIdentifier,
    #[serde(default)]
    block_identifier: Option<PartialBlockIdentifier>,
}

async fn account_balance(
    State(state): State<Arc<NodeState>>,
    Json(req): Json<AccountRequest>,
) -> RResult<serde_json::Value> {
    validate_network(&req.network_identifier)?;
    let (scheme, hash) = decode_address(&req.account_identifier.address)?;
    let canonical_addr = encode_address(scheme, &hash);

    // Resolve target block (supports O(log N) historical balance lookup when `block_identifier` is given!).
    let target_block =
        match req.block_identifier {
            Some(ref bi) if bi.index.is_some() => state
                .store
                .get_block_by_height(bi.index.unwrap())?
                .ok_or_else(|| RosettaError::new(13, "historical block index not found", false))?,
            Some(ref bi) if bi.hash.is_some() => {
                let bh = Hash256::from_hex(bi.hash.as_deref().unwrap()).map_err(|e| {
                    RosettaError::new(11, format!("invalid block hash: {e}"), false)
                })?;
                state.store.get_block_by_hash(&bh)?.ok_or_else(|| {
                    RosettaError::new(13, "historical block hash not found", false)
                })?
            }
            _ => state.chain.read().await.tip().clone(),
        };

    let tip_height = state.chain.read().await.height();
    let (balance, coins) = if target_block.header.height == tip_height {
        let utxos = state.store.get_address_utxos(&canonical_addr)?;
        let bal: u64 = utxos.iter().map(|u| u.output.amount).sum();
        let cs: Vec<Coin> = utxos
            .iter()
            .map(|u| Coin {
                coin_identifier: CoinIdentifier {
                    identifier: u.out_point.to_string(),
                },
                amount: Amount {
                    value: u.output.amount.to_string(),
                    currency: pqc_currency(),
                },
            })
            .collect();
        (bal, cs)
    } else {
        let bal = state
            .store
            .get_address_balance_at_height(&canonical_addr, target_block.header.height)?;
        (bal, Vec::new())
    };

    Ok(Json(serde_json::json!({
        "block_identifier": block_id(&target_block),
        "balances": [
            { "value": balance.to_string(), "currency": pqc_currency() }
        ],
        "coins": coins,
        "metadata": {
            "scheme": scheme.slug(),
            "security_family": scheme.security_family(),
            "historical": target_block.header.height < tip_height
        }
    })))
}

async fn account_coins(
    State(state): State<Arc<NodeState>>,
    Json(req): Json<AccountRequest>,
) -> RResult<serde_json::Value> {
    validate_network(&req.network_identifier)?;
    let (scheme, hash) = decode_address(&req.account_identifier.address)?;
    let canonical_addr = encode_address(scheme, &hash);
    let tip = block_id(state.chain.read().await.tip());
    let coins: Vec<Coin> = state
        .store
        .get_address_utxos(&canonical_addr)?
        .into_iter()
        .map(|u| Coin {
            coin_identifier: CoinIdentifier {
                identifier: u.out_point.to_string(),
            },
            amount: Amount {
                value: u.output.amount.to_string(),
                currency: pqc_currency(),
            },
        })
        .collect();

    Ok(Json(serde_json::json!({
        "block_identifier": tip,
        "coins": coins
    })))
}

async fn get_mempool(
    State(state): State<Arc<NodeState>>,
    Json(req): Json<NetworkRequest>,
) -> RResult<serde_json::Value> {
    validate_network(&req.network_identifier)?;
    let chain = state.chain.read().await;
    let ids: Vec<TransactionIdentifier> = chain
        .mempool
        .keys()
        .map(|h| TransactionIdentifier { hash: h.to_hex() })
        .collect();
    Ok(Json(serde_json::json!({ "transaction_identifiers": ids })))
}

#[derive(Deserialize)]
struct MempoolTxRequest {
    network_identifier: NetworkIdentifier,
    transaction_identifier: TransactionIdentifier,
}

async fn get_mempool_transaction(
    State(state): State<Arc<NodeState>>,
    Json(req): Json<MempoolTxRequest>,
) -> RResult<serde_json::Value> {
    validate_network(&req.network_identifier)?;
    let txid = Hash256::from_hex(&req.transaction_identifier.hash)
        .map_err(|e| RosettaError::new(11, format!("invalid txid: {e}"), false))?;
    let chain = state.chain.read().await;
    let tx = chain
        .mempool
        .get(&txid)
        .ok_or_else(|| RosettaError::new(13, "transaction not in mempool", false))?;
    let lookup_prev = |op: &crate::types::OutPoint| -> Option<TxOutput> {
        chain.utxos.get(op).map(|u| u.output.clone())
    };
    Ok(Json(serde_json::json!({
        "transaction": tx_to_rosetta(tx, Some("PENDING"), lookup_prev)
    })))
}

// ============================================================================
// CONSTRUCTION API HANDLERS (Offline Exchange HSM Signing Flow)
// ============================================================================

#[derive(Deserialize)]
struct DeriveRequest {
    network_identifier: NetworkIdentifier,
    public_key: PublicKey,
}

async fn construction_derive(Json(req): Json<DeriveRequest>) -> RResult<serde_json::Value> {
    validate_network(&req.network_identifier)?;
    let scheme = SignatureScheme::parse_str(&req.public_key.curve_type)?;
    if !scheme.is_signing_scheme() {
        return Err(RosettaError::new(
            15,
            "curve_type must be ml-dsa-65, slh-dsa-128f, or slh-dsa-128s",
            false,
        ));
    }
    let pk_bytes = hex::decode(&req.public_key.hex_bytes)
        .map_err(|e| RosettaError::new(15, format!("invalid public key hex: {e}"), false))?;
    if pk_bytes.len() != scheme.pk_len() {
        return Err(RosettaError::new(
            15,
            format!(
                "invalid {} public key length: expected {} B, got {} B",
                scheme.slug(),
                scheme.pk_len(),
                pk_bytes.len()
            ),
            false,
        ));
    }
    let hash = pubkey_hash(scheme, &pk_bytes);
    let addr = encode_address(scheme, &hash);
    Ok(Json(serde_json::json!({
        "account_identifier": { "address": addr },
        "metadata": {
            "scheme": scheme.slug(),
            "pubkey_hash": hash.to_hex()
        }
    })))
}

#[derive(Deserialize)]
struct PreprocessRequest {
    network_identifier: NetworkIdentifier,
    operations: Vec<Operation>,
    #[serde(default)]
    metadata: Option<serde_json::Value>,
}

async fn construction_preprocess(Json(req): Json<PreprocessRequest>) -> RResult<serde_json::Value> {
    validate_network(&req.network_identifier)?;
    let mut from_addresses = Vec::new();
    let mut seen = HashSet::new();
    for op in &req.operations {
        if let (Some(acc), Some(amt)) = (&op.account, &op.amount)
            && amt.value.starts_with('-')
            && seen.insert(acc.address.clone())
        {
            from_addresses.push(acc.address.clone());
        }
    }
    if from_addresses.is_empty() {
        return Err(RosettaError::new(
            11,
            "operations must include at least one negative-amount sender operation",
            false,
        ));
    }
    let fee_quanta = req
        .metadata
        .as_ref()
        .and_then(|m| m.get("fee_quanta"))
        .and_then(|v| v.as_u64())
        .unwrap_or(DEFAULT_FEE_QUANTA);

    Ok(Json(serde_json::json!({
        "options": {
            "from_addresses": from_addresses,
            "fee_quanta": fee_quanta
        },
        "required_public_keys": from_addresses
            .into_iter()
            .map(|a| AccountIdentifier { address: a })
            .collect::<Vec<_>>()
    })))
}

#[derive(Deserialize)]
struct MetadataRequest {
    network_identifier: NetworkIdentifier,
    options: serde_json::Value,
}

async fn construction_metadata(
    State(state): State<Arc<NodeState>>,
    Json(req): Json<MetadataRequest>,
) -> RResult<serde_json::Value> {
    validate_network(&req.network_identifier)?;
    let addrs = req
        .options
        .get("from_addresses")
        .and_then(|v| v.as_array())
        .ok_or_else(|| RosettaError::new(11, "options.from_addresses required", false))?;
    let fee_quanta = req
        .options
        .get("fee_quanta")
        .and_then(|v| v.as_u64())
        .unwrap_or(DEFAULT_FEE_QUANTA);

    let chain = state.chain.read().await;
    let spent_in_mempool: HashSet<_> = chain
        .mempool
        .values()
        .flat_map(|t| t.inputs.iter().map(|i| i.prev_out.clone()))
        .collect();

    let mut available_utxos: Vec<Utxo> = Vec::new();
    for a in addrs {
        let addr_str = a
            .as_str()
            .ok_or_else(|| RosettaError::new(10, "address must be a string", false))?;
        let (scheme, hash) = decode_address(addr_str)?;
        for u in chain.utxos_for_owner(scheme, &hash) {
            if !spent_in_mempool.contains(&u.out_point) {
                available_utxos.push(u);
            }
        }
    }

    Ok(Json(serde_json::json!({
        "metadata": {
            "utxos": available_utxos,
            "fee_quanta": fee_quanta,
            "chain_height": chain.height()
        },
        "suggested_fee": [
            { "value": fee_quanta.to_string(), "currency": pqc_currency() }
        ]
    })))
}

#[derive(Deserialize)]
struct PayloadsRequest {
    network_identifier: NetworkIdentifier,
    operations: Vec<Operation>,
    metadata: serde_json::Value,
}

#[derive(Serialize, Deserialize)]
struct UnsignedTxEnvelope {
    tx: Transaction,
    input_addresses: Vec<String>,
    input_amounts: Vec<u64>,
    spent_outputs: Vec<TxOutput>,
}

async fn construction_payloads(Json(req): Json<PayloadsRequest>) -> RResult<serde_json::Value> {
    validate_network(&req.network_identifier)?;
    let utxos: Vec<Utxo> = serde_json::from_value(
        req.metadata
            .get("utxos")
            .cloned()
            .ok_or_else(|| RosettaError::new(11, "metadata.utxos missing", false))?,
    )
    .map_err(|e| RosettaError::new(11, format!("invalid metadata.utxos: {e}"), false))?;

    let fee_quanta = req
        .metadata
        .get("fee_quanta")
        .and_then(|v| v.as_u64())
        .unwrap_or(DEFAULT_FEE_QUANTA);

    let mut sender_addr: Option<String> = None;
    let mut outputs: Vec<TxOutput> = Vec::new();
    let mut total_out: u64 = 0;

    for op in &req.operations {
        let (Some(acc), Some(amt)) = (&op.account, &op.amount) else {
            continue;
        };
        let signed_val: i128 = amt
            .value
            .parse()
            .map_err(|_| RosettaError::new(11, format!("invalid amount '{}'", amt.value), false))?;
        if signed_val < 0 {
            sender_addr = Some(acc.address.clone());
        } else if signed_val > 0 {
            let v = signed_val as u64;
            let (scheme, hash) = decode_address(&acc.address)?;
            outputs.push(TxOutput {
                amount: v,
                scheme,
                recipient_hash: hash,
            });
            total_out = total_out
                .checked_add(v)
                .ok_or_else(|| RosettaError::new(11, "output sum overflow", false))?;
        }
    }

    let sender = sender_addr
        .ok_or_else(|| RosettaError::new(11, "missing negative-amount sender operation", false))?;
    let (sender_scheme, sender_hash) = decode_address(&sender)?;
    let needed = total_out
        .checked_add(fee_quanta)
        .ok_or_else(|| RosettaError::new(11, "amount + fee overflow", false))?;

    let mut matching: Vec<Utxo> = utxos
        .into_iter()
        .filter(|u| u.output.scheme == sender_scheme && u.output.recipient_hash == sender_hash)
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
        return Err(RosettaError::from(PqChainError::InsufficientFunds {
            needed,
            available: accumulated,
        }));
    }

    let change = accumulated - needed;
    if change > 0 {
        outputs.push(TxOutput {
            amount: change,
            scheme: sender_scheme,
            recipient_hash: sender_hash,
        });
    }

    let inputs: Vec<TxInput> = selected
        .iter()
        .map(|u| TxInput {
            prev_out: u.out_point.clone(),
            scheme: sender_scheme,
            public_key: Vec::new(),
            signature: Vec::new(),
            witness_pruned: false,
            pruned_pk_bytes: 0,
            pruned_sig_bytes: 0,
            redeem_script: None,
            script_witness: Vec::new(),
        })
        .collect();

    let tx = Transaction {
        version: PROTOCOL_VERSION,
        inputs,
        outputs,
        lock_time: 0,
        coinbase_height: None,
        coinbase_memo: None,
        pruned_wtxid: None,
    };

    let spent_outputs: Vec<TxOutput> = selected.iter().map(|u| u.output.clone()).collect();
    let mut payloads = Vec::with_capacity(tx.inputs.len());
    for idx in 0..tx.inputs.len() {
        payloads.push(SigningPayload {
            account_identifier: AccountIdentifier {
                address: sender.clone(),
            },
            hex_bytes: tx.sighash(idx, &spent_outputs).to_hex(),
            signature_type: sender_scheme.slug().to_string(),
        });
    }

    let envelope = UnsignedTxEnvelope {
        tx,
        input_addresses: vec![sender; selected.len()],
        input_amounts: selected.iter().map(|u| u.output.amount).collect(),
        spent_outputs,
    };
    let unsigned_hex = hex::encode(
        serde_json::to_vec(&envelope).map_err(|e| RosettaError::new(50, e.to_string(), false))?,
    );

    Ok(Json(serde_json::json!({
        "unsigned_transaction": unsigned_hex,
        "payloads": payloads
    })))
}

#[derive(Deserialize)]
struct CombineRequest {
    network_identifier: NetworkIdentifier,
    unsigned_transaction: String,
    signatures: Vec<Signature>,
}

async fn construction_combine(Json(req): Json<CombineRequest>) -> RResult<serde_json::Value> {
    validate_network(&req.network_identifier)?;
    let raw = hex::decode(&req.unsigned_transaction).map_err(|e| {
        RosettaError::new(11, format!("invalid unsigned_transaction hex: {e}"), false)
    })?;
    let mut envelope: UnsignedTxEnvelope = serde_json::from_slice(&raw).map_err(|e| {
        RosettaError::new(11, format!("invalid unsigned_transaction JSON: {e}"), false)
    })?;

    if req.signatures.len() != envelope.tx.inputs.len() {
        return Err(RosettaError::new(
            15,
            format!(
                "expected {} signatures, got {}",
                envelope.tx.inputs.len(),
                req.signatures.len()
            ),
            false,
        ));
    }

    for (idx, sig) in req.signatures.iter().enumerate() {
        let pk_bytes = hex::decode(&sig.public_key.hex_bytes)
            .map_err(|e| RosettaError::new(15, format!("invalid public_key hex: {e}"), false))?;
        let sig_bytes = hex::decode(&sig.hex_bytes)
            .map_err(|e| RosettaError::new(15, format!("invalid signature hex: {e}"), false))?;
        let expected_sighash = envelope.tx.sighash(idx, &envelope.spent_outputs).to_hex();
        if sig.signing_payload.hex_bytes != expected_sighash {
            return Err(RosettaError::new(
                15,
                format!("signature #{idx} payload does not match tx sighash"),
                false,
            ));
        }
        envelope.tx.inputs[idx].public_key = pk_bytes;
        envelope.tx.inputs[idx].signature = sig_bytes;
    }

    let signed_hex = hex::encode(
        serde_json::to_vec(&envelope).map_err(|e| RosettaError::new(50, e.to_string(), false))?,
    );
    Ok(Json(serde_json::json!({
        "signed_transaction": signed_hex
    })))
}

#[derive(Deserialize)]
struct ParseRequest {
    network_identifier: NetworkIdentifier,
    signed: bool,
    transaction: String,
}

async fn construction_parse(Json(req): Json<ParseRequest>) -> RResult<serde_json::Value> {
    validate_network(&req.network_identifier)?;
    let raw = hex::decode(&req.transaction)
        .map_err(|e| RosettaError::new(11, format!("invalid transaction hex: {e}"), false))?;
    let envelope: UnsignedTxEnvelope = serde_json::from_slice(&raw)
        .map_err(|e| RosettaError::new(11, format!("invalid transaction envelope: {e}"), false))?;

    let mut ops = Vec::new();
    let mut op_idx = 0u64;
    let mut signers = Vec::new();
    let mut seen_signers = HashSet::new();

    for (i, inp) in envelope.tx.inputs.iter().enumerate() {
        let addr = envelope.input_addresses.get(i).cloned().unwrap_or_default();
        let amt = envelope.input_amounts.get(i).copied().unwrap_or(0);
        if req.signed && seen_signers.insert(addr.clone()) {
            signers.push(AccountIdentifier {
                address: addr.clone(),
            });
        }
        ops.push(Operation {
            operation_identifier: OperationIdentifier { index: op_idx },
            op_type: "TRANSFER".to_string(),
            status: None,
            account: Some(AccountIdentifier { address: addr }),
            amount: Some(Amount {
                value: format!("-{amt}"),
                currency: pqc_currency(),
            }),
            coin_change: Some(CoinChange {
                coin_identifier: CoinIdentifier {
                    identifier: inp.prev_out.to_string(),
                },
                coin_action: "coin_spent".to_string(),
            }),
            metadata: Some(serde_json::json!({ "scheme": inp.scheme.slug() })),
        });
        op_idx += 1;
    }

    for out in &envelope.tx.outputs {
        ops.push(Operation {
            operation_identifier: OperationIdentifier { index: op_idx },
            op_type: "TRANSFER".to_string(),
            status: None,
            account: Some(AccountIdentifier {
                address: encode_address(out.scheme, &out.recipient_hash),
            }),
            amount: Some(Amount {
                value: out.amount.to_string(),
                currency: pqc_currency(),
            }),
            coin_change: None,
            metadata: Some(serde_json::json!({ "scheme": out.scheme.slug() })),
        });
        op_idx += 1;
    }

    Ok(Json(serde_json::json!({
        "operations": ops,
        "account_identifier_signers": signers,
        "metadata": {
            "txid": envelope.tx.txid().to_hex(),
            "signed": req.signed
        }
    })))
}

#[derive(Deserialize)]
struct HashRequest {
    network_identifier: NetworkIdentifier,
    signed_transaction: String,
}

fn decode_signed_envelope(hex_str: &str) -> Result<Transaction> {
    let raw = hex::decode(hex_str)
        .map_err(|e| PqChainError::InvalidTransaction(format!("invalid hex: {e}")))?;
    if let Ok(env) = serde_json::from_slice::<UnsignedTxEnvelope>(&raw) {
        return Ok(env.tx);
    }
    let tx: Transaction = serde_json::from_slice(&raw)?;
    Ok(tx)
}

async fn construction_hash(Json(req): Json<HashRequest>) -> RResult<serde_json::Value> {
    validate_network(&req.network_identifier)?;
    let tx = decode_signed_envelope(&req.signed_transaction)?;
    Ok(Json(serde_json::json!({
        "transaction_identifier": { "hash": tx.txid().to_hex() }
    })))
}

#[derive(Deserialize)]
struct SubmitRequest {
    network_identifier: NetworkIdentifier,
    signed_transaction: String,
}

#[derive(Deserialize)]
struct SearchTransactionsRequest {
    network_identifier: NetworkIdentifier,
    account_identifier: Option<AccountIdentifier>,
    transaction_identifier: Option<TransactionIdentifier>,
    max_block: Option<u64>,
    offset: Option<usize>,
    limit: Option<usize>,
}

async fn search_transactions(
    State(state): State<Arc<NodeState>>,
    Json(req): Json<SearchTransactionsRequest>,
) -> RResult<serde_json::Value> {
    validate_network(&req.network_identifier)?;
    let filter_addr = req.account_identifier.map(|a| a.address);
    let filter_txid = match req.transaction_identifier {
        Some(ti) => Some(
            Hash256::from_hex(&ti.hash)
                .map_err(|e| RosettaError::new(11, format!("invalid txid: {e}"), false))?,
        ),
        None => None,
    };

    let tip_height = state.chain.read().await.height();
    let max_block = req.max_block.unwrap_or(tip_height);
    let lookup_prev = |op: &crate::types::OutPoint| -> Option<TxOutput> {
        state.store.get_output(op).ok().flatten()
    };

    // O(log N) indexed search via redb `TX_INDEX` and `ADDR_TXS` (no O(N) full-chain scan!).
    let mut matches = Vec::new();
    if let Some(want_txid) = filter_txid {
        if let Some((block, tx)) = state.store.get_confirmed_tx(&want_txid)?
            && block.header.height <= max_block
        {
            let rtx = tx_to_rosetta(&tx, Some("SUCCESS"), lookup_prev);
            let addr_ok = match filter_addr {
                Some(ref addr) => rtx
                    .operations
                    .iter()
                    .any(|op| op.account.as_ref().map(|a| &a.address) == Some(addr)),
                None => true,
            };
            if addr_ok {
                matches.push(serde_json::json!({
                    "block_identifier": block_id(&block),
                    "transaction": rtx
                }));
            }
        }
    } else if let Some(ref addr) = filter_addr {
        let (sc, h) = decode_address(addr)?;
        let canonical = encode_address(sc, &h);
        let indexed = state.store.search_address_txs(&canonical, max_block)?;
        for (height, tx_idx, _) in indexed {
            if let Some(block) = state.store.get_block_by_height(height)?
                && let Some(tx) = block.transactions.get(tx_idx as usize)
            {
                let rtx = tx_to_rosetta(tx, Some("SUCCESS"), lookup_prev);
                matches.push(serde_json::json!({
                    "block_identifier": block_id(&block),
                    "transaction": rtx
                }));
            }
        }
    } else {
        // Unfiltered pagination: walk backward from `max_block` up to `offset + limit`.
        let offset = req.offset.unwrap_or(0);
        let limit = req.limit.unwrap_or(50).clamp(1, 200);
        let cap = offset.saturating_add(limit);
        for h in (0..=max_block).rev() {
            if matches.len() >= cap {
                break;
            }
            if let Some(block) = state.store.get_block_by_height(h)? {
                for tx in &block.transactions {
                    let rtx = tx_to_rosetta(tx, Some("SUCCESS"), lookup_prev);
                    matches.push(serde_json::json!({
                        "block_identifier": block_id(&block),
                        "transaction": rtx
                    }));
                }
            }
        }
    }

    let total_count = matches.len();
    let offset = req.offset.unwrap_or(0);
    let limit = req.limit.unwrap_or(50).clamp(1, 200);
    let page: Vec<_> = matches.into_iter().skip(offset).take(limit).collect();
    let next_offset = if offset + page.len() < total_count {
        Some(offset + page.len())
    } else {
        None
    };

    Ok(Json(serde_json::json!({
        "transactions": page,
        "total_count": total_count,
        "next_offset": next_offset
    })))
}

#[derive(Deserialize)]
struct RosettaCallRequest {
    network_identifier: NetworkIdentifier,
    method: String,
    #[serde(default)]
    parameters: serde_json::Value,
}

async fn rosetta_call(Json(req): Json<RosettaCallRequest>) -> RResult<serde_json::Value> {
    validate_network(&req.network_identifier)?;
    match req.method.as_str() {
        "validate_address" => {
            let addr = req
                .parameters
                .get("address")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            match decode_address(addr) {
                Ok((scheme, hash)) => Ok(Json(serde_json::json!({
                    "result": {
                        "valid": true,
                        "scheme": scheme.slug(),
                        "algorithm": scheme.display_name(),
                        "security_family": scheme.security_family(),
                        "pubkey_hash": hash.to_hex()
                    },
                    "idempotent": true
                }))),
                Err(e) => Ok(Json(serde_json::json!({
                    "result": { "valid": false, "error": e.to_string() },
                    "idempotent": true
                }))),
            }
        }
        "estimate_fee" => {
            let scheme_str = req
                .parameters
                .get("scheme")
                .and_then(|v| v.as_str())
                .unwrap_or("ml-dsa-65");
            let scheme = SignatureScheme::parse_str(scheme_str)?;
            // Witness-discounted fee recommendation: 0.001 PQC baseline for ML-DSA-65, 0.002 PQC for 17KB SLH-DSA-128f.
            let fee_quanta = match scheme {
                SignatureScheme::SlhDsaShake128f => DEFAULT_FEE_QUANTA * 2,
                _ => DEFAULT_FEE_QUANTA,
            };
            Ok(Json(serde_json::json!({
                "result": {
                    "scheme": scheme.slug(),
                    "recommended_fee_quanta": fee_quanta,
                    "currency": pqc_currency()
                },
                "idempotent": true
            })))
        }
        other => Err(RosettaError::new(
            11,
            format!(
                "unsupported /rosetta/call method '{other}' (supported: validate_address, estimate_fee)"
            ),
            false,
        )),
    }
}

async fn construction_submit(
    State(state): State<Arc<NodeState>>,
    Json(req): Json<SubmitRequest>,
) -> RResult<serde_json::Value> {
    validate_network(&req.network_identifier)?;
    let tx = decode_signed_envelope(&req.signed_transaction)?;
    let (txid, _added) = state.submit_transaction(tx, None).await?;
    Ok(Json(serde_json::json!({
        "transaction_identifier": { "hash": txid.to_hex() }
    })))
}
