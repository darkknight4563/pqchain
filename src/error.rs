use thiserror::Error;

pub type Result<T> = std::result::Result<T, PqChainError>;

#[derive(Debug, Error)]
pub enum PqChainError {
    #[error("cryptography error: {0}")]
    Crypto(String),

    #[error("invalid address: {0}")]
    InvalidAddress(String),

    #[error("invalid transaction: {0}")]
    InvalidTransaction(String),

    #[error("invalid block: {0}")]
    InvalidBlock(String),

    #[error("insufficient funds: need {needed} quanta, available {available} quanta")]
    InsufficientFunds { needed: u64, available: u64 },

    #[error("UTXO not found: {0}")]
    UtxoNotFound(String),

    #[error("double spend detected for outpoint {0}")]
    DoubleSpend(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("network error: {0}")]
    Network(String),

    #[error("wallet error: {0}")]
    Wallet(String),

    #[error("rate limit exceeded: {0}")]
    RateLimited(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
