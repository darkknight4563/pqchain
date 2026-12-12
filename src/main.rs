use clap::{Parser, Subcommand};
use pqchain::api::start_rpc_server;
use pqchain::chain::{ChainConfig, TreasuryConfig, build_genesis_block_for_config};
use pqchain::crypto::{SignatureScheme, decode_address, run_crypto_benchmarks};
use pqchain::error::{PqChainError, Result};
use pqchain::faucet::FaucetConfig;
use pqchain::mining::{mine_block_template_parallel, resolve_mining_threads};
use pqchain::node::{NodeOptions, NodeState};
use pqchain::script::{PqScript, sha3_hash_lock};
use pqchain::spv::{SpvProof, verify_spv_proof};
use pqchain::stratum::{StratumConfig, run_stratum_miner_client};
use pqchain::types::{
    Block, COIN, DEFAULT_DIFFICULTY_BITS, HALVING_INTERVAL, Hash256, TARGET_BLOCK_TIME_SECS, Utxo,
    format_pqc,
};
use pqchain::wallet::{
    build_and_sign_transaction, create_wallet_with_mnemonic, export_wallet, import_wallet,
    list_wallets, load_wallet, restore_wallet_from_mnemonic,
};
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "pqchain",
    version,
    about = "Crypto-Agile Post-Quantum UTXO PoW Blockchain (ML-DSA-65 + SLH-DSA + ML-KEM-768 + SHA3-256 + BLAKE3)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Commands {
    /// Run a full post-quantum blockchain node (ML-KEM-768 P2P + HTTP RPC + Explorer + Wallet + Rosetta)
    Node {
        #[arg(long, default_value = "./data/node1")]
        data_dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:19001")]
        p2p: String,
        #[arg(long, default_value = "127.0.0.1:8081")]
        rpc: String,
        /// Peer P2P address(es) to connect to on startup (repeatable, or comma-separated via --peers)
        #[arg(long = "peer")]
        peers: Vec<String>,
        /// Optional comma-separated bootstrap peers (handy for Docker / VPS env vars)
        #[arg(long = "bootstrap-peers")]
        bootstrap_peers: Option<String>,
        /// Optional pq1... address for continuous background PoW mining
        #[arg(long)]
        mine: Option<String>,
        /// Optional JSON network config file (overrides emission/treasury/difficulty defaults)
        #[arg(long)]
        config: Option<PathBuf>,
        /// Network identifier (e.g. testnet, mainnet, devnet)
        #[arg(long, default_value = "testnet")]
        network: String,
        /// Initial PoW difficulty in leading zero bits
        #[arg(long, default_value_t = DEFAULT_DIFFICULTY_BITS)]
        difficulty: u32,
        /// Target block time in seconds for difficulty retargeting
        #[arg(long, default_value_t = TARGET_BLOCK_TIME_SECS)]
        target_block_time: u64,
        /// Initial block subsidy in PQC (default 50.0)
        #[arg(long, default_value_t = 50.0)]
        initial_reward_pqc: f64,
        /// Halving interval in blocks (default 210000)
        #[arg(long, default_value_t = HALVING_INTERVAL)]
        halving_interval: u64,
        /// Optional pq1... protocol treasury address (P2PQPKH or PQScript 2-of-3 Multisig vault)
        #[arg(long)]
        treasury_address: Option<String>,
        /// Treasury share of block subsidy in basis points (e.g. 1000 = 10%, max 2500 = 25%)
        #[arg(long, default_value_t = 0)]
        treasury_bps: u16,
        /// Block height after which the treasury split automatically sunsets to 0% (0 = no sunset)
        #[arg(long, default_value_t = 420_000)]
        treasury_sunset: u64,
        /// Keep difficulty fixed (handy for local multi-node devnet demos)
        #[arg(long, default_value_t = false)]
        fixed_difficulty: bool,
        /// Admin bearer token protecting mutating RPC endpoints (falls back to PQCHAIN_ADMIN_TOKEN env var)
        #[arg(long)]
        admin_token: Option<String>,
        /// Enable server-side dev hot-wallet RPC routes (/api/wallets*, /api/contracts*); OFF by default
        #[arg(long, default_value_t = false)]
        enable_dev_wallet: bool,
        /// Allow webhooks targeting private/loopback/link-local IPs; OFF by default (SSRF protection)
        #[arg(long, default_value_t = false)]
        allow_private_webhooks: bool,
        /// Passphrase to encrypt/decrypt node_identity.json at rest (falls back to PQCHAIN_NODE_KEY_PASSPHRASE)
        #[arg(long)]
        node_key_passphrase: Option<String>,
        /// Pin a P2P peer's ML-DSA-65 identity: `<addr>=<node_id>` (repeatable)
        #[arg(long = "pin-peer")]
        pin_peers: Vec<String>,
        /// Externally routable P2P host:port advertised to peers in Hello (for VPS/Docker seed nodes)
        #[arg(long)]
        advertise_p2p: Option<String>,
        /// Enable rate-limited testnet faucet backed by `<data-dir>/wallets/<name>.json`
        #[arg(long)]
        faucet_wallet: Option<String>,
        /// Fixed testnet faucet drip amount in PQC (default 5.0)
        #[arg(long, default_value_t = 5.0)]
        faucet_amount_pqc: f64,
        /// Per-address and per-IP faucet cooldown window in seconds (default 3600)
        #[arg(long, default_value_t = 3600)]
        faucet_cooldown_secs: u64,
        /// Number of CPU worker threads for built-in BLAKE3 mining (default 1; 0 = all CPU cores)
        #[arg(long, default_value_t = 1)]
        mine_threads: usize,
        /// Optional Stratum v1 TCP mining pool bind address (e.g. 0.0.0.0:3333; OFF by default)
        #[arg(long)]
        stratum: Option<String>,
        /// Pool payout pq1... address for Stratum v1 blocks (defaults to --mine address if omitted)
        #[arg(long)]
        stratum_address: Option<String>,
        /// Stratum v1 share difficulty in equivalent leading zero bits (default 22)
        #[arg(long, default_value_t = 22)]
        stratum_share_diff: u32,
    },

    /// Generate a deterministic public testnet/mainnet network config JSON and inspect its genesis hash
    InitNetwork {
        #[arg(long, default_value = "testnet")]
        name: String,
        #[arg(long, default_value = "./config/testnet.json")]
        out: PathBuf,
        #[arg(long, default_value_t = 16)]
        difficulty: u32,
        #[arg(long, default_value_t = 60)]
        target_block_time: u64,
        #[arg(long, default_value_t = 50.0)]
        initial_reward_pqc: f64,
        #[arg(long, default_value_t = HALVING_INTERVAL)]
        halving_interval: u64,
        #[arg(long)]
        treasury_address: Option<String>,
        #[arg(long, default_value_t = 1000)]
        treasury_bps: u16,
        #[arg(long, default_value_t = 420_000)]
        treasury_sunset: u64,
        #[arg(long, default_value_t = false)]
        fixed_difficulty: bool,
    },

    /// Manage local crypto-agile post-quantum wallets (ML-DSA-65 & SLH-DSA / SPHINCS+)
    Wallet {
        #[command(subcommand)]
        action: WalletAction,
    },

    /// Query balance, signature scheme, and UTXOs for any pq1... address from a running node
    Balance {
        #[arg(long)]
        address: String,
        #[arg(long, default_value = "http://127.0.0.1:8081")]
        node: String,
    },

    /// Build, sign (ML-DSA-65 or SLH-DSA), and broadcast a cross-scheme UTXO transaction
    Send {
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        /// Amount in PQC (e.g. 12.5)
        #[arg(long)]
        amount: f64,
        /// Fee in PQC (default 0.001)
        #[arg(long, default_value_t = 0.001)]
        fee: f64,
        #[arg(long, default_value = "./data/node1")]
        data_dir: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:8081")]
        node: String,
        /// Password for Argon2id-encrypted wallet file (falls back to PQCHAIN_WALLET_PASSWORD)
        #[arg(long)]
        password: Option<String>,
    },

    /// Mine one or more PoW blocks via a running node's RPC
    Mine {
        #[arg(long)]
        address: String,
        #[arg(long, default_value_t = 1)]
        blocks: usize,
        #[arg(long)]
        memo: Option<String>,
        #[arg(long, default_value = "http://127.0.0.1:8081")]
        node: String,
        /// Admin bearer token (falls back to PQCHAIN_ADMIN_TOKEN env var)
        #[arg(long)]
        admin_token: Option<String>,
    },

    /// Standalone multi-core BLAKE3 miner (via HTTP getblocktemplate/submitblock or Stratum v1 pool)
    Miner {
        /// Payout pq1... address (ML-DSA-65, SLH-DSA, or PQScript)
        #[arg(long)]
        address: String,
        /// Node HTTP RPC URL for getblocktemplate/submitblock mining (ignored when --stratum is set)
        #[arg(long, default_value = "https://seed1.pqchain.net")]
        node: String,
        /// Optional Stratum v1 pool URL (e.g. stratum+tcp://pool.pqchain.net:3333)
        #[arg(long)]
        stratum: Option<String>,
        /// Optional worker rig name appended to payout address in Stratum mode (e.g. rig1)
        #[arg(long, default_value = "worker1")]
        worker: String,
        /// Number of CPU mining threads (0 = auto-detect all available CPU cores)
        #[arg(long, default_value_t = 0)]
        threads: usize,
        /// Optional coinbase memo in HTTP template mode
        #[arg(long)]
        memo: Option<String>,
    },

    /// Query chain status, scheme UTXO distribution, and connected ML-KEM-768 peers
    Status {
        #[arg(long, default_value = "http://127.0.0.1:8081")]
        node: String,
    },

    /// Fetch and locally verify a compact SHA3-256 SPV Merkle inclusion proof for a confirmed tx
    SpvProof {
        #[arg(long)]
        txid: String,
        #[arg(long, default_value = "http://127.0.0.1:8081")]
        node: String,
    },

    /// Prune historical ML-DSA / SLH-DSA witness payloads while preserving SPV Merkle proofs
    Prune {
        /// Number of most-recent blocks to keep fully unpruned for reorg safety
        #[arg(long, default_value_t = 2)]
        keep_recent: u64,
        #[arg(long, default_value = "http://127.0.0.1:8081")]
        node: String,
        /// Admin bearer token (falls back to PQCHAIN_ADMIN_TOKEN env var)
        #[arg(long)]
        admin_token: Option<String>,
    },

    /// Benchmark ML-DSA-65, SLH-DSA-SHAKE-128f/128s, ML-KEM-768, and BLAKE3 performance
    Bench {
        #[arg(long, default_value_t = 12)]
        iterations: usize,
    },

    /// Build PQScript (P2PQSH) post-quantum smart contract addresses (multisig, timelock, HTLC)
    Contract {
        #[command(subcommand)]
        action: ContractAction,
    },
}

#[derive(Subcommand)]
enum ContractAction {
    /// Build a cross-family post-quantum M-of-N multisig contract address (e.g. ML-DSA + SLH-DSA)
    Multisig {
        #[arg(long)]
        threshold: u8,
        /// Comma-separated local wallet names (e.g. alice,bob,vault)
        #[arg(long)]
        wallets: String,
        #[arg(long, default_value = "./data/node1")]
        data_dir: PathBuf,
    },
    /// Build an absolute block-height CLTV timelock vault contract address
    Timelock {
        #[arg(long)]
        owner: String,
        #[arg(long)]
        unlock_height: u64,
        #[arg(long, default_value = "./data/node1")]
        data_dir: PathBuf,
    },
    /// Build a quantum-safe SHA3-256 Hashed Time-Locked Contract (HTLC) address
    Htlc {
        #[arg(long)]
        sender: String,
        #[arg(long)]
        recipient: String,
        #[arg(long)]
        secret: String,
        #[arg(long)]
        refund_height: u64,
        #[arg(long, default_value = "./data/node1")]
        data_dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum WalletAction {
    /// Generate a new post-quantum keypair backed by a 24-word BIP-39 recovery phrase
    New {
        #[arg(long)]
        name: String,
        /// Signature scheme: ml-dsa-65 (FIPS 204), slh-dsa-128f (FIPS 205 fast), or slh-dsa-128s (FIPS 205 vault)
        #[arg(long, default_value = "ml-dsa-65")]
        scheme: String,
        #[arg(long, default_value = "./data/node1")]
        data_dir: PathBuf,
        /// Password to encrypt the wallet secret key with Argon2id + ChaCha20-Poly1305 (falls back to PQCHAIN_WALLET_PASSWORD)
        #[arg(long)]
        password: Option<String>,
    },
    /// Deterministically restore a post-quantum wallet from a 24-word BIP-39 recovery phrase
    Restore {
        #[arg(long)]
        name: String,
        /// 24-word BIP-39 recovery phrase. Leave it out to type it into a hidden prompt instead
        /// (keeps it out of your shell history). Same phrase works in pqchain.net/wallet.
        #[arg(long)]
        mnemonic: Option<String>,
        /// Signature scheme: ml-dsa-65 (default), slh-dsa-128f, or slh-dsa-128s
        #[arg(long, default_value = "ml-dsa-65")]
        scheme: String,
        /// HD-PQ derivation account index (default 0)
        #[arg(long, default_value_t = 0)]
        account_index: u32,
        /// Optional BIP-39 passphrase (default empty)
        #[arg(long, default_value = "")]
        passphrase: String,
        #[arg(long, default_value = "./data/node1")]
        data_dir: PathBuf,
        /// Password to encrypt the restored wallet file on disk (falls back to PQCHAIN_WALLET_PASSWORD)
        #[arg(long)]
        password: Option<String>,
    },
    /// List wallets stored in data_dir
    List {
        #[arg(long, default_value = "./data/node1")]
        data_dir: PathBuf,
    },
    /// Show one wallet's address and where its file is
    Show {
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "./data/node1")]
        data_dir: PathBuf,
    },
    /// Save a portable, password-encrypted backup file of a wallet (use this for wallets made
    /// before 24-word phrases existed)
    Export {
        #[arg(long)]
        name: String,
        /// Where to write the backup file
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "./data/node1")]
        data_dir: PathBuf,
        /// Current wallet password, if it has one (falls back to PQCHAIN_WALLET_PASSWORD)
        #[arg(long)]
        password: Option<String>,
        /// Password for the backup file (prompted, hidden, if omitted)
        #[arg(long)]
        backup_password: Option<String>,
    },
    /// Import a backup made with `wallet export`, or a wallet .json copied from another data dir
    Import {
        #[arg(long)]
        file: PathBuf,
        /// Name to save it under (defaults to the name inside the file)
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = "./data/node1")]
        data_dir: PathBuf,
        /// Backup or wallet password, if it has one (prompted, hidden, if omitted on a terminal)
        #[arg(long)]
        password: Option<String>,
    },
}

fn stdin_is_tty() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal()
}

/// Read a secret from a hidden terminal prompt, or one line of stdin when it is piped.
fn read_secret(prompt: &str) -> Result<String> {
    if stdin_is_tty() {
        rpassword::prompt_password(prompt)
            .map_err(|e| PqChainError::Wallet(format!("prompt failed: {e}")))
    } else {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        Ok(line.trim_end_matches(['\r', '\n']).to_string())
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    if let Err(e) = run(cli).await {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Node {
            data_dir,
            p2p,
            rpc,
            mut peers,
            bootstrap_peers,
            mine,
            config: config_path,
            network,
            difficulty,
            target_block_time,
            initial_reward_pqc,
            halving_interval,
            treasury_address,
            treasury_bps,
            treasury_sunset,
            fixed_difficulty,
            admin_token,
            enable_dev_wallet,
            allow_private_webhooks,
            node_key_passphrase,
            pin_peers,
            advertise_p2p,
            faucet_wallet,
            faucet_amount_pqc,
            faucet_cooldown_secs,
            mine_threads,
            stratum,
            stratum_address,
            stratum_share_diff,
        } => {
            let mine = mine.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            if let Some(ref addr) = mine {
                decode_address(addr)?;
            }
            if let Some(csv) = bootstrap_peers {
                for p in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    peers.push(p.to_string());
                }
            }
            let resolved_admin_token = admin_token
                .or_else(|| std::env::var("PQCHAIN_ADMIN_TOKEN").ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let resolved_passphrase = node_key_passphrase
                .or_else(|| std::env::var("PQCHAIN_NODE_KEY_PASSPHRASE").ok())
                .filter(|s| !s.is_empty());
            let mut pinned_peers = std::collections::HashMap::new();
            for entry in pin_peers {
                let (addr, id) = entry.split_once('=').ok_or_else(|| {
                    PqChainError::Network(format!(
                        "invalid --pin-peer '{entry}': expected <addr>=<node_id>"
                    ))
                })?;
                pinned_peers.insert(addr.trim().to_string(), id.trim().to_string());
            }
            let faucet = faucet_wallet
                .map(|w| w.trim().to_string())
                .filter(|w| !w.is_empty())
                .map(|wallet_name| FaucetConfig {
                    wallet_name,
                    drip_amount_quanta: (faucet_amount_pqc.max(0.01) * COIN as f64).round() as u64,
                    cooldown_secs: faucet_cooldown_secs.max(1),
                    ..FaucetConfig::default()
                });
            let stratum_cfg = stratum
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(|listen_addr| -> Result<StratumConfig> {
                    let pool_address = stratum_address
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .or_else(|| mine.clone())
                        .ok_or_else(|| {
                            PqChainError::InvalidAddress(
                                "--stratum requires --stratum-address <pq1...> (or --mine <pq1...>)"
                                    .to_string(),
                            )
                        })?;
                    Ok(StratumConfig {
                        listen_addr,
                        pool_address,
                        share_difficulty_bits: stratum_share_diff,
                    })
                })
                .transpose()?;
            let options = NodeOptions {
                node_key_passphrase: resolved_passphrase,
                pinned_peers,
                admin_token: resolved_admin_token,
                enable_dev_wallet,
                allow_private_webhooks,
                advertise_p2p_addr: advertise_p2p.filter(|s| !s.trim().is_empty()),
                faucet,
                mining_threads: mine_threads,
                stratum: stratum_cfg,
                ..NodeOptions::default()
            };
            let chain_config = if let Some(path) = config_path {
                let raw = std::fs::read_to_string(&path)?;
                serde_json::from_str::<ChainConfig>(&raw)?
            } else {
                let treasury = match treasury_address {
                    Some(addr) if !addr.trim().is_empty() && treasury_bps > 0 => {
                        Some(TreasuryConfig {
                            address: addr,
                            share_bps: treasury_bps,
                            sunset_height: treasury_sunset,
                        })
                    }
                    _ => None,
                };
                ChainConfig {
                    network_name: network,
                    initial_difficulty_bits: difficulty,
                    target_block_time_secs: target_block_time,
                    fixed_difficulty,
                    initial_block_reward: (initial_reward_pqc * COIN as f64).round() as u64,
                    halving_interval,
                    treasury,
                    ..ChainConfig::default()
                }
            };
            chain_config.validate()?;
            let state =
                NodeState::new_with_options(data_dir, p2p, rpc, chain_config, mine, options)?;
            state.start_background_services(peers).await?;
            start_rpc_server(state).await?;
        }

        Commands::InitNetwork {
            name,
            out,
            difficulty,
            target_block_time,
            initial_reward_pqc,
            halving_interval,
            treasury_address,
            treasury_bps,
            treasury_sunset,
            fixed_difficulty,
        } => {
            let treasury = match treasury_address {
                Some(addr) if !addr.trim().is_empty() && treasury_bps > 0 => Some(TreasuryConfig {
                    address: addr,
                    share_bps: treasury_bps,
                    sunset_height: treasury_sunset,
                }),
                _ => None,
            };
            let cfg = ChainConfig {
                network_name: name,
                initial_difficulty_bits: difficulty,
                target_block_time_secs: target_block_time,
                fixed_difficulty,
                initial_block_reward: (initial_reward_pqc * COIN as f64).round() as u64,
                halving_interval,
                treasury,
                ..ChainConfig::default()
            };
            cfg.validate()?;
            if let Some(parent) = out.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&out, serde_json::to_string_pretty(&cfg)?)?;
            let genesis = build_genesis_block_for_config(&cfg);
            println!("Wrote deterministic network config to {}", out.display());
            println!("  Network      : {}", cfg.network_name);
            println!("  Genesis Hash : {}", genesis.hash());
            println!(
                "  Emission     : {} / block, halving every {} blocks (cap {:.0} PQC)",
                format_pqc(cfg.initial_block_reward),
                cfg.halving_interval,
                (cfg.max_supply_quanta() as f64) / (COIN as f64)
            );
            if let Some(ref t) = cfg.treasury {
                println!(
                    "  Treasury     : {:.2}% -> {} (sunset height {})",
                    t.share_bps as f64 / 100.0,
                    t.address,
                    t.sunset_height
                );
            } else {
                println!("  Treasury     : 0% (100% pure PoW to miners)");
            }
        }

        Commands::Wallet { action } => match action {
            WalletAction::New {
                name,
                scheme,
                data_dir,
                password,
            } => {
                let parsed_scheme = SignatureScheme::parse_str(&scheme)?;
                let pass = password
                    .or_else(|| std::env::var("PQCHAIN_WALLET_PASSWORD").ok())
                    .filter(|s| !s.is_empty());
                let (wf, mnemonic) =
                    create_wallet_with_mnemonic(&data_dir, &name, parsed_scheme, pass.as_deref())?;
                println!(
                    "Created encrypted post-quantum wallet '{}' (Argon2id + ChaCha20-Poly1305)",
                    wf.name
                );
                println!(
                    "  Scheme     : {} (v0x{:02x})",
                    wf.algorithm,
                    wf.scheme.version_byte()
                );
                println!("  Family     : {}", wf.security_family);
                println!("  Address    : {}", wf.address);
                println!("  Pubkey Hash: {}", wf.pubkey_hash);
                println!("  HD Path    : m/pq-bip39/{}/0", wf.scheme.version_byte());
                println!(
                    "  Footprint  : pk={} B, sk={} B, sig={} B",
                    wf.scheme.pk_len(),
                    wf.scheme.sk_len(),
                    wf.scheme.sig_len()
                );
                println!();
                println!(
                    "========================================================================="
                );
                println!("  24-WORD BIP-39 RECOVERY PHRASE (WRITE THIS DOWN OFFLINE — SHOWN ONCE)");
                println!(
                    "========================================================================="
                );
                println!("  {mnemonic}");
                println!(
                    "========================================================================="
                );
                println!(
                    "  Restore this EXACT same address anytime via `pqchain wallet restore` or https://pqchain.net/wallet"
                );
            }
            WalletAction::Restore {
                name,
                mnemonic,
                scheme,
                account_index,
                passphrase,
                data_dir,
                password,
            } => {
                let parsed_scheme = SignatureScheme::parse_str(&scheme)?;
                let mnemonic = match mnemonic {
                    Some(m) => m,
                    None => read_secret("Enter your 24-word recovery phrase (hidden): ")?,
                };
                let pass = password
                    .or_else(|| std::env::var("PQCHAIN_WALLET_PASSWORD").ok())
                    .filter(|s| !s.is_empty());
                let wf = restore_wallet_from_mnemonic(
                    &data_dir,
                    &name,
                    &mnemonic,
                    parsed_scheme,
                    account_index,
                    &passphrase,
                    pass.as_deref(),
                )?;
                println!(
                    "Restored encrypted post-quantum wallet '{}' from 24-word BIP-39 phrase",
                    wf.name
                );
                println!(
                    "  Scheme     : {} (v0x{:02x})",
                    wf.algorithm,
                    wf.scheme.version_byte()
                );
                println!("  Address    : {}", wf.address);
                println!(
                    "  HD Path    : m/pq-bip39/{}/{}",
                    wf.scheme.version_byte(),
                    account_index
                );
            }
            WalletAction::Show { name, data_dir } => {
                let wf = load_wallet(&data_dir, &name)?;
                println!("Wallet '{}'", wf.name);
                println!(
                    "  Scheme     : {} (v0x{:02x})",
                    wf.algorithm,
                    wf.scheme.version_byte()
                );
                println!("  Address    : {}", wf.address);
                println!("  Created    : {}", wf.created_at_utc);
                println!(
                    "  File       : {}",
                    pqchain::wallet::wallet_dir(&data_dir)
                        .join(format!("{}.json", wf.name))
                        .display()
                );
                println!(
                    "  Tip        : no 24-word phrase for this wallet? Back it up with `pqchain wallet export --name {} --out <file>`",
                    wf.name
                );
            }
            WalletAction::Export {
                name,
                out,
                data_dir,
                password,
                backup_password,
            } => {
                let current = password
                    .or_else(|| std::env::var("PQCHAIN_WALLET_PASSWORD").ok())
                    .filter(|s| !s.is_empty());
                let backup_pw = match backup_password.filter(|s| !s.is_empty()) {
                    Some(p) => p,
                    None => {
                        let p = read_secret("Choose a password for the backup file: ")?;
                        if stdin_is_tty() && read_secret("Repeat password: ")? != p {
                            return Err(PqChainError::Wallet(
                                "passwords did not match".to_string(),
                            ));
                        }
                        p
                    }
                };
                let wf = export_wallet(&data_dir, &name, current.as_deref(), &backup_pw, &out)?;
                println!(
                    "Wrote encrypted backup of '{}' to {}",
                    wf.name,
                    out.display()
                );
                println!("  Address    : {}", wf.address);
                println!(
                    "  Restore on any machine with: pqchain wallet import --file <backup file>"
                );
            }
            WalletAction::Import {
                file,
                name,
                data_dir,
                password,
            } => {
                let pass = match password
                    .or_else(|| std::env::var("PQCHAIN_WALLET_PASSWORD").ok())
                    .filter(|s| !s.is_empty())
                {
                    Some(p) => Some(p),
                    None if stdin_is_tty() => {
                        Some(read_secret("Backup password (press Enter if none): ")?)
                            .filter(|s| !s.is_empty())
                    }
                    None => None,
                };
                let wf = import_wallet(&data_dir, &file, name.as_deref(), pass.as_deref())?;
                println!("Imported wallet '{}' into {}", wf.name, data_dir.display());
                println!("  Address    : {}", wf.address);
            }
            WalletAction::List { data_dir } => {
                let wallets = list_wallets(&data_dir)?;
                if wallets.is_empty() {
                    println!("No wallets found in {}", data_dir.display());
                } else {
                    for w in wallets {
                        println!(
                            "{} | {:12} | {} | {}",
                            w.name, w.scheme_slug, w.address, w.security_family
                        );
                    }
                }
            }
        },

        Commands::Balance { address, node } => {
            decode_address(&address)?;
            let url = format!("{}/api/address/{}", node.trim_end_matches('/'), address);
            let resp: serde_json::Value = reqwest::get(&url)
                .await
                .map_err(|e| PqChainError::Network(e.to_string()))?
                .json()
                .await
                .map_err(|e| PqChainError::Network(e.to_string()))?;
            if let Some(err) = resp.get("error") {
                return Err(PqChainError::Network(err.to_string()));
            }
            println!("Address : {}", resp["address"].as_str().unwrap_or(&address));
            println!(
                "Scheme  : {} ({})",
                resp["algorithm"].as_str().unwrap_or("unknown"),
                resp["security_family"].as_str().unwrap_or("")
            );
            println!(
                "Balance : {} ({} quanta)",
                resp["balance_formatted"].as_str().unwrap_or("0"),
                resp["balance_quanta"].as_u64().unwrap_or(0)
            );
            println!("UTXOs   : {}", resp["utxo_count"].as_u64().unwrap_or(0));
        }

        Commands::Send {
            from,
            to,
            amount,
            fee,
            data_dir,
            node,
            password,
        } => {
            let wf = load_wallet(&data_dir, &from)?;
            let pass = password
                .or_else(|| std::env::var("PQCHAIN_WALLET_PASSWORD").ok())
                .filter(|s| !s.is_empty());
            let kp = wf.to_keypair_with_password(pass.as_deref())?;
            let (dest_scheme, _) = decode_address(&to)?;
            let base = node.trim_end_matches('/');

            let addr_url = format!("{base}/api/address/{}", wf.address);
            let addr_resp: serde_json::Value = reqwest::get(&addr_url)
                .await
                .map_err(|e| PqChainError::Network(e.to_string()))?
                .json()
                .await
                .map_err(|e| PqChainError::Network(e.to_string()))?;
            if let Some(err) = addr_resp.get("error") {
                return Err(PqChainError::Network(err.to_string()));
            }

            let utxos: Vec<Utxo> = serde_json::from_value(addr_resp["utxos"].clone())?;
            let amount_quanta = (amount * COIN as f64).round() as u64;
            let fee_quanta = (fee * COIN as f64).round() as u64;

            let tx = build_and_sign_transaction(&kp, &utxos, &to, amount_quanta, fee_quanta)?;
            let raw_bytes = tx.raw_byte_size();

            let client = reqwest::Client::new();
            let submit_resp: serde_json::Value = client
                .post(format!("{base}/api/tx"))
                .json(&tx)
                .send()
                .await
                .map_err(|e| PqChainError::Network(e.to_string()))?
                .json()
                .await
                .map_err(|e| PqChainError::Network(e.to_string()))?;
            if let Some(err) = submit_resp.get("error") {
                return Err(PqChainError::InvalidTransaction(err.to_string()));
            }

            println!("Broadcast crypto-agile post-quantum transaction!");
            println!(
                "  TXID     : {}",
                submit_resp["txid"].as_str().unwrap_or("")
            );
            println!(
                "  From     : {} ({}, {})",
                wf.name,
                wf.scheme.slug(),
                wf.address
            );
            println!("  To       : {} ({})", to, dest_scheme.slug());
            println!(
                "  Amount   : {} (fee {})",
                format_pqc(amount_quanta),
                format_pqc(fee_quanta)
            );
            println!(
                "  Size     : {} bytes (including {} witness)",
                raw_bytes,
                wf.scheme.slug()
            );
        }

        Commands::Mine {
            address,
            blocks,
            memo,
            node,
            admin_token,
        } => {
            decode_address(&address)?;
            let token = admin_token
                .or_else(|| std::env::var("PQCHAIN_ADMIN_TOKEN").ok())
                .filter(|s| !s.trim().is_empty());
            let client = reqwest::Client::new();
            let mut req = client
                .post(format!("{}/api/mine", node.trim_end_matches('/')))
                .json(&serde_json::json!({
                    "address": address,
                    "blocks": blocks,
                    "memo": memo,
                }));
            if let Some(tok) = token {
                req = req.bearer_auth(tok);
            }
            let resp: serde_json::Value = req
                .send()
                .await
                .map_err(|e| PqChainError::Network(e.to_string()))?
                .json()
                .await
                .map_err(|e| PqChainError::Network(e.to_string()))?;
            if let Some(err) = resp.get("error") {
                return Err(PqChainError::InvalidBlock(err.to_string()));
            }
            println!(
                "Mined {} block(s) to {}:",
                resp["mined_count"].as_u64().unwrap_or(0),
                address
            );
            if let Some(arr) = resp["blocks"].as_array() {
                for b in arr {
                    println!(
                        "  #{} | hash={} | txs={} | diff={}b | size={}B",
                        b["height"],
                        b["hash"],
                        b["tx_count"],
                        b["difficulty_bits"],
                        b["size_bytes"]
                    );
                }
            }
        }

        Commands::Miner {
            address,
            node,
            stratum,
            worker,
            threads,
            memo,
        } => {
            decode_address(&address)?;
            if let Some(stratum_url) = stratum.filter(|s| !s.trim().is_empty()) {
                run_stratum_miner_client(&stratum_url, &address, &worker, threads).await?;
                return Ok(());
            }

            let base = node.trim_end_matches('/').to_string();
            let thread_count = resolve_mining_threads(threads);
            let client = reqwest::Client::new();
            println!(
                "PQChain Multi-Core BLAKE3 Miner ({thread_count} thread(s)) -> {base} (payout: {address})"
            );

            loop {
                let tpl_resp = client
                    .post(format!("{base}/api/mining/template"))
                    .json(&serde_json::json!({
                        "address": address,
                        "memo": memo.clone().unwrap_or_else(|| format!("pqchain-miner/{worker}")),
                    }))
                    .send()
                    .await
                    .map_err(|e| PqChainError::Network(e.to_string()))?;

                if !tpl_resp.status().is_success() {
                    let err_txt = tpl_resp.text().await.unwrap_or_default();
                    eprintln!("Template fetch failed: {err_txt}; retrying in 3s...");
                    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                    continue;
                }
                let tpl_json: serde_json::Value = tpl_resp
                    .json()
                    .await
                    .map_err(|e| PqChainError::Network(e.to_string()))?;
                let template: Block = serde_json::from_value(tpl_json["block"].clone())?;
                let height = template.header.height;
                let prev_hash_str = template.header.prev_hash.to_hex();
                let diff_bits = template.header.difficulty_bits();

                println!(
                    "Mining block #{height} (diff={diff_bits} bits, txs={}, threads={thread_count})...",
                    template.transactions.len()
                );

                let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let watch_cancel = std::sync::Arc::clone(&cancel);
                let watch_client = client.clone();
                let watch_url = format!("{base}/api/status");
                let expected_tip = prev_hash_str.clone();
                let watcher = tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                        if watch_cancel.load(std::sync::atomic::Ordering::Relaxed) {
                            break;
                        }
                        if let Ok(r) = watch_client.get(&watch_url).send().await
                            && let Ok(v) = r.json::<serde_json::Value>().await
                            && let Some(tip) = v["chain"]["tip_hash"].as_str()
                            && tip != expected_tip
                        {
                            watch_cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                            break;
                        }
                    }
                });

                let mine_cancel = std::sync::Arc::clone(&cancel);
                let solved = tokio::task::spawn_blocking(move || {
                    mine_block_template_parallel(
                        template,
                        thread_count,
                        Some(mine_cancel.as_ref()),
                        None,
                    )
                })
                .await
                .map_err(|e| PqChainError::Network(format!("miner thread join error: {e}")))?;

                cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                watcher.abort();

                let Some((block, stats)) = solved else {
                    println!("Tip advanced on network; refreshing template...");
                    continue;
                };

                let submit_resp = client
                    .post(format!("{base}/api/mining/submit"))
                    .json(&block)
                    .send()
                    .await
                    .map_err(|e| PqChainError::Network(e.to_string()))?;
                let status = submit_resp.status();
                let body: serde_json::Value = submit_resp
                    .json()
                    .await
                    .unwrap_or_else(|_| serde_json::json!({}));
                if status.is_success() {
                    println!(
                        "ACCEPTED block #{height} hash={} ({:.2} MH/s across {} threads, {} hashes in {} ms)",
                        body["hash"].as_str().unwrap_or(""),
                        stats.hashrate_hps / 1_000_000.0,
                        stats.threads,
                        stats.hashes,
                        stats.elapsed_ms,
                    );
                } else {
                    eprintln!("Block #{height} rejected ({status}): {body}");
                }
            }
        }

        Commands::Status { node } => {
            let base = node.trim_end_matches('/');
            let status: serde_json::Value = reqwest::get(format!("{base}/api/status"))
                .await
                .map_err(|e| PqChainError::Network(e.to_string()))?
                .json()
                .await
                .map_err(|e| PqChainError::Network(e.to_string()))?;
            println!("{}", serde_json::to_string_pretty(&status)?);
        }

        Commands::SpvProof { txid, node } => {
            let parsed = Hash256::from_hex(&txid)
                .map_err(|e| PqChainError::InvalidTransaction(format!("invalid txid: {e}")))?;
            let url = format!("{}/api/spv/proof/{}", node.trim_end_matches('/'), parsed);
            let raw: serde_json::Value = reqwest::get(&url)
                .await
                .map_err(|e| PqChainError::Network(e.to_string()))?
                .json()
                .await
                .map_err(|e| PqChainError::Network(e.to_string()))?;
            if let Some(err) = raw.get("error") {
                return Err(PqChainError::UtxoNotFound(err.to_string()));
            }
            let proof: SpvProof = serde_json::from_value(raw)?;
            // Light-client local verification (zero full-block or PQ signature download required!)
            let verified = verify_spv_proof(&proof)?;
            println!("SPV Light-Client Verification: VALID");
            println!("  TXID             : {}", verified.txid);
            println!(
                "  Block            : #{} ({})",
                verified.block_height, verified.block_hash
            );
            println!("  Confirmations    : {}", proof.confirmations);
            println!(
                "  PoW Verified     : {} leading zero bits (required {})",
                verified.pow_leading_zero_bits, verified.required_difficulty_bits
            );
            println!("  SHA3 Merkle Root : {}", verified.computed_merkle_root);
            println!(
                "  Proof Footprint  : {} bytes ({} Merkle hops, witness_pruned={})",
                verified.proof_size_bytes, verified.proof_steps, proof.witness_pruned
            );
        }

        Commands::Prune {
            keep_recent,
            node,
            admin_token,
        } => {
            let token = admin_token
                .or_else(|| std::env::var("PQCHAIN_ADMIN_TOKEN").ok())
                .filter(|s| !s.trim().is_empty());
            let client = reqwest::Client::new();
            let mut req = client
                .post(format!("{}/api/prune", node.trim_end_matches('/')))
                .json(&serde_json::json!({ "keep_recent_blocks": keep_recent }));
            if let Some(tok) = token {
                req = req.bearer_auth(tok);
            }
            let resp: serde_json::Value = req
                .send()
                .await
                .map_err(|e| PqChainError::Network(e.to_string()))?
                .json()
                .await
                .map_err(|e| PqChainError::Network(e.to_string()))?;
            if let Some(err) = resp.get("error") {
                return Err(PqChainError::Storage(err.to_string()));
            }
            println!("Historical PQ Witness Pruning Complete:");
            println!("  Cutoff Height  : <= #{}", resp["cutoff_height"]);
            println!("  Blocks Pruned  : {}", resp["blocks_pruned"]);
            println!("  Inputs Pruned  : {}", resp["inputs_pruned"]);
            println!(
                "  Chain Footprint: {} B -> {} B (saved {} B, {:.1}%)",
                resp["bytes_before"],
                resp["bytes_after"],
                resp["bytes_saved"],
                resp["savings_percent"].as_f64().unwrap_or(0.0)
            );
        }

        Commands::Bench { iterations } => {
            println!(
                "Running crypto-agile post-quantum benchmarks (base {iterations} iterations)..."
            );
            let report = run_crypto_benchmarks(iterations)?;
            println!("\n=== PQChain v2 Crypto-Agility Benchmark Report ===");
            println!(
                "{:<36} | {:>6} | {:>7} | {:>8} | {:>9} | {:>9}",
                "Signature Algorithm", "PK (B)", "Sig (B)", "KeyGen", "Sign", "Verify"
            );
            println!("{}", "-".repeat(90));
            for s in &report.signatures {
                println!(
                    "{:<36} | {:>6} | {:>7} | {:>6.3} ms | {:>6.3} ms | {:>6.3} ms",
                    s.display_name, s.pk_bytes, s.sig_bytes, s.keygen_ms, s.sign_ms, s.verify_ms
                );
            }
            println!("{}", "-".repeat(90));
            println!(
                "P2P Key Exchange : {:8.3} ms  (ML-KEM-768: ek={} B, ct={} B)",
                report.ml_kem_handshake_ms, report.ml_kem_ek_bytes, report.ml_kem_ct_bytes
            );
            println!(
                "BLAKE3-256 PoW   : {:10.0} H/s (single thread)",
                report.blake3_hashes_per_sec
            );
        }

        Commands::Contract { action } => match action {
            ContractAction::Multisig {
                threshold,
                wallets,
                data_dir,
            } => {
                let mut keys = Vec::new();
                for name in wallets.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let wf = load_wallet(&data_dir, name)?;
                    keys.push((wf.scheme, wf.public_key_bytes()?));
                }
                let total = keys.len();
                let script = PqScript::multisig(threshold, keys)?;
                let script_json = serde_json::to_string(&script)?;
                println!("PQScript Cross-Family {threshold}-of-{total} Multisig Contract");
                println!("  Address     : {}", script.address());
                println!("  Script Hash : {}", script.script_hash());
                println!("  Disassembly :");
                for line in script.disassemble() {
                    println!("    {line}");
                }
                println!("  Redeem JSON : {script_json}");
            }
            ContractAction::Timelock {
                owner,
                unlock_height,
                data_dir,
            } => {
                let wf = load_wallet(&data_dir, &owner)?;
                let script = PqScript::timelock(unlock_height, wf.scheme, wf.public_key_bytes()?)?;
                println!("PQScript CLTV Timelock Vault (unlocks at height >= {unlock_height})");
                println!("  Address     : {}", script.address());
                println!("  Script Hash : {}", script.script_hash());
                println!("  Disassembly :");
                for line in script.disassemble() {
                    println!("    {line}");
                }
            }
            ContractAction::Htlc {
                sender,
                recipient,
                secret,
                refund_height,
                data_dir,
            } => {
                let s_wf = load_wallet(&data_dir, &sender)?;
                let r_wf = load_wallet(&data_dir, &recipient)?;
                let secret_hash = sha3_hash_lock(secret.as_bytes());
                let script = PqScript::htlc(
                    secret_hash,
                    r_wf.scheme,
                    r_wf.public_key_bytes()?,
                    refund_height,
                    s_wf.scheme,
                    s_wf.public_key_bytes()?,
                )?;
                println!("PQScript SHA3-256 HTLC Contract");
                println!("  Address      : {}", script.address());
                println!("  Script Hash  : {}", script.script_hash());
                println!("  SHA3 HashLock: {}", secret_hash);
                println!("  Refund Height: >= {refund_height}");
                println!("  Disassembly  :");
                for line in script.disassemble() {
                    println!("    {line}");
                }
            }
        },
    }
    Ok(())
}
