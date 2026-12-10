use crate::crypto::{
    ML_DSA_65_PK_LEN, PQ_P2P_HANDSHAKE_CTX, SignatureScheme, aead_decrypt, aead_encrypt,
    compute_p2p_handshake_transcript, derive_node_id, derive_p2p_keys, kem_decaps, kem_encaps,
    kem_keygen, p2p_handshake_signing_payload, verify_signature_with_context,
};
use crate::error::{PqChainError, Result};
use crate::node::{MAX_PEERS_PER_GOSSIP, NodeState};
use crate::types::{Block, BlockHeader, Hash256, PROTOCOL_VERSION, Transaction, U256};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

/// Bounded P2P frame cap (reduced from 32 MiB to 8 MiB now that delta sync replaces full-chain frames).
pub const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;
/// Maximum headers returned in a single `Headers` message during headers-first IBD.
pub const MAX_HEADERS_PER_MSG: usize = 500;
/// Maximum full blocks requested or delivered in a single delta-sync `Blocks` frame.
pub const MAX_BLOCKS_PER_BATCH: usize = 32;
const MAX_LOCATOR_HASHES: usize = 64;
const MAX_FORK_BUFFER_BLOCKS: usize = 2048;
const HANDSHAKE_TIMEOUT_SECS: u64 = 10;
const MISBEHAVIOR_BAN_THRESHOLD: u32 = 100;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerInfo {
    pub peer_id: String,
    pub remote_addr: String,
    pub listen_addr: String,
    pub rpc_addr: String,
    pub height: u64,
    pub transport_security: String,
    pub authenticated: bool,
    pub identity_public_key_hex: String,
    pub connected_at_utc: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum P2pMessage {
    /// Step 1 of authenticated handshake (sent at AEAD counter 0 right after ML-KEM-768 KEX).
    HandshakeIdentity {
        node_id: String,
        identity_pk: Vec<u8>,
        protocol_version: u32,
        genesis_hash: Hash256,
    },
    /// Step 2 of authenticated handshake (sent at AEAD counter 1): ML-DSA-65 signature over the
    /// domain-separated transcript hash binding both KEM messages, genesis, protocol version, and both node IDs.
    HandshakeAuth {
        signature: Vec<u8>,
    },
    Hello {
        node_id: String,
        listen_addr: String,
        rpc_addr: String,
        height: u64,
        total_work: String,
        tip_hash: Hash256,
        genesis_hash: Hash256,
    },
    /// Headers-first IBD: request up to `MAX_HEADERS_PER_MSG` headers after the highest matching locator hash.
    GetHeaders {
        locator_hashes: Vec<Hash256>,
        stop_hash: Hash256,
    },
    /// Headers-first IBD response: consecutive PoW-verifiable block headers (never full block bodies).
    Headers(Vec<BlockHeader>),
    /// Delta-sync body request: fetch up to `MAX_BLOCKS_PER_BATCH` full blocks by hash.
    GetBlocksByHash(Vec<Hash256>),
    /// Delta-sync body response: bounded batch of at most `MAX_BLOCKS_PER_BATCH` blocks.
    Blocks(Vec<Block>),
    GetPeers,
    Peers(Vec<String>),
    NewBlock(Block),
    NewTx(Transaction),
    Ping(u64),
    Pong(u64),
}

pub async fn write_raw_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<()> {
    let len: u32 = payload
        .len()
        .try_into()
        .map_err(|_| PqChainError::Network("frame exceeds u32 length".to_string()))?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_raw_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(PqChainError::Network(format!(
            "invalid P2P frame length: {len}"
        )));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Perform an ephemeral ML-KEM-768 (NIST FIPS 203) post-quantum key exchange over TCP,
/// returning directional ChaCha20-Poly1305 AEAD keys `(send_key, recv_key)` and both
/// raw KEM messages `(ek_bytes, ct_bytes)` for ML-DSA-65 transcript authentication.
async fn perform_ml_kem_handshake(
    stream: &mut TcpStream,
    is_initiator: bool,
) -> Result<([u8; 32], [u8; 32], Vec<u8>, Vec<u8>)> {
    let (shared_secret, ek_bytes, ct_bytes) = if is_initiator {
        let ek_bytes = read_raw_frame(stream).await?;
        let (ss, ct_bytes) = kem_encaps(&ek_bytes)?;
        write_raw_frame(stream, &ct_bytes).await?;
        (ss, ek_bytes, ct_bytes)
    } else {
        let (ek_bytes, dk) = kem_keygen()?;
        write_raw_frame(stream, &ek_bytes).await?;
        let ct_bytes = read_raw_frame(stream).await?;
        let ss = kem_decaps(&dk, &ct_bytes)?;
        (ss, ek_bytes, ct_bytes)
    };
    let (send_key, recv_key) = derive_p2p_keys(&shared_secret, is_initiator);
    Ok((send_key, recv_key, ek_bytes, ct_bytes))
}

async fn write_aead_msg<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    send_key: &[u8; 32],
    counter: u64,
    msg: &P2pMessage,
) -> Result<()> {
    let plaintext = serde_json::to_vec(msg)?;
    let ciphertext = aead_encrypt(send_key, counter, &plaintext)?;
    write_raw_frame(writer, &ciphertext).await
}

async fn read_aead_msg<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    recv_key: &[u8; 32],
    counter: u64,
) -> Result<P2pMessage> {
    let ciphertext = read_raw_frame(reader).await?;
    let plaintext = aead_decrypt(recv_key, counter, &ciphertext)?;
    let msg: P2pMessage = serde_json::from_slice(&plaintext)?;
    Ok(msg)
}

pub async fn start_p2p_listener(state: Arc<NodeState>) -> Result<()> {
    let listener = TcpListener::bind(&state.p2p_listen_addr).await?;
    info!(
        addr = %state.p2p_listen_addr,
        node_id = %state.node_id,
        "P2P listener started (ML-KEM-768 + ML-DSA-65 Auth + ChaCha20-Poly1305)"
    );

    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, remote)) => {
                    if state.is_ip_banned(remote.ip()).await {
                        debug!(peer = %remote, "dropping inbound connection from banned IP");
                        drop(stream);
                        continue;
                    }
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
                        let remote_str = remote.to_string();
                        if let Err(e) = handle_peer_connection(
                            st,
                            stream,
                            remote_str.clone(),
                            Some(remote.ip()),
                            false,
                        )
                        .await
                        {
                            debug!(peer = %remote_str, error = %e, "inbound peer session ended");
                        }
                    });
                }
                Err(e) => {
                    warn!(error = %e, "P2P accept error");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    });

    Ok(())
}

pub async fn connect_to_peer(state: Arc<NodeState>, peer_addr: String) -> Result<()> {
    if let Ok(sock) = peer_addr.parse::<SocketAddr>()
        && state.is_ip_banned(sock.ip()).await
    {
        return Err(PqChainError::Network(format!(
            "refusing outbound connection to banned peer IP {}",
            sock.ip()
        )));
    }
    let stream = TcpStream::connect(&peer_addr).await.map_err(|e| {
        PqChainError::Network(format!("failed to connect to peer {peer_addr}: {e}"))
    })?;
    let remote_ip = stream.peer_addr().ok().map(|s| s.ip());
    if let Some(ip) = remote_ip
        && state.is_ip_banned(ip).await
    {
        return Err(PqChainError::Network(format!(
            "refusing outbound connection to banned peer IP {ip}"
        )));
    }
    info!(peer = %peer_addr, "connected to outbound P2P peer");

    tokio::spawn(async move {
        if let Err(e) =
            handle_peer_connection(state, stream, peer_addr.clone(), remote_ip, true).await
        {
            debug!(peer = %peer_addr, error = %e, "outbound peer session ended");
        }
    });
    Ok(())
}

async fn handle_peer_connection(
    state: Arc<NodeState>,
    mut stream: TcpStream,
    remote_addr: String,
    remote_ip: Option<IpAddr>,
    is_initiator: bool,
) -> Result<()> {
    let my_genesis = state.chain.read().await.genesis().hash();

    // 1. Ephemeral ML-KEM-768 key exchange (bounded by handshake timeout).
    let (send_key, recv_key, ek_bytes, ct_bytes) = tokio::time::timeout(
        Duration::from_secs(HANDSHAKE_TIMEOUT_SECS),
        perform_ml_kem_handshake(&mut stream, is_initiator),
    )
    .await
    .map_err(|_| PqChainError::Network("ML-KEM-768 handshake timed out".to_string()))??;

    let (mut reader, mut writer) = stream.into_split();

    // 2. Authenticated ML-DSA-65 identity & transcript verification inside AEAD (frames 0 & 1).
    let my_identity_msg = P2pMessage::HandshakeIdentity {
        node_id: state.node_id.clone(),
        identity_pk: state.node_identity.keypair.public_key.clone(),
        protocol_version: PROTOCOL_VERSION,
        genesis_hash: my_genesis,
    };

    let (_, peer_id_msg) =
        tokio::time::timeout(Duration::from_secs(HANDSHAKE_TIMEOUT_SECS), async {
            tokio::try_join!(
                write_aead_msg(&mut writer, &send_key, 0, &my_identity_msg),
                read_aead_msg(&mut reader, &recv_key, 0),
            )
        })
        .await
        .map_err(|_| PqChainError::Network("P2P identity exchange timed out".to_string()))??;

    let (peer_node_id, peer_identity_pk) = match peer_id_msg {
        P2pMessage::HandshakeIdentity {
            node_id,
            identity_pk,
            protocol_version,
            genesis_hash,
        } => {
            if protocol_version != PROTOCOL_VERSION {
                return Err(PqChainError::Network(format!(
                    "protocol version mismatch: expected {PROTOCOL_VERSION}, got {protocol_version}"
                )));
            }
            if genesis_hash != my_genesis {
                warn!(peer = %remote_addr, "disconnecting peer with mismatched genesis block during handshake");
                return Err(PqChainError::Network("genesis hash mismatch".to_string()));
            }
            if identity_pk.len() != ML_DSA_65_PK_LEN {
                return Err(PqChainError::Crypto(format!(
                    "invalid peer ML-DSA-65 identity public key length: {}",
                    identity_pk.len()
                )));
            }
            let derived = derive_node_id(&identity_pk);
            if derived != node_id {
                return Err(PqChainError::Crypto(format!(
                    "peer node_id mismatch: claimed {node_id}, derived {derived}"
                )));
            }
            if let Some(expected_pinned) = state.expected_pinned_peer(&remote_addr)
                && expected_pinned != node_id
            {
                warn!(
                    peer = %remote_addr,
                    expected = %expected_pinned,
                    got = %node_id,
                    "rejecting peer whose ML-DSA-65 identity does not match pinned node_id"
                );
                return Err(PqChainError::Crypto(format!(
                    "pinned peer mismatch for {remote_addr}: expected {expected_pinned}, got {node_id}"
                )));
            }
            (node_id, identity_pk)
        }
        _ => {
            return Err(PqChainError::Network(
                "expected HandshakeIdentity as first encrypted P2P message".to_string(),
            ));
        }
    };

    let (initiator_id, responder_id) = if is_initiator {
        (state.node_id.as_str(), peer_node_id.as_str())
    } else {
        (peer_node_id.as_str(), state.node_id.as_str())
    };
    let transcript = compute_p2p_handshake_transcript(
        &ek_bytes,
        &ct_bytes,
        &my_genesis,
        PROTOCOL_VERSION,
        initiator_id,
        responder_id,
    );
    let my_sig = state
        .node_identity
        .sign_handshake_transcript(&transcript, is_initiator)?;
    let my_auth_msg = P2pMessage::HandshakeAuth { signature: my_sig };

    let (_, peer_auth_msg) =
        tokio::time::timeout(Duration::from_secs(HANDSHAKE_TIMEOUT_SECS), async {
            tokio::try_join!(
                write_aead_msg(&mut writer, &send_key, 1, &my_auth_msg),
                read_aead_msg(&mut reader, &recv_key, 1),
            )
        })
        .await
        .map_err(|_| {
            PqChainError::Network("P2P transcript auth exchange timed out".to_string())
        })??;

    let peer_sig = match peer_auth_msg {
        P2pMessage::HandshakeAuth { signature } => signature,
        _ => {
            return Err(PqChainError::Network(
                "expected HandshakeAuth as second encrypted P2P message".to_string(),
            ));
        }
    };

    let peer_signing_payload = p2p_handshake_signing_payload(&transcript, !is_initiator);
    if !verify_signature_with_context(
        SignatureScheme::MlDsa65,
        &peer_identity_pk,
        &peer_signing_payload,
        &peer_sig,
        PQ_P2P_HANDSHAKE_CTX,
    ) {
        warn!(
            peer = %remote_addr,
            peer_id = %peer_node_id,
            "rejecting P2P peer: ML-DSA-65 handshake transcript signature verification failed (possible MITM or forged identity)"
        );
        return Err(PqChainError::Crypto(
            "P2P ML-DSA-65 handshake transcript signature verification failed".to_string(),
        ));
    }

    if peer_node_id == state.node_id {
        debug!(
            peer = %remote_addr,
            peer_id = %peer_node_id,
            "closing self-connection detected after authenticated P2P handshake"
        );
        state.address_book.write().await.remove(&remote_addr);
        return Ok(());
    }

    let session_key = format!(
        "{}-{}",
        remote_addr,
        if is_initiator { "out" } else { "in" }
    );

    // Atomically deduplicate by authenticated peer_id and register the peer entry.
    {
        let mut peers = state.peers.write().await;
        if peers.values().any(|p| p.peer_id == peer_node_id) {
            debug!(
                peer = %remote_addr,
                peer_id = %peer_node_id,
                "closing duplicate P2P connection for already-connected peer_id"
            );
            return Ok(());
        }
        peers.insert(
            session_key.clone(),
            PeerInfo {
                peer_id: peer_node_id.clone(),
                remote_addr: remote_addr.clone(),
                listen_addr: remote_addr.clone(),
                rpc_addr: String::new(),
                height: 0,
                transport_security:
                    "ML-KEM-768 (FIPS 203) + ML-DSA-65 Auth (FIPS 204) + ChaCha20-Poly1305"
                        .to_string(),
                authenticated: true,
                identity_public_key_hex: hex::encode(&peer_identity_pk),
                connected_at_utc: chrono::Utc::now().to_rfc3339(),
            },
        );
    }

    info!(
        peer = %remote_addr,
        peer_id = %peer_node_id,
        "established authenticated post-quantum P2P session (ML-KEM-768 + ML-DSA-65 + ChaCha20-Poly1305)"
    );

    let (out_tx, mut out_rx) = mpsc::channel::<P2pMessage>(128);

    // Writer task: encrypts every outgoing P2pMessage with ChaCha20-Poly1305 (starting at counter 2).
    let writer_handle = tokio::spawn(async move {
        let mut send_counter = 2u64;
        while let Some(msg) = out_rx.recv().await {
            let Ok(plaintext) = serde_json::to_vec(&msg) else {
                continue;
            };
            let Ok(ciphertext) = aead_encrypt(&send_key, send_counter, &plaintext) else {
                break;
            };
            send_counter = send_counter.wrapping_add(1);
            if write_raw_frame(&mut writer, &ciphertext).await.is_err() {
                break;
            }
        }
    });

    // Broadcast relay task: forwards local/other-peer blocks & txs to this authenticated peer.
    let mut bcast_rx = state.p2p_tx.subscribe();
    let out_tx_relay = out_tx.clone();
    let session_key_relay = session_key.clone();
    let relay_handle = tokio::spawn(async move {
        while let Ok((origin, msg)) = bcast_rx.recv().await {
            if origin.as_deref() == Some(session_key_relay.as_str()) {
                continue;
            }
            if out_tx_relay.send(msg).await.is_err() {
                break;
            }
        }
    });

    // Heartbeat task: periodically sends `Ping(local_height)` so peers stay liveness-checked
    // and `/api/peers` reflects live synced heights rather than stale initial `Hello` heights.
    let heartbeat_interval = Duration::from_secs(state.options.p2p_heartbeat_secs.max(1));
    let out_tx_hb = out_tx.clone();
    let state_hb = Arc::clone(&state);
    let heartbeat_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(heartbeat_interval);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let height = state_hb.chain.read().await.height();
            if out_tx_hb.send(P2pMessage::Ping(height)).await.is_err() {
                break;
            }
        }
    });

    // Send our Hello message + initial GetPeers discovery request immediately after auth succeeds.
    let hello = {
        let chain = state.chain.read().await;
        P2pMessage::Hello {
            node_id: state.node_id.clone(),
            listen_addr: state.advertised_p2p_addr(),
            rpc_addr: state.rpc_listen_addr.clone(),
            height: chain.height(),
            total_work: chain.total_work().to_string(),
            tip_hash: chain.tip().hash(),
            genesis_hash: chain.genesis().hash(),
        }
    };
    let _ = out_tx.send(hello).await;
    let _ = out_tx.send(P2pMessage::GetPeers).await;

    // Reader loop: decrypt incoming AEAD frames (starting at counter 2), enforce per-peer
    // rate limits & misbehavior scoring, and run headers-first delta sync + gossip.
    let mut recv_counter = 2u64;
    let mut misbehavior_score: u32 = 0;
    let mut msg_window: VecDeque<Instant> = VecDeque::new();
    let mut pending_block_hashes: VecDeque<Hash256> = VecDeque::new();
    let mut fork_buffer: Vec<Block> = Vec::new();
    let mut last_headers_was_full = false;
    let rate_limit_max = state.options.p2p_rate_limit_max_msgs.max(1);
    let rate_limit_window = Duration::from_secs(state.options.p2p_rate_limit_window_secs.max(1));
    let read_timeout = Duration::from_secs(state.options.p2p_read_timeout_secs.max(1));

    let loop_result: Result<()> = loop {
        let ciphertext = match tokio::time::timeout(read_timeout, read_raw_frame(&mut reader)).await
        {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => break Err(e),
            Err(_) => {
                warn!(
                    peer = %remote_addr,
                    peer_id = %peer_node_id,
                    timeout_secs = read_timeout.as_secs(),
                    "P2P peer read timed out (no heartbeat or traffic); closing stalled connection"
                );
                break Err(PqChainError::Network("P2P peer read timed out".to_string()));
            }
        };
        let plaintext = match aead_decrypt(&recv_key, recv_counter, &ciphertext) {
            Ok(p) => p,
            Err(e) => break Err(e),
        };
        recv_counter = recv_counter.wrapping_add(1);

        // Per-peer sliding-window rate limiting (P0.3 DoS protection).
        let now = Instant::now();
        while let Some(&front) = msg_window.front() {
            if now.duration_since(front) >= rate_limit_window {
                msg_window.pop_front();
            } else {
                break;
            }
        }
        msg_window.push_back(now);
        if msg_window.len() > rate_limit_max {
            misbehavior_score = misbehavior_score.saturating_add(35);
            warn!(
                peer = %remote_addr,
                score = misbehavior_score,
                msgs_in_window = msg_window.len(),
                "peer exceeded P2P message rate limit"
            );
            if misbehavior_score >= MISBEHAVIOR_BAN_THRESHOLD {
                if let Some(ip) = remote_ip {
                    state
                        .ban_ip(ip, "P2P message flooding / rate limit exceeded")
                        .await;
                }
                break Err(PqChainError::Network(
                    "peer banned for P2P message flooding".to_string(),
                ));
            }
            continue;
        }

        let msg: P2pMessage = match serde_json::from_slice(&plaintext) {
            Ok(m) => m,
            Err(e) => {
                misbehavior_score = misbehavior_score.saturating_add(25);
                warn!(peer = %remote_addr, score = misbehavior_score, error = %e, "malformed P2P message");
                if misbehavior_score >= MISBEHAVIOR_BAN_THRESHOLD {
                    if let Some(ip) = remote_ip {
                        state.ban_ip(ip, "repeated malformed P2P messages").await;
                    }
                    break Err(PqChainError::Network(
                        "peer banned for malformed messages".to_string(),
                    ));
                }
                continue;
            }
        };

        match msg {
            P2pMessage::HandshakeIdentity { .. } | P2pMessage::HandshakeAuth { .. } => {
                misbehavior_score = misbehavior_score.saturating_add(50);
                if misbehavior_score >= MISBEHAVIOR_BAN_THRESHOLD {
                    if let Some(ip) = remote_ip {
                        state
                            .ban_ip(ip, "unexpected duplicate handshake message")
                            .await;
                    }
                    break Err(PqChainError::Network(
                        "unexpected handshake message".to_string(),
                    ));
                }
            }
            P2pMessage::Hello {
                node_id,
                listen_addr,
                rpc_addr,
                height,
                total_work,
                tip_hash: _,
                genesis_hash,
            } => {
                if node_id != peer_node_id {
                    warn!(
                        peer = %remote_addr,
                        authenticated_id = %peer_node_id,
                        hello_id = %node_id,
                        "disconnecting peer whose Hello node_id disagrees with authenticated ML-DSA-65 identity"
                    );
                    if let Some(ip) = remote_ip {
                        state.ban_ip(ip, "Hello node_id mismatch").await;
                    }
                    break Err(PqChainError::Crypto("Hello node_id mismatch".to_string()));
                }
                let (my_genesis, my_work) = {
                    let chain = state.chain.read().await;
                    (chain.genesis().hash(), chain.total_work())
                };
                if genesis_hash != my_genesis {
                    warn!(peer = %remote_addr, "disconnecting peer with mismatched genesis block");
                    break Err(PqChainError::Network("genesis hash mismatch".to_string()));
                }
                state.record_known_peer(&listen_addr, "hello").await;
                {
                    let mut peers = state.peers.write().await;
                    if let Some(info) = peers.get_mut(&session_key) {
                        info.peer_id = peer_node_id.clone();
                        info.listen_addr = listen_addr;
                        info.rpc_addr = rpc_addr;
                        info.height = height;
                    }
                }
                let peer_work = U256::from_dec_str(&total_work).unwrap_or(U256::ZERO);
                if peer_work > my_work {
                    info!(
                        peer = %remote_addr,
                        peer_height = height,
                        "peer has heavier chain; initiating headers-first delta sync (GetHeaders)"
                    );
                    let locator = state.chain.read().await.build_block_locator();
                    let _ = out_tx
                        .send(P2pMessage::GetHeaders {
                            locator_hashes: locator,
                            stop_hash: Hash256::ZERO,
                        })
                        .await;
                }
            }
            P2pMessage::GetPeers => {
                let known = state.known_peer_addrs(MAX_PEERS_PER_GOSSIP).await;
                let _ = out_tx.send(P2pMessage::Peers(known)).await;
            }
            P2pMessage::Peers(addrs) => {
                if addrs.len() > MAX_PEERS_PER_GOSSIP {
                    misbehavior_score = misbehavior_score.saturating_add(25);
                    warn!(peer = %remote_addr, count = addrs.len(), "peer sent oversized Peers gossip list");
                    if misbehavior_score >= MISBEHAVIOR_BAN_THRESHOLD {
                        if let Some(ip) = remote_ip {
                            state.ban_ip(ip, "oversized Peers gossip spam").await;
                        }
                        break Err(PqChainError::Network(
                            "peer banned for Peers spam".to_string(),
                        ));
                    }
                }
                let mut learned_new = false;
                for addr in addrs.into_iter().take(MAX_PEERS_PER_GOSSIP) {
                    if state.record_known_peer(&addr, "gossip").await {
                        learned_new = true;
                    }
                }
                if learned_new {
                    state.dial_known_peers().await;
                }
            }
            P2pMessage::GetHeaders {
                locator_hashes,
                stop_hash,
            } => {
                let headers = {
                    let chain = state.chain.read().await;
                    let mut common_height = 0u64;
                    for h in locator_hashes.iter().take(MAX_LOCATOR_HASHES) {
                        if let Some(b) = chain.block_by_hash(h) {
                            common_height = b.header.height;
                            break;
                        }
                    }
                    let start = (common_height + 1) as usize;
                    let mut out = Vec::new();
                    for blk in chain.blocks.iter().skip(start).take(MAX_HEADERS_PER_MSG) {
                        out.push(blk.header.clone());
                        if stop_hash != Hash256::ZERO && blk.hash() == stop_hash {
                            break;
                        }
                    }
                    out
                };
                let _ = out_tx.send(P2pMessage::Headers(headers)).await;
            }
            P2pMessage::Headers(headers) => {
                if headers.len() > MAX_HEADERS_PER_MSG {
                    misbehavior_score = misbehavior_score.saturating_add(50);
                    warn!(peer = %remote_addr, count = headers.len(), "peer sent oversized Headers batch");
                    if misbehavior_score >= MISBEHAVIOR_BAN_THRESHOLD {
                        if let Some(ip) = remote_ip {
                            state.ban_ip(ip, "oversized Headers batch").await;
                        }
                        break Err(PqChainError::Network(
                            "peer banned for oversized Headers".to_string(),
                        ));
                    }
                    continue;
                }
                if headers.is_empty() {
                    last_headers_was_full = false;
                    continue;
                }

                // Headers-first validation: verify PoW and chain continuity BEFORE downloading any block bodies.
                let mut headers_valid = true;
                for (i, hdr) in headers.iter().enumerate() {
                    if !hdr.meets_difficulty() {
                        headers_valid = false;
                        break;
                    }
                    if i > 0 {
                        let prev = &headers[i - 1];
                        if hdr.prev_hash != prev.pow_hash() || hdr.height != prev.height + 1 {
                            headers_valid = false;
                            break;
                        }
                    }
                }
                if headers_valid {
                    let first_prev = headers[0].prev_hash;
                    let attaches_local = state
                        .chain
                        .read()
                        .await
                        .block_by_hash(&first_prev)
                        .is_some();
                    let attaches_queued = pending_block_hashes.back() == Some(&first_prev);
                    if !attaches_local && !attaches_queued {
                        headers_valid = false;
                    }
                }
                if !headers_valid {
                    misbehavior_score = misbehavior_score.saturating_add(50);
                    warn!(peer = %remote_addr, score = misbehavior_score, "rejected invalid Headers batch (bad PoW or broken linkage)");
                    if misbehavior_score >= MISBEHAVIOR_BAN_THRESHOLD {
                        if let Some(ip) = remote_ip {
                            state.ban_ip(ip, "invalid PoW or unlinked Headers").await;
                        }
                        break Err(PqChainError::Network(
                            "peer banned for invalid Headers".to_string(),
                        ));
                    }
                    continue;
                }

                last_headers_was_full = headers.len() == MAX_HEADERS_PER_MSG;
                if let Some(last_hdr) = headers.last() {
                    let mut peers = state.peers.write().await;
                    if let Some(info) = peers.get_mut(&session_key) {
                        info.height = info.height.max(last_hdr.height);
                    }
                }

                // Queue only missing block hashes and request the first bounded delta batch.
                {
                    let chain = state.chain.read().await;
                    for hdr in &headers {
                        let h = hdr.pow_hash();
                        if chain.block_by_hash(&h).is_none() && !pending_block_hashes.contains(&h) {
                            pending_block_hashes.push_back(h);
                        }
                    }
                }
                if !pending_block_hashes.is_empty() {
                    let mut batch = Vec::with_capacity(MAX_BLOCKS_PER_BATCH);
                    while batch.len() < MAX_BLOCKS_PER_BATCH {
                        if let Some(h) = pending_block_hashes.pop_front() {
                            batch.push(h);
                        } else {
                            break;
                        }
                    }
                    let _ = out_tx.send(P2pMessage::GetBlocksByHash(batch)).await;
                }
            }
            P2pMessage::GetBlocksByHash(hashes) => {
                if hashes.len() > MAX_BLOCKS_PER_BATCH {
                    misbehavior_score = misbehavior_score.saturating_add(25);
                    if misbehavior_score >= MISBEHAVIOR_BAN_THRESHOLD {
                        if let Some(ip) = remote_ip {
                            state.ban_ip(ip, "oversized GetBlocksByHash request").await;
                        }
                        break Err(PqChainError::Network(
                            "peer banned for oversized GetBlocksByHash".to_string(),
                        ));
                    }
                }
                let mut blocks = Vec::new();
                for h in hashes.into_iter().take(MAX_BLOCKS_PER_BATCH) {
                    if let Ok(Some(blk)) = state.store.get_block_by_hash(&h) {
                        blocks.push(blk);
                    }
                }
                let _ = out_tx.send(P2pMessage::Blocks(blocks)).await;
            }
            P2pMessage::Blocks(blocks) => {
                if blocks.len() > MAX_BLOCKS_PER_BATCH {
                    misbehavior_score = misbehavior_score.saturating_add(50);
                    warn!(peer = %remote_addr, count = blocks.len(), "peer sent oversized Blocks batch");
                    if misbehavior_score >= MISBEHAVIOR_BAN_THRESHOLD {
                        if let Some(ip) = remote_ip {
                            state.ban_ip(ip, "oversized Blocks batch").await;
                        }
                        break Err(PqChainError::Network(
                            "peer banned for oversized Blocks".to_string(),
                        ));
                    }
                    continue;
                }

                for block in blocks {
                    let blk_height = block.header.height;
                    {
                        let mut peers = state.peers.write().await;
                        if let Some(info) = peers.get_mut(&session_key) {
                            info.height = info.height.max(blk_height);
                        }
                    }

                    let tip_hash = state.chain.read().await.tip().hash();
                    if block.header.prev_hash == tip_hash {
                        fork_buffer.clear();
                        if let Err(e) = state.accept_block(block, Some(session_key.clone())).await {
                            misbehavior_score = misbehavior_score.saturating_add(50);
                            warn!(peer = %remote_addr, score = misbehavior_score, error = %e, "rejected invalid delta-sync block");
                            if misbehavior_score >= MISBEHAVIOR_BAN_THRESHOLD {
                                if let Some(ip) = remote_ip {
                                    state.ban_ip(ip, "invalid block during delta sync").await;
                                }
                                break;
                            }
                        }
                    } else {
                        // Fork / reorg delta accumulation on top of common ancestor.
                        if fork_buffer.len() < MAX_FORK_BUFFER_BLOCKS {
                            let links_to_fork = fork_buffer
                                .last()
                                .is_some_and(|prev| prev.hash() == block.header.prev_hash);
                            if !links_to_fork {
                                fork_buffer.clear();
                            }
                            fork_buffer.push(block);

                            let maybe_candidate = {
                                let chain = state.chain.read().await;
                                if let Some(first) = fork_buffer.first() {
                                    if let Some(ancestor) =
                                        chain.block_by_hash(&first.header.prev_hash)
                                    {
                                        let prefix_len = (ancestor.header.height + 1) as usize;
                                        let mut cand =
                                            Vec::with_capacity(prefix_len + fork_buffer.len());
                                        cand.extend_from_slice(&chain.blocks[..prefix_len]);
                                        cand.extend(fork_buffer.iter().cloned());
                                        let cand_work = cand.iter().fold(U256::ZERO, |acc, b| {
                                            acc.saturating_add(&b.header.work())
                                        });
                                        if cand_work > chain.total_work() {
                                            Some(cand)
                                        } else {
                                            None
                                        }
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            };
                            if let Some(candidate) = maybe_candidate {
                                match state
                                    .accept_chain(candidate, Some(session_key.clone()))
                                    .await
                                {
                                    Ok(true) => {
                                        info!(peer = %remote_addr, "delta-sync fork reorg applied successfully");
                                        fork_buffer.clear();
                                    }
                                    Ok(false) => {}
                                    Err(e) => {
                                        fork_buffer.clear();
                                        misbehavior_score = misbehavior_score.saturating_add(50);
                                        warn!(peer = %remote_addr, error = %e, "rejected invalid fork during delta sync");
                                    }
                                }
                            }
                        }
                    }
                }

                if misbehavior_score >= MISBEHAVIOR_BAN_THRESHOLD {
                    break Err(PqChainError::Network(
                        "peer banned during delta sync".to_string(),
                    ));
                }

                // Pipeline the next bounded delta batch, or fetch the next window of headers.
                if !pending_block_hashes.is_empty() {
                    let mut next_batch = Vec::with_capacity(MAX_BLOCKS_PER_BATCH);
                    while next_batch.len() < MAX_BLOCKS_PER_BATCH {
                        if let Some(h) = pending_block_hashes.pop_front() {
                            next_batch.push(h);
                        } else {
                            break;
                        }
                    }
                    let _ = out_tx.send(P2pMessage::GetBlocksByHash(next_batch)).await;
                } else if last_headers_was_full {
                    let locator = state.chain.read().await.build_block_locator();
                    let _ = out_tx
                        .send(P2pMessage::GetHeaders {
                            locator_hashes: locator,
                            stop_hash: Hash256::ZERO,
                        })
                        .await;
                }
            }
            P2pMessage::NewBlock(block) => {
                let blk_height = block.header.height;
                {
                    let mut peers = state.peers.write().await;
                    if let Some(info) = peers.get_mut(&session_key) {
                        info.height = info.height.max(blk_height);
                    }
                }
                match state.accept_block(block, Some(session_key.clone())).await {
                    Ok(_) => {}
                    Err(e) => {
                        let my_height = state.chain.read().await.height();
                        if blk_height > my_height {
                            debug!(
                                peer = %remote_addr,
                                blk_height,
                                my_height,
                                "received block ahead of tip; requesting headers-first delta sync"
                            );
                            if pending_block_hashes.is_empty() {
                                let locator = state.chain.read().await.build_block_locator();
                                let _ = out_tx
                                    .send(P2pMessage::GetHeaders {
                                        locator_hashes: locator,
                                        stop_hash: Hash256::ZERO,
                                    })
                                    .await;
                            }
                        } else {
                            misbehavior_score = misbehavior_score.saturating_add(25);
                            debug!(peer = %remote_addr, score = misbehavior_score, error = %e, "ignored non-tip/invalid block");
                            if misbehavior_score >= MISBEHAVIOR_BAN_THRESHOLD {
                                if let Some(ip) = remote_ip {
                                    state.ban_ip(ip, "repeated invalid blocks").await;
                                }
                                break Err(PqChainError::Network(
                                    "peer banned for invalid blocks".to_string(),
                                ));
                            }
                        }
                    }
                }
            }
            P2pMessage::NewTx(tx) => {
                match state
                    .submit_transaction(tx, Some(session_key.clone()))
                    .await
                {
                    Ok(_) => {}
                    Err(e) => {
                        misbehavior_score = misbehavior_score.saturating_add(20);
                        debug!(peer = %remote_addr, score = misbehavior_score, error = %e, "ignored/rejected peer transaction");
                        if misbehavior_score >= MISBEHAVIOR_BAN_THRESHOLD {
                            if let Some(ip) = remote_ip {
                                state.ban_ip(ip, "repeated invalid transactions").await;
                            }
                            break Err(PqChainError::Network(
                                "peer banned for invalid transactions".to_string(),
                            ));
                        }
                    }
                }
            }
            P2pMessage::Ping(peer_height) => {
                {
                    let mut peers = state.peers.write().await;
                    if let Some(info) = peers.get_mut(&session_key) {
                        info.height = peer_height;
                    }
                }
                let my_height = state.chain.read().await.height();
                let _ = out_tx.send(P2pMessage::Pong(my_height)).await;
                if peer_height > my_height && pending_block_hashes.is_empty() {
                    let locator = state.chain.read().await.build_block_locator();
                    let _ = out_tx
                        .send(P2pMessage::GetHeaders {
                            locator_hashes: locator,
                            stop_hash: Hash256::ZERO,
                        })
                        .await;
                }
            }
            P2pMessage::Pong(peer_height) => {
                {
                    let mut peers = state.peers.write().await;
                    if let Some(info) = peers.get_mut(&session_key) {
                        info.height = peer_height;
                    }
                }
                let my_height = state.chain.read().await.height();
                if peer_height > my_height && pending_block_hashes.is_empty() {
                    let locator = state.chain.read().await.build_block_locator();
                    let _ = out_tx
                        .send(P2pMessage::GetHeaders {
                            locator_hashes: locator,
                            stop_hash: Hash256::ZERO,
                        })
                        .await;
                }
            }
        }
    };

    // Cleanup on disconnect.
    writer_handle.abort();
    relay_handle.abort();
    heartbeat_handle.abort();
    let mut peers = state.peers.write().await;
    peers.remove(&session_key);
    loop_result
}
