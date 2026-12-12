#![allow(clippy::type_complexity)]
use pqchain::chain::{Blockchain, ChainConfig, TreasuryConfig, mine_block_template};
use pqchain::crypto::{
    ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN, ML_DSA_65_SK_LEN, ML_KEM_768_CT_LEN, ML_KEM_768_EK_LEN,
    PqKeypair, SLH_DSA_128F_PK_LEN, SLH_DSA_128F_SIG_LEN, SLH_DSA_128F_SK_LEN, SLH_DSA_128S_PK_LEN,
    SLH_DSA_128S_SIG_LEN, SLH_DSA_128S_SK_LEN, SignatureScheme, aead_decrypt, aead_encrypt,
    decode_address, derive_p2p_keys, encode_address, kem_decaps, kem_encaps, kem_keygen,
    verify_signature,
};
use pqchain::node::{NodeOptions, NodeState};
use pqchain::script::{PqScript, sha3_hash_lock};
use pqchain::spv::verify_spv_proof;
use pqchain::types::{COIN, INITIAL_BLOCK_REWARD};
use pqchain::wallet::{build_and_sign_transaction, build_script_spend_transaction};
use std::time::Duration;

fn fast_config() -> ChainConfig {
    ChainConfig {
        initial_difficulty_bits: 8,
        target_block_time_secs: 10,
        difficulty_adjustment_interval: 10,
        fixed_difficulty: true,
        coinbase_maturity: 0,
        ..ChainConfig::default()
    }
}

#[test]
fn all_pq_schemes_sign_verify_and_tamper_rejection() {
    let cases = [
        (
            SignatureScheme::MlDsa65,
            ML_DSA_65_PK_LEN,
            ML_DSA_65_SK_LEN,
            ML_DSA_65_SIG_LEN,
        ),
        (
            SignatureScheme::SlhDsaShake128f,
            SLH_DSA_128F_PK_LEN,
            SLH_DSA_128F_SK_LEN,
            SLH_DSA_128F_SIG_LEN,
        ),
        (
            SignatureScheme::SlhDsaShake128s,
            SLH_DSA_128S_PK_LEN,
            SLH_DSA_128S_SK_LEN,
            SLH_DSA_128S_SIG_LEN,
        ),
    ];

    let msg = b"pqchain-v2-crypto-agile-sighash-test";

    for (scheme, pk_len, sk_len, sig_len) in cases {
        let kp = PqKeypair::generate_with_scheme(scheme).expect("keygen");
        assert_eq!(kp.public_key.len(), pk_len);
        assert_eq!(kp.secret_key.len(), sk_len);

        let sig = kp.sign(msg).expect("sign");
        assert_eq!(sig.len(), sig_len);
        assert!(verify_signature(scheme, &kp.public_key, msg, &sig));

        // Tampered message must fail.
        assert!(!verify_signature(scheme, &kp.public_key, b"tampered", &sig));

        // Single bit flip in signature must fail.
        let mut bad_sig = sig.clone();
        bad_sig[10] ^= 0x01;
        assert!(!verify_signature(scheme, &kp.public_key, msg, &bad_sig));

        // Versioned Bech32m pq1... address round-trip preserves exact scheme + hash.
        let pkh = kp.pubkey_hash();
        let addr = encode_address(scheme, &pkh);
        assert!(addr.starts_with("pq1"));
        let (decoded_scheme, decoded_hash) = decode_address(&addr).expect("decode valid pq1");
        assert_eq!(decoded_scheme, scheme);
        assert_eq!(decoded_hash, pkh);
    }

    assert!(decode_address("bc1invalidaddress").is_err());
}

#[test]
fn ml_kem_768_p2p_transport_encryption() {
    let (ek, dk) = kem_keygen().expect("ML-KEM-768 keygen");
    assert_eq!(ek.len(), ML_KEM_768_EK_LEN);

    let (ss_init, ct) = kem_encaps(&ek).expect("ML-KEM-768 encaps");
    assert_eq!(ct.len(), ML_KEM_768_CT_LEN);

    let ss_resp = kem_decaps(&dk, &ct).expect("ML-KEM-768 decaps");
    assert_eq!(ss_init, ss_resp);

    let (init_send, init_recv) = derive_p2p_keys(&ss_init, true);
    let (resp_send, resp_recv) = derive_p2p_keys(&ss_resp, false);
    assert_eq!(init_send, resp_recv);
    assert_eq!(resp_send, init_recv);

    let plaintext = b"encrypted post-quantum block payload";
    let mut ciphertext = aead_encrypt(&init_send, 0, plaintext).expect("encrypt");
    let decrypted = aead_decrypt(&resp_recv, 0, &ciphertext).expect("decrypt");
    assert_eq!(decrypted, plaintext);

    ciphertext[0] ^= 0xFF;
    assert!(aead_decrypt(&resp_recv, 0, &ciphertext).is_err());
}

#[test]
fn utxo_cross_scheme_lifecycle_and_downgrade_rejection() {
    let alice_mldsa = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();
    let bob_slh_fast = PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128f).unwrap();
    let vault_slh_small =
        PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128s).unwrap();
    let miner = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();

    let mut chain = Blockchain::new(fast_config());

    // Block #1: Mine 50 PQC to Alice (ML-DSA-65).
    let tmpl1 = chain.create_block_template(
        alice_mldsa.scheme,
        alice_mldsa.pubkey_hash(),
        Some("b1".to_string()),
    );
    chain
        .add_block(mine_block_template(tmpl1, None).unwrap())
        .unwrap();
    assert_eq!(
        chain.balance_for_owner(alice_mldsa.scheme, &alice_mldsa.pubkey_hash()),
        INITIAL_BLOCK_REWARD
    );

    // Alice (ML-DSA-65) sends 20 PQC -> Bob (SLH-DSA-SHAKE-128f, hash-based!).
    let fee = COIN / 1000;
    let alice_utxos = chain.utxos_for_owner(alice_mldsa.scheme, &alice_mldsa.pubkey_hash());
    let tx1 = build_and_sign_transaction(
        &alice_mldsa,
        &alice_utxos,
        &bob_slh_fast.address(),
        20 * COIN,
        fee,
    )
    .unwrap();
    assert_ne!(tx1.txid(), tx1.wtxid());

    // Forged signature must fail.
    let mut forged = tx1.clone();
    forged.inputs[0].signature[0] ^= 0x80;
    assert!(chain.add_to_mempool(forged).is_err());

    // Valid cross-scheme tx enters mempool; double spend rejected.
    assert!(chain.add_to_mempool(tx1).unwrap());
    let double_spend =
        build_and_sign_transaction(&alice_mldsa, &alice_utxos, &miner.address(), 10 * COIN, fee)
            .unwrap();
    assert!(chain.add_to_mempool(double_spend).is_err());

    // Block #2 confirms Alice -> Bob (SLH-DSA-128f).
    let tmpl2 = chain.create_block_template(miner.scheme, miner.pubkey_hash(), None);
    chain
        .add_block(mine_block_template(tmpl2, None).unwrap())
        .unwrap();
    assert_eq!(
        chain.balance_for_owner(bob_slh_fast.scheme, &bob_slh_fast.pubkey_hash()),
        20 * COIN
    );

    // Bob (SLH-DSA-128f) sends 10 PQC -> Vault (SLH-DSA-128s compact vault).
    let bob_utxos = chain.utxos_for_owner(bob_slh_fast.scheme, &bob_slh_fast.pubkey_hash());
    let tx2 = build_and_sign_transaction(
        &bob_slh_fast,
        &bob_utxos,
        &vault_slh_small.address(),
        10 * COIN,
        fee,
    )
    .unwrap();
    assert_eq!(tx2.inputs[0].scheme, SignatureScheme::SlhDsaShake128f);
    assert_eq!(tx2.inputs[0].signature.len(), SLH_DSA_128F_SIG_LEN);

    // Cross-scheme downgrade attack: mutating input scheme to ML-DSA-65 must be rejected!
    let mut downgrade = tx2.clone();
    downgrade.inputs[0].scheme = SignatureScheme::MlDsa65;
    assert!(chain.add_to_mempool(downgrade).is_err());

    assert!(chain.add_to_mempool(tx2).unwrap());
    let tmpl3 = chain.create_block_template(miner.scheme, miner.pubkey_hash(), None);
    chain
        .add_block(mine_block_template(tmpl3, None).unwrap())
        .unwrap();
    assert_eq!(
        chain.balance_for_owner(vault_slh_small.scheme, &vault_slh_small.pubkey_hash()),
        10 * COIN
    );

    // Vault (SLH-DSA-128s) spends 4 PQC back to Alice (ML-DSA-65).
    let vault_utxos = chain.utxos_for_owner(vault_slh_small.scheme, &vault_slh_small.pubkey_hash());
    let tx3 = build_and_sign_transaction(
        &vault_slh_small,
        &vault_utxos,
        &alice_mldsa.address(),
        4 * COIN,
        fee,
    )
    .unwrap();
    assert_eq!(tx3.inputs[0].scheme, SignatureScheme::SlhDsaShake128s);
    assert_eq!(tx3.inputs[0].signature.len(), SLH_DSA_128S_SIG_LEN);

    assert!(chain.add_to_mempool(tx3).unwrap());
    let tmpl4 = chain.create_block_template(miner.scheme, miner.pubkey_hash(), None);
    chain
        .add_block(mine_block_template(tmpl4, None).unwrap())
        .unwrap();

    // Verify exact final balances across all 3 signature families!
    assert_eq!(
        chain.balance_for_owner(alice_mldsa.scheme, &alice_mldsa.pubkey_hash()),
        INITIAL_BLOCK_REWARD - 20 * COIN - fee + 4 * COIN
    );
    assert_eq!(
        chain.balance_for_owner(bob_slh_fast.scheme, &bob_slh_fast.pubkey_hash()),
        10 * COIN - fee
    );
    assert_eq!(
        chain.balance_for_owner(vault_slh_small.scheme, &vault_slh_small.pubkey_hash()),
        6 * COIN - fee
    );

    // Summary must report non-zero UTXOs in all 3 concrete signing schemes (plus PqScript slot).
    let summary = chain.summary();
    assert_eq!(summary.utxos_by_scheme.len(), 4);
    assert!(
        summary
            .utxos_by_scheme
            .iter()
            .filter(|s| s.scheme.is_signing_scheme())
            .all(|s| s.utxo_count >= 1)
    );
}

#[test]
fn longest_chain_reorg_replaces_shorter_fork() {
    let alice = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();
    let bob = PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128f).unwrap();

    let mut chain_a = Blockchain::new(fast_config());
    let mut chain_b = Blockchain::new(fast_config());

    for _ in 0..2 {
        let tmpl = chain_a.create_block_template(alice.scheme, alice.pubkey_hash(), None);
        chain_a
            .add_block(mine_block_template(tmpl, None).unwrap())
            .unwrap();
    }

    for _ in 0..4 {
        let tmpl = chain_b.create_block_template(bob.scheme, bob.pubkey_hash(), None);
        chain_b
            .add_block(mine_block_template(tmpl, None).unwrap())
            .unwrap();
    }

    let switched = chain_a.try_replace_chain(chain_b.blocks.clone()).unwrap();
    assert!(switched);
    assert_eq!(chain_a.height(), 4);
    assert_eq!(chain_a.tip().hash(), chain_b.tip().hash());
    assert_eq!(
        chain_a.balance_for_owner(alice.scheme, &alice.pubkey_hash()),
        0
    );
    assert_eq!(
        chain_a.balance_for_owner(bob.scheme, &bob.pubkey_hash()),
        4 * INITIAL_BLOCK_REWARD
    );
}

#[tokio::test]
async fn multi_node_ml_kem_p2p_sync_and_cross_scheme_tx_propagation() {
    let tmp_root = std::env::temp_dir().join(format!(
        "pqchain_v2_test_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));

    let p1 = find_free_port().await;
    let p2 = find_free_port().await;
    let p3 = find_free_port().await;
    let addr1 = format!("127.0.0.1:{p1}");
    let addr2 = format!("127.0.0.1:{p2}");
    let addr3 = format!("127.0.0.1:{p3}");

    let n1 = NodeState::new(
        tmp_root.join("node1"),
        addr1.clone(),
        "127.0.0.1:0".to_string(),
        fast_config(),
        None,
    )
    .unwrap();
    let n2 = NodeState::new(
        tmp_root.join("node2"),
        addr2.clone(),
        "127.0.0.1:0".to_string(),
        fast_config(),
        None,
    )
    .unwrap();
    let n3 = NodeState::new(
        tmp_root.join("node3"),
        addr3.clone(),
        "127.0.0.1:0".to_string(),
        fast_config(),
        None,
    )
    .unwrap();

    n1.start_background_services(vec![]).await.unwrap();
    n2.start_background_services(vec![]).await.unwrap();
    n3.start_background_services(vec![]).await.unwrap();

    n2.connect_peer(addr1.clone())
        .await
        .expect("n2 connects to n1");
    n3.connect_peer(addr2.clone())
        .await
        .expect("n3 connects to n2");

    let mut connected = false;
    for _ in 0..100 {
        if !n1.list_peers().await.is_empty() && !n3.list_peers().await.is_empty() {
            connected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(connected, "ML-KEM-768 peer handshakes did not complete");

    // 3 wallets across all 3 NIST PQ signature schemes!
    let alice = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();
    let bob = PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128f).unwrap();
    let vault = PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128s).unwrap();

    // Node 1 mines 2 blocks to Alice (ML-DSA-65).
    n1.mine_one_block(&alice.address(), Some("n1-b1".to_string()))
        .await
        .unwrap();
    n1.mine_one_block(&alice.address(), Some("n1-b2".to_string()))
        .await
        .unwrap();

    wait_until(30, || async {
        n2.chain.read().await.height() == 2 && n3.chain.read().await.height() == 2
    })
    .await;

    // Alice (ML-DSA-65) sends 15 PQC to Bob (SLH-DSA-128f) via Node 3.
    let alice_utxos = n3
        .chain
        .read()
        .await
        .utxos_for_owner(alice.scheme, &alice.pubkey_hash());
    let tx1 =
        build_and_sign_transaction(&alice, &alice_utxos, &bob.address(), 15 * COIN, COIN / 1000)
            .unwrap();
    let (tx1_id, accepted) = n3.submit_transaction(tx1, None).await.unwrap();
    assert!(accepted);

    wait_until(30, || async {
        n1.chain.read().await.mempool.contains_key(&tx1_id)
    })
    .await;

    // Node 1 mines block #3 confirming Alice -> Bob.
    n1.mine_one_block(&alice.address(), Some("n1-b3".to_string()))
        .await
        .unwrap();

    wait_until(30, || async {
        n2.chain
            .read()
            .await
            .balance_for_owner(bob.scheme, &bob.pubkey_hash())
            == 15 * COIN
    })
    .await;

    // Now Bob (SLH-DSA-128f, 17KB stateless hash-based sig!) sends 6 PQC to Vault (SLH-DSA-128s) via Node 2!
    let bob_utxos = n2
        .chain
        .read()
        .await
        .utxos_for_owner(bob.scheme, &bob.pubkey_hash());
    let tx2 = build_and_sign_transaction(&bob, &bob_utxos, &vault.address(), 6 * COIN, COIN / 1000)
        .unwrap();
    let (tx2_id, accepted2) = n2.submit_transaction(tx2, None).await.unwrap();
    assert!(accepted2);

    wait_until(40, || async {
        n1.chain.read().await.mempool.contains_key(&tx2_id)
    })
    .await;

    // Node 1 mines block #4 confirming Bob (SLH-DSA-128f) -> Vault (SLH-DSA-128s).
    n1.mine_one_block(&alice.address(), Some("n1-b4".to_string()))
        .await
        .unwrap();

    wait_until(40, || async {
        let v2 = n2
            .chain
            .read()
            .await
            .balance_for_owner(vault.scheme, &vault.pubkey_hash());
        let v3 = n3
            .chain
            .read()
            .await
            .balance_for_owner(vault.scheme, &vault.pubkey_hash());
        v2 == 6 * COIN && v3 == 6 * COIN
    })
    .await;

    let _ = std::fs::remove_dir_all(&tmp_root);
}

async fn wait_until<F, Fut>(max_checks: usize, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..max_checks {
        if cond().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("condition timed out across multi-node P2P mesh");
}

async fn find_free_port() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

#[test]
fn spv_merkle_proof_generation_verification_and_tamper_rejection() {
    let alice = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();
    let bob = PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128f).unwrap();
    let mut chain = Blockchain::new(fast_config());

    // Mine 4 blocks to Alice so Alice has 4 independent UTXOs to spend in one multi-tx block.
    for _ in 0..4 {
        let tmpl = chain.create_block_template(alice.scheme, alice.pubkey_hash(), None);
        chain
            .add_block(mine_block_template(tmpl, None).unwrap())
            .unwrap();
    }

    // Submit 4 transactions (1 per UTXO) into the mempool so block #5 has 5 txs (odd Merkle leaf count!).
    let alice_utxos = chain.utxos_for_owner(alice.scheme, &alice.pubkey_hash());
    assert_eq!(alice_utxos.len(), 4);
    let mut txids = Vec::new();
    for utxo in &alice_utxos {
        let tx = build_and_sign_transaction(
            &alice,
            std::slice::from_ref(utxo),
            &bob.address(),
            10 * COIN,
            COIN / 1000,
        )
        .unwrap();
        txids.push(tx.txid());
        assert!(chain.add_to_mempool(tx).unwrap());
    }

    let tmpl = chain.create_block_template(bob.scheme, bob.pubkey_hash(), None);
    let blk5 = mine_block_template(tmpl, None).unwrap();
    assert_eq!(blk5.transactions.len(), 5);
    let blk5_size = blk5.raw_byte_size();
    chain.add_block(blk5.clone()).unwrap();

    // Verify SPV Merkle proofs for ALL 5 transactions (coinbase + 4 ML-DSA-65 txs).
    for (idx, tx) in blk5.transactions.iter().enumerate() {
        let txid = tx.txid();
        let proof = chain.generate_spv_proof(&txid).expect("generate SPV proof");
        assert_eq!(proof.tx_index, idx);
        assert_eq!(proof.total_txs_in_block, 5);
        assert!(
            proof.proof_size_bytes < 300,
            "SPV proof should be tiny vs {blk5_size}B block"
        );

        let ver = verify_spv_proof(&proof).expect("verify valid SPV proof");
        assert!(ver.valid);
        assert_eq!(ver.computed_merkle_root, blk5.header.merkle_root);
    }

    // Tampering with txid, sibling hash, or header PoW must fail SPV verification.
    let valid_proof = chain.generate_spv_proof(&txids[2]).unwrap();

    let mut bad_txid = valid_proof.clone();
    bad_txid.txid.0[0] ^= 0xFF;
    assert!(verify_spv_proof(&bad_txid).is_err());

    let mut bad_sibling = valid_proof.clone();
    bad_sibling.proof_path[0].sibling.0[0] ^= 0x01;
    assert!(verify_spv_proof(&bad_sibling).is_err());

    let mut bad_pow = valid_proof.clone();
    bad_pow.header.nonce = bad_pow.header.nonce.wrapping_add(1);
    assert!(verify_spv_proof(&bad_pow).is_err());
}

#[test]
fn witness_pruning_storage_savings_persistence_and_untrusted_rejection() {
    let alice = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();
    let bob = PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128f).unwrap();
    let vault = PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128s).unwrap();
    let mut chain = Blockchain::new(fast_config());

    // Block #1: coinbase to Alice (ML-DSA-65).
    let t1 = chain.create_block_template(alice.scheme, alice.pubkey_hash(), None);
    chain
        .add_block(mine_block_template(t1, None).unwrap())
        .unwrap();

    // Block #2: Alice (ML-DSA-65, 5.2KB witness) -> Bob (SLH-DSA-128f).
    let alice_utxos = chain.utxos_for_owner(alice.scheme, &alice.pubkey_hash());
    let tx1 =
        build_and_sign_transaction(&alice, &alice_utxos, &bob.address(), 25 * COIN, COIN / 1000)
            .unwrap();
    let tx1_id = tx1.txid();
    chain.add_to_mempool(tx1).unwrap();
    let t2 = chain.create_block_template(alice.scheme, alice.pubkey_hash(), None);
    chain
        .add_block(mine_block_template(t2, None).unwrap())
        .unwrap();

    // Block #3: Bob (SLH-DSA-128f, 17.1KB witness!) -> Vault (SLH-DSA-128s).
    let bob_utxos = chain.utxos_for_owner(bob.scheme, &bob.pubkey_hash());
    let tx2 =
        build_and_sign_transaction(&bob, &bob_utxos, &vault.address(), 12 * COIN, COIN / 1000)
            .unwrap();
    let tx2_id = tx2.txid();
    chain.add_to_mempool(tx2).unwrap();
    let t3 = chain.create_block_template(alice.scheme, alice.pubkey_hash(), None);
    chain
        .add_block(mine_block_template(t3, None).unwrap())
        .unwrap();

    // Block #4 (recent tip): empty coinbase block so blocks #2 and #3 are behind keep_recent=1.
    let t4 = chain.create_block_template(alice.scheme, alice.pubkey_hash(), None);
    chain
        .add_block(mine_block_template(t4, None).unwrap())
        .unwrap();

    let tip_hash_before = chain.tip().hash();
    let report = chain.prune_witnesses(1);
    assert_eq!(report.blocks_pruned, 2);
    assert_eq!(report.inputs_pruned, 2);
    assert!(
        report.bytes_saved > 22_000,
        "expected >22 KB witness savings (ML-DSA-65 + SLH-DSA-128f), got {}",
        report.bytes_saved
    );
    assert!(
        report.savings_percent > 85.0,
        "expected >85% storage savings, got {:.1}%",
        report.savings_percent
    );
    assert_eq!(chain.tip().hash(), tip_hash_before);

    // SPV Merkle proofs MUST STILL PASS for transactions inside witness-pruned blocks!
    let proof_tx1 = chain.generate_spv_proof(&tx1_id).unwrap();
    assert!(proof_tx1.witness_pruned);
    assert!(verify_spv_proof(&proof_tx1).unwrap().valid);

    let proof_tx2 = chain.generate_spv_proof(&tx2_id).unwrap();
    assert!(proof_tx2.witness_pruned);
    assert!(verify_spv_proof(&proof_tx2).unwrap().valid);

    // Persist pruned chain to disk and reload: UTXO balances, witness_root, and savings remain intact!
    let tmp_path = std::env::temp_dir().join(format!(
        "pqchain_pruned_{}.json",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    chain.save(&tmp_path).unwrap();
    let reloaded = Blockchain::load_or_create(&tmp_path, fast_config()).unwrap();
    let _ = std::fs::remove_file(&tmp_path);

    assert_eq!(reloaded.tip().hash(), tip_hash_before);
    assert_eq!(
        reloaded.balance_for_owner(vault.scheme, &vault.pubkey_hash()),
        12 * COIN
    );
    assert_eq!(reloaded.summary().pruned_blocks_count, 2);
    assert_eq!(
        reloaded.summary().total_witness_bytes_saved,
        report.bytes_saved
    );

    // Security invariant: an untrusted peer MUST reject a pruned chain via try_replace_chain!
    let mut fresh_peer = Blockchain::new(fast_config());
    assert!(fresh_peer.try_replace_chain(chain.blocks.clone()).is_err());
}

#[test]
fn pqscript_cross_family_2_of_3_multisig() {
    let alice = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();
    let bob = PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128f).unwrap();
    let vault = PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128s).unwrap();
    let mut chain = Blockchain::new(fast_config());

    // Build a 2-of-3 cross-family multisig combining ML-DSA-65 + SLH-DSA-128f + SLH-DSA-128s!
    let multisig = PqScript::multisig(
        2,
        vec![
            (alice.scheme, alice.public_key.clone()),
            (bob.scheme, bob.public_key.clone()),
            (vault.scheme, vault.public_key.clone()),
        ],
    )
    .unwrap();
    let multisig_addr = multisig.address();
    assert!(multisig_addr.starts_with("pq1"));

    // Block #1: Mine 50 PQC to Alice, then Block #2: Alice funds the 2-of-3 vault with 30 PQC.
    let t1 = chain.create_block_template(alice.scheme, alice.pubkey_hash(), None);
    chain
        .add_block(mine_block_template(t1, None).unwrap())
        .unwrap();

    let fee = COIN / 1000;
    let alice_utxos = chain.utxos_for_owner(alice.scheme, &alice.pubkey_hash());
    let fund_tx =
        build_and_sign_transaction(&alice, &alice_utxos, &multisig_addr, 30 * COIN, fee).unwrap();
    chain.add_to_mempool(fund_tx).unwrap();
    let t2 = chain.create_block_template(alice.scheme, alice.pubkey_hash(), None);
    chain
        .add_block(mine_block_template(t2, None).unwrap())
        .unwrap();

    let ms_utxos = chain.utxos_for_owner(SignatureScheme::PqScript, &multisig.script_hash());
    assert_eq!(ms_utxos.len(), 1);
    assert_eq!(ms_utxos[0].output.amount, 30 * COIN);

    // 1-of-3 signature MUST be rejected.
    let bad_1_of_3 = build_script_spend_transaction(
        &ms_utxos,
        &multisig,
        &bob.address(),
        18 * COIN,
        fee,
        0,
        |sh| {
            Ok(PqScript::witness_for_multisig(vec![(
                0,
                alice.sign(sh.as_bytes())?,
            )]))
        },
    )
    .unwrap();
    assert!(chain.add_to_mempool(bad_1_of_3).is_err());

    // Duplicate signer index (Alice signing twice) MUST be rejected.
    let bad_dup = build_script_spend_transaction(
        &ms_utxos,
        &multisig,
        &bob.address(),
        18 * COIN,
        fee,
        0,
        |sh| {
            let s = alice.sign(sh.as_bytes())?;
            Ok(PqScript::witness_for_multisig(vec![(0, s.clone()), (0, s)]))
        },
    )
    .unwrap();
    assert!(chain.add_to_mempool(bad_dup).is_err());

    // Valid cross-family 2-of-3 spend: Alice (ML-DSA-65, idx 0) + Vault (SLH-DSA-128s, idx 2)!
    let good_tx = build_script_spend_transaction(
        &ms_utxos,
        &multisig,
        &bob.address(),
        18 * COIN,
        fee,
        0,
        |sh| {
            Ok(PqScript::witness_for_multisig(vec![
                (0, alice.sign(sh.as_bytes())?),
                (2, vault.sign(sh.as_bytes())?),
            ]))
        },
    )
    .unwrap();
    assert!(chain.add_to_mempool(good_tx).unwrap());

    let t3 = chain.create_block_template(alice.scheme, alice.pubkey_hash(), None);
    chain
        .add_block(mine_block_template(t3, None).unwrap())
        .unwrap();

    assert_eq!(
        chain.balance_for_owner(bob.scheme, &bob.pubkey_hash()),
        18 * COIN
    );
    assert_eq!(
        chain.balance_for_owner(SignatureScheme::PqScript, &multisig.script_hash()),
        12 * COIN - fee
    );
}

#[test]
fn pqscript_timelock_cltv_enforcement() {
    let alice = PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128f).unwrap();
    let bob = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();
    let mut chain = Blockchain::new(fast_config());

    // Lock funds for Alice until block height >= 5.
    let timelock = PqScript::timelock(5, alice.scheme, alice.public_key.clone()).unwrap();
    let fee = COIN / 1000;

    // Block #1: coinbase to Alice; Block #2: Alice locks 20 PQC into timelock vault.
    let t1 = chain.create_block_template(alice.scheme, alice.pubkey_hash(), None);
    chain
        .add_block(mine_block_template(t1, None).unwrap())
        .unwrap();
    let utxos = chain.utxos_for_owner(alice.scheme, &alice.pubkey_hash());
    let fund =
        build_and_sign_transaction(&alice, &utxos, &timelock.address(), 20 * COIN, fee).unwrap();
    chain.add_to_mempool(fund).unwrap();
    let t2 = chain.create_block_template(alice.scheme, alice.pubkey_hash(), None);
    chain
        .add_block(mine_block_template(t2, None).unwrap())
        .unwrap();
    assert_eq!(chain.height(), 2);

    let tl_utxos = chain.utxos_for_owner(SignatureScheme::PqScript, &timelock.script_hash());

    // Early spend at height 2 (next height 3) MUST fail even with lock_time=5 or lock_time=2.
    let too_early_low_lt = build_script_spend_transaction(
        &tl_utxos,
        &timelock,
        &bob.address(),
        15 * COIN,
        fee,
        2,
        |sh| Ok(PqScript::witness_for_timelock(alice.sign(sh.as_bytes())?)),
    )
    .unwrap();
    assert!(chain.add_to_mempool(too_early_low_lt).is_err());

    let too_early_high_lt = build_script_spend_transaction(
        &tl_utxos,
        &timelock,
        &bob.address(),
        15 * COIN,
        fee,
        5,
        |sh| Ok(PqScript::witness_for_timelock(alice.sign(sh.as_bytes())?)),
    )
    .unwrap();
    assert!(chain.add_to_mempool(too_early_high_lt.clone()).is_err());

    // Mine blocks #3 and #4 so next block height reaches 5.
    for _ in 0..2 {
        let tmpl = chain.create_block_template(alice.scheme, alice.pubkey_hash(), None);
        chain
            .add_block(mine_block_template(tmpl, None).unwrap())
            .unwrap();
    }
    assert_eq!(chain.height(), 4);

    // Now next height is 5: spend succeeds and confirms in block #5!
    assert!(chain.add_to_mempool(too_early_high_lt).unwrap());
    let t5 = chain.create_block_template(alice.scheme, alice.pubkey_hash(), None);
    chain
        .add_block(mine_block_template(t5, None).unwrap())
        .unwrap();
    assert_eq!(
        chain.balance_for_owner(bob.scheme, &bob.pubkey_hash()),
        15 * COIN
    );
}

#[test]
fn pqscript_sha3_htlc_claim_and_timeout_refund() {
    let alice = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();
    let bob = PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128f).unwrap();
    let mut chain = Blockchain::new(fast_config());

    let preimage = b"atomic-pq-swap-2026";
    let secret_hash = sha3_hash_lock(preimage);
    let refund_height = 6u64;
    let fee = COIN / 1000;

    let htlc_claim_contract = PqScript::htlc(
        secret_hash,
        bob.scheme,
        bob.public_key.clone(),
        refund_height,
        alice.scheme,
        alice.public_key.clone(),
    )
    .unwrap();

    let htlc_refund_contract = PqScript::htlc(
        sha3_hash_lock(b"unrevealed-secret-for-refund-branch"),
        bob.scheme,
        bob.public_key.clone(),
        refund_height,
        alice.scheme,
        alice.public_key.clone(),
    )
    .unwrap();

    // Block #1 & #2: Mine 2 UTXOs for Alice.
    for _ in 0..2 {
        let tmpl = chain.create_block_template(alice.scheme, alice.pubkey_hash(), None);
        chain
            .add_block(mine_block_template(tmpl, None).unwrap())
            .unwrap();
    }

    // Block #3: Fund BOTH HTLCs (15 PQC each).
    let alice_utxos = chain.utxos_for_owner(alice.scheme, &alice.pubkey_hash());
    let fund1 = build_and_sign_transaction(
        &alice,
        &[alice_utxos[0].clone()],
        &htlc_claim_contract.address(),
        15 * COIN,
        fee,
    )
    .unwrap();
    let fund2 = build_and_sign_transaction(
        &alice,
        &[alice_utxos[1].clone()],
        &htlc_refund_contract.address(),
        15 * COIN,
        fee,
    )
    .unwrap();
    chain.add_to_mempool(fund1).unwrap();
    chain.add_to_mempool(fund2).unwrap();
    let t3 = chain.create_block_template(alice.scheme, alice.pubkey_hash(), None);
    chain
        .add_block(mine_block_template(t3, None).unwrap())
        .unwrap();

    // --- Branch 1: HTLC Claim with SHA3-256 preimage ---
    let h1_utxos = chain.utxos_for_owner(
        SignatureScheme::PqScript,
        &htlc_claim_contract.script_hash(),
    );

    // Wrong preimage MUST fail OP_EQUALVERIFY.
    let bad_claim = build_script_spend_transaction(
        &h1_utxos,
        &htlc_claim_contract,
        &bob.address(),
        14 * COIN,
        fee,
        0,
        |sh| {
            Ok(PqScript::witness_for_htlc_claim(
                bob.sign(sh.as_bytes())?,
                b"wrong-preimage".to_vec(),
            ))
        },
    )
    .unwrap();
    assert!(chain.add_to_mempool(bad_claim).is_err());

    // Correct preimage + Bob's SLH-DSA-128f signature succeeds immediately!
    let good_claim = build_script_spend_transaction(
        &h1_utxos,
        &htlc_claim_contract,
        &bob.address(),
        14 * COIN,
        fee,
        0,
        |sh| {
            Ok(PqScript::witness_for_htlc_claim(
                bob.sign(sh.as_bytes())?,
                preimage.to_vec(),
            ))
        },
    )
    .unwrap();
    assert!(chain.add_to_mempool(good_claim).unwrap());
    let t4 = chain.create_block_template(alice.scheme, alice.pubkey_hash(), None);
    chain
        .add_block(mine_block_template(t4, None).unwrap())
        .unwrap();
    assert_eq!(
        chain.balance_for_owner(bob.scheme, &bob.pubkey_hash()),
        14 * COIN
    );

    // --- Branch 2: HTLC Timeout Refund after refund_height (6) ---
    let h2_utxos = chain.utxos_for_owner(
        SignatureScheme::PqScript,
        &htlc_refund_contract.script_hash(),
    );
    let refund_tx = build_script_spend_transaction(
        &h2_utxos,
        &htlc_refund_contract,
        &alice.address(),
        14 * COIN,
        fee,
        refund_height,
        |sh| {
            Ok(PqScript::witness_for_htlc_refund(
                alice.sign(sh.as_bytes())?,
            ))
        },
    )
    .unwrap();

    // At height 4 (next height 5 < 6), refund MUST fail!
    assert!(chain.add_to_mempool(refund_tx.clone()).is_err());

    // Mine block #5 so next height is 6 -> Alice's timeout refund succeeds in block #6!
    let t5 = chain.create_block_template(bob.scheme, bob.pubkey_hash(), None);
    chain
        .add_block(mine_block_template(t5, None).unwrap())
        .unwrap();
    let alice_bal_before = chain.balance_for_owner(alice.scheme, &alice.pubkey_hash());

    assert!(chain.add_to_mempool(refund_tx).unwrap());
    let t6 = chain.create_block_template(bob.scheme, bob.pubkey_hash(), None);
    chain
        .add_block(mine_block_template(t6, None).unwrap())
        .unwrap();

    assert_eq!(
        chain.balance_for_owner(alice.scheme, &alice.pubkey_hash()),
        alice_bal_before + 14 * COIN
    );
}

#[tokio::test]
async fn rosetta_data_and_offline_construction_flow() {
    let tmp_root = std::env::temp_dir().join(format!(
        "pqchain_rosetta_test_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));

    let rpc_port = find_free_port().await;
    let rpc_addr = format!("127.0.0.1:{rpc_port}");
    let base = format!("http://{rpc_addr}");

    let state = NodeState::new(
        tmp_root.clone(),
        "127.0.0.1:0".to_string(),
        rpc_addr.clone(),
        fast_config(),
        None,
    )
    .unwrap();

    let app = pqchain::api::build_router(std::sync::Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind(&rpc_addr).await.unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();
    let net = serde_json::json!({ "blockchain": "pqchain", "network": "testnet" });

    // 1. Network discovery & options
    let list: serde_json::Value = client
        .post(format!("{base}/rosetta/network/list"))
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list["network_identifiers"][0]["blockchain"], "pqchain");

    let opts: serde_json::Value = client
        .post(format!("{base}/rosetta/network/options"))
        .json(&serde_json::json!({ "network_identifier": net }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(opts["version"]["rosetta_version"], "1.4.13");

    // 2. Offline address derivation (ML-DSA-65 + SLH-DSA-128f)
    let alice = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();
    let bob = PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128f).unwrap();

    let derive_alice: serde_json::Value = client
        .post(format!("{base}/rosetta/construction/derive"))
        .json(&serde_json::json!({
            "network_identifier": net,
            "public_key": {
                "hex_bytes": hex::encode(&alice.public_key),
                "curve_type": "ml-dsa-65"
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        derive_alice["account_identifier"]["address"],
        alice.address()
    );

    let derive_bob: serde_json::Value = client
        .post(format!("{base}/rosetta/construction/derive"))
        .json(&serde_json::json!({
            "network_identifier": net,
            "public_key": {
                "hex_bytes": hex::encode(&bob.public_key),
                "curve_type": "slh-dsa-128f"
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(derive_bob["account_identifier"]["address"], bob.address());

    // 3. Mine Block #1 to Alice and inspect Data API (status, block, account/balance, account/coins)
    state
        .mine_one_block(&alice.address(), Some("rosetta-b1".to_string()))
        .await
        .unwrap();

    let status: serde_json::Value = client
        .post(format!("{base}/rosetta/network/status"))
        .json(&serde_json::json!({ "network_identifier": net }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["current_block_identifier"]["index"], 1);

    let bal_alice: serde_json::Value = client
        .post(format!("{base}/rosetta/account/balance"))
        .json(&serde_json::json!({
            "network_identifier": net,
            "account_identifier": { "address": alice.address() }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        bal_alice["balances"][0]["value"],
        INITIAL_BLOCK_REWARD.to_string()
    );
    assert_eq!(bal_alice["coins"].as_array().unwrap().len(), 1);

    // 4. Full Offline HSM Construction Pipeline: Alice (ML-DSA-65) -> Bob (SLH-DSA-128f) 17 PQC
    let send_quanta = 17 * COIN;
    let ops = serde_json::json!([
        {
            "operation_identifier": { "index": 0 },
            "type": "TRANSFER",
            "account": { "address": alice.address() },
            "amount": { "value": format!("-{send_quanta}"), "currency": { "symbol": "PQC", "decimals": 8 } }
        },
        {
            "operation_identifier": { "index": 1 },
            "type": "TRANSFER",
            "account": { "address": bob.address() },
            "amount": { "value": send_quanta.to_string(), "currency": { "symbol": "PQC", "decimals": 8 } }
        }
    ]);

    let pre: serde_json::Value = client
        .post(format!("{base}/rosetta/construction/preprocess"))
        .json(&serde_json::json!({ "network_identifier": net, "operations": ops }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let meta: serde_json::Value = client
        .post(format!("{base}/rosetta/construction/metadata"))
        .json(&serde_json::json!({ "network_identifier": net, "options": pre["options"] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let payloads: serde_json::Value = client
        .post(format!("{base}/rosetta/construction/payloads"))
        .json(&serde_json::json!({
            "network_identifier": net,
            "operations": ops,
            "metadata": meta["metadata"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let unsigned_tx = payloads["unsigned_transaction"].as_str().unwrap();
    let payload_list = payloads["payloads"].as_array().unwrap();
    assert_eq!(payload_list.len(), 1);

    // Offline HSM signing step (key never sent to the node!)
    let sighash_hex = payload_list[0]["hex_bytes"].as_str().unwrap();
    let sighash_bytes = hex::decode(sighash_hex).unwrap();
    let raw_sig = alice.sign(&sighash_bytes).unwrap();

    let combine: serde_json::Value = client
        .post(format!("{base}/rosetta/construction/combine"))
        .json(&serde_json::json!({
            "network_identifier": net,
            "unsigned_transaction": unsigned_tx,
            "signatures": [{
                "signing_payload": payload_list[0],
                "public_key": { "hex_bytes": hex::encode(&alice.public_key), "curve_type": "ml-dsa-65" },
                "signature_type": "ml-dsa-65",
                "hex_bytes": hex::encode(&raw_sig)
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let signed_tx = combine["signed_transaction"].as_str().unwrap();

    // Parse & Hash audit before broadcast
    let parsed: serde_json::Value = client
        .post(format!("{base}/rosetta/construction/parse"))
        .json(&serde_json::json!({
            "network_identifier": net,
            "signed": true,
            "transaction": signed_tx
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        parsed["account_identifier_signers"][0]["address"],
        alice.address()
    );

    let hashed: serde_json::Value = client
        .post(format!("{base}/rosetta/construction/hash"))
        .json(&serde_json::json!({ "network_identifier": net, "signed_transaction": signed_tx }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let expected_txid = hashed["transaction_identifier"]["hash"]
        .as_str()
        .unwrap()
        .to_string();

    // Submit signed tx via Rosetta Construction API
    let submitted: serde_json::Value = client
        .post(format!("{base}/rosetta/construction/submit"))
        .json(&serde_json::json!({ "network_identifier": net, "signed_transaction": signed_tx }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(submitted["transaction_identifier"]["hash"], expected_txid);

    // Check mempool via Rosetta Data API
    let mp: serde_json::Value = client
        .post(format!("{base}/rosetta/mempool"))
        .json(&serde_json::json!({ "network_identifier": net }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mp["transaction_identifiers"][0]["hash"], expected_txid);

    // Mine Block #2 and confirm Bob's SLH-DSA-128f balance & Rosetta block view
    state
        .mine_one_block(&alice.address(), Some("rosetta-b2".to_string()))
        .await
        .unwrap();

    let bal_bob: serde_json::Value = client
        .post(format!("{base}/rosetta/account/balance"))
        .json(&serde_json::json!({
            "network_identifier": net,
            "account_identifier": { "address": bob.address() }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bal_bob["balances"][0]["value"], send_quanta.to_string());
    assert_eq!(bal_bob["metadata"]["scheme"], "slh-dsa-128f");

    let blk2: serde_json::Value = client
        .post(format!("{base}/rosetta/block"))
        .json(&serde_json::json!({
            "network_identifier": net,
            "block_identifier": { "index": 2 }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(blk2["block"]["transactions"].as_array().unwrap().len(), 2);

    server.abort();
    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[test]
fn configurable_emission_halving_and_treasury_sunset_enforcement() {
    let miner = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();
    let bob = PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128f).unwrap();
    let vault_key = PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128s).unwrap();

    // Protocol treasury is itself a PQScript 2-of-3 Cross-Family Multisig vault!
    let treasury_script = PqScript::multisig(
        2,
        vec![
            (miner.scheme, miner.public_key.clone()),
            (bob.scheme, bob.public_key.clone()),
            (vault_key.scheme, vault_key.public_key.clone()),
        ],
    )
    .unwrap();
    let treasury_addr = treasury_script.address();

    // >25% treasury cap must be rejected by config validation.
    let bad_cfg = ChainConfig {
        treasury: Some(TreasuryConfig {
            address: treasury_addr.clone(),
            share_bps: 3000,
            sunset_height: 10,
        }),
        ..fast_config()
    };
    assert!(bad_cfg.validate().is_err());

    let cfg = ChainConfig {
        network_name: "public-testnet-alpha".to_string(),
        initial_block_reward: 100 * COIN,
        halving_interval: 3, // Halves at height 3 (100 -> 50 PQC)
        treasury: Some(TreasuryConfig {
            address: treasury_addr.clone(),
            share_bps: 1000,  // 10% of block subsidy
            sunset_height: 4, // Active through height 4; automatically 0% from height 5+
        }),
        ..fast_config()
    };
    cfg.validate().unwrap();

    // Genesis hash isolation: different treasury_bps MUST yield a different genesis block hash!
    let alt_cfg = ChainConfig {
        treasury: None,
        ..cfg.clone()
    };
    let mut chain = Blockchain::new(cfg.clone());
    let alt_chain = Blockchain::new(alt_cfg);
    assert_ne!(chain.genesis().hash(), alt_chain.genesis().hash());

    // Blocks #1 & #2 (Epoch 0: 100 PQC): 90 PQC miner + 10 PQC PQScript treasury each.
    for _ in 0..2 {
        let tmpl = chain.create_block_template(miner.scheme, miner.pubkey_hash(), None);
        chain
            .add_block(mine_block_template(tmpl, None).unwrap())
            .unwrap();
    }
    assert_eq!(
        chain.balance_for_owner(miner.scheme, &miner.pubkey_hash()),
        180 * COIN
    );
    assert_eq!(
        chain.balance_for_owner(SignatureScheme::PqScript, &treasury_script.script_hash()),
        20 * COIN
    );

    // Rogue miner attempting to skip the treasury payout at height #3 MUST be rejected by consensus!
    let mut rogue = chain.create_block_template(miner.scheme, miner.pubkey_hash(), None);
    let subsidy_h3 = cfg.block_subsidy(3); // 50 PQC after halving!
    assert_eq!(subsidy_h3, 50 * COIN);
    rogue.transactions[0] = pqchain::types::Transaction::new_coinbase(
        3,
        miner.scheme,
        miner.pubkey_hash(),
        subsidy_h3, // Keeps all 50 PQC, pays 0 to treasury!
        Some("rogue".to_string()),
    );
    let txids: Vec<_> = rogue.transactions.iter().map(|t| t.txid()).collect();
    let wtxids: Vec<_> = rogue.transactions.iter().map(|t| t.wtxid()).collect();
    rogue.header.merkle_root = pqchain::types::compute_merkle_root(&txids);
    rogue.header.witness_root = pqchain::types::compute_merkle_root(&wtxids);
    let mined_rogue = mine_block_template(rogue, None).unwrap();
    assert!(
        chain.add_block(mined_rogue).is_err(),
        "consensus MUST reject block skipping protocol treasury"
    );

    // Submit a tx with 0.5 PQC fee: 100% of tx fees MUST go to the miner, NOT treasury!
    let fee = COIN / 2;
    let miner_utxos = chain.utxos_for_owner(miner.scheme, &miner.pubkey_hash());
    let tx = build_and_sign_transaction(
        &miner,
        &[miner_utxos[0].clone()],
        &bob.address(),
        10 * COIN,
        fee,
    )
    .unwrap();
    chain.add_to_mempool(tx).unwrap();

    // Block #3 (halved to 50 PQC): treasury gets 5 PQC, miner gets 45 PQC + 0.5 PQC fee.
    let t3 = chain.create_block_template(miner.scheme, miner.pubkey_hash(), None);
    let b3 = mine_block_template(t3, None).unwrap();
    assert_eq!(b3.transactions[0].outputs.len(), 2);
    assert_eq!(b3.transactions[0].outputs[0].amount, 45 * COIN + fee);
    assert_eq!(b3.transactions[0].outputs[1].amount, 5 * COIN);
    chain.add_block(b3).unwrap();

    // Block #4 (last active treasury block at sunset_height = 4): treasury gets 5 PQC (total 30 PQC).
    let t4 = chain.create_block_template(miner.scheme, miner.pubkey_hash(), None);
    chain
        .add_block(mine_block_template(t4, None).unwrap())
        .unwrap();
    assert_eq!(
        chain.balance_for_owner(SignatureScheme::PqScript, &treasury_script.script_hash()),
        30 * COIN
    );

    // Block #5 (height 5 > sunset_height 4): automatic sunset! 100% (50 PQC) goes to miner!
    let t5 = chain.create_block_template(miner.scheme, miner.pubkey_hash(), None);
    let b5 = mine_block_template(t5, None).unwrap();
    assert_eq!(b5.transactions[0].outputs.len(), 1);
    assert_eq!(b5.transactions[0].outputs[0].amount, 50 * COIN);
    chain.add_block(b5).unwrap();
    assert_eq!(
        chain.balance_for_owner(SignatureScheme::PqScript, &treasury_script.script_hash()),
        30 * COIN
    );
}

#[tokio::test]
async fn exchange_webhooks_and_rosetta_search_e2e() {
    use axum::body::Bytes;
    use axum::http::HeaderMap;
    use axum::routing::post;
    use pqchain::webhooks::sign_webhook_payload;
    use std::sync::Arc;
    use tokio::sync::Mutex;

    let tmp_root = std::env::temp_dir().join(format!(
        "pqchain_webhook_e2e_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));

    let secret = "exchange-hmac-secret-2026-pqchain".to_string();
    let received: Arc<Mutex<Vec<(String, serde_json::Value)>>> = Arc::new(Mutex::new(Vec::new()));

    // Spin up a mock Exchange Webhook Receiver that strictly validates X-PQChain-Signature (HMAC-SHA3-256).
    let hook_port = find_free_port().await;
    let hook_url = format!("http://127.0.0.1:{hook_port}/hooks/pqchain");
    let rx_log = Arc::clone(&received);
    let rx_secret = secret.clone();
    let hook_app = axum::Router::new().route(
        "/hooks/pqchain",
        post(move |headers: HeaderMap, body: Bytes| {
            let rx_log = Arc::clone(&rx_log);
            let rx_secret = rx_secret.clone();
            async move {
                let ts: u64 = headers
                    .get("x-pqchain-timestamp")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse().ok())
                    .expect("missing X-PQChain-Timestamp");
                let sig = headers
                    .get("x-pqchain-signature")
                    .and_then(|v| v.to_str().ok())
                    .expect("missing X-PQChain-Signature");
                let expected = sign_webhook_payload(&rx_secret, ts, &body);
                assert_eq!(sig, expected, "HMAC-SHA3-256 webhook signature mismatch!");

                let evt = headers
                    .get("x-pqchain-event")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
                rx_log.lock().await.push((evt, json));
                axum::http::StatusCode::OK
            }
        }),
    );
    let hook_listener = tokio::net::TcpListener::bind(format!("127.0.0.1:{hook_port}"))
        .await
        .unwrap();
    let hook_server = tokio::spawn(async move {
        let _ = axum::serve(hook_listener, hook_app).await;
    });

    // Spin up PQChain node RPC + Rosetta + Webhooks API.
    let rpc_port = find_free_port().await;
    let rpc_addr = format!("127.0.0.1:{rpc_port}");
    let base = format!("http://{rpc_addr}");
    let admin_token = "test-exchange-admin-token-01";
    let state = NodeState::new_with_options(
        tmp_root.clone(),
        "127.0.0.1:0".to_string(),
        rpc_addr.clone(),
        fast_config(),
        None,
        NodeOptions {
            admin_token: Some(admin_token.to_string()),
            allow_private_webhooks: true,
            ..NodeOptions::default()
        },
    )
    .unwrap();
    let app = pqchain::api::build_router(Arc::clone(&state));
    let rpc_listener = tokio::net::TcpListener::bind(&rpc_addr).await.unwrap();
    let rpc_server = tokio::spawn(async move {
        let _ = axum::serve(rpc_listener, app).await;
    });

    let client = reqwest::Client::new();
    let alice = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();
    let bob_deposit = PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128f).unwrap();

    // Register webhook watching Bob's deposit address with min_confirmations = 2.
    let reg: serde_json::Value = client
        .post(format!("{base}/api/webhooks"))
        .bearer_auth(admin_token)
        .json(&serde_json::json!({
            "url": hook_url,
            "secret": secret,
            "addresses": [bob_deposit.address()],
            "min_confirmations": 2
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let wh_id = reg["id"].as_str().unwrap().to_string();

    // Send a signed test ping first.
    let ping: serde_json::Value = client
        .post(format!("{base}/api/webhooks/{wh_id}/test"))
        .bearer_auth(admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ping["success"], true);

    // Block #1: Mine 50 PQC to Alice (does NOT touch Bob, so shouldn't trigger Bob deposit events).
    state.mine_one_block(&alice.address(), None).await.unwrap();

    // Alice sends 9 PQC deposit to Bob -> triggers `tx.mempool` webhook!
    let alice_utxos = state
        .chain
        .read()
        .await
        .utxos_for_owner(alice.scheme, &alice.pubkey_hash());
    let deposit_tx = build_and_sign_transaction(
        &alice,
        &alice_utxos,
        &bob_deposit.address(),
        9 * COIN,
        COIN / 1000,
    )
    .unwrap();
    let deposit_txid = deposit_tx.txid().to_hex();
    state.submit_transaction(deposit_tx, None).await.unwrap();

    wait_until(30, || async {
        received.lock().await.iter().any(|(e, _)| e == "tx.mempool")
    })
    .await;

    // Block #2 (1 confirmation): triggers `tx.confirmed` webhook!
    state.mine_one_block(&alice.address(), None).await.unwrap();
    wait_until(30, || async {
        received
            .lock()
            .await
            .iter()
            .any(|(e, _)| e == "tx.confirmed")
    })
    .await;

    // Block #3 (2 confirmations == min_confirmations): triggers `tx.finalized` webhook!
    state.mine_one_block(&alice.address(), None).await.unwrap();
    wait_until(30, || async {
        received
            .lock()
            .await
            .iter()
            .any(|(e, _)| e == "tx.finalized")
    })
    .await;

    // Verify Rosetta Indexer `/rosetta/search/transactions` returns Bob's deposit!
    let net = serde_json::json!({ "blockchain": "pqchain", "network": "testnet" });
    let search: serde_json::Value = client
        .post(format!("{base}/rosetta/search/transactions"))
        .json(&serde_json::json!({
            "network_identifier": net,
            "account_identifier": { "address": bob_deposit.address() }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(search["total_count"], 1);
    assert_eq!(
        search["transactions"][0]["transaction"]["transaction_identifier"]["hash"],
        deposit_txid
    );

    // Verify `/rosetta/call` (`validate_address` + `estimate_fee`).
    let val_resp: serde_json::Value = client
        .post(format!("{base}/rosetta/call"))
        .json(&serde_json::json!({
            "network_identifier": net,
            "method": "validate_address",
            "parameters": { "address": bob_deposit.address() }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(val_resp["result"]["valid"], true);
    assert_eq!(val_resp["result"]["scheme"], "slh-dsa-128f");

    let fee_resp: serde_json::Value = client
        .post(format!("{base}/rosetta/call"))
        .json(&serde_json::json!({
            "network_identifier": net,
            "method": "estimate_fee",
            "parameters": { "scheme": "slh-dsa-128f" }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fee_resp["result"]["recommended_fee_quanta"], 200_000);

    // Check delivery audit log.
    let deliveries: serde_json::Value = client
        .get(format!("{base}/api/webhooks/deliveries"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let arr = deliveries.as_array().unwrap();
    assert!(arr.len() >= 4);
    assert!(arr.iter().all(|d| d["success"] == true));

    hook_server.abort();
    rpc_server.abort();
    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[tokio::test]
async fn p0_1_authenticated_p2p_handshake_mitm_bad_sig_and_pinning() {
    use pqchain::crypto::{NodeIdentity, compute_p2p_handshake_transcript};
    use pqchain::p2p::{P2pMessage, read_raw_frame, write_raw_frame};
    use pqchain::types::PROTOCOL_VERSION;
    use std::collections::HashMap;
    use std::sync::Arc;

    let tmp_root = std::env::temp_dir().join(format!(
        "pqchain_test_p0_1_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&tmp_root);

    // 1. Verify encrypted persistent ML-DSA-65 node identity on disk (no plaintext secret key).
    let id_dir = tmp_root.join("encrypted_id");
    let id1 = NodeIdentity::load_or_create(&id_dir, Some("correct-passphrase-123")).unwrap();
    let raw_id_json = std::fs::read_to_string(id_dir.join("node_identity.json")).unwrap();
    assert!(
        !raw_id_json.contains(&hex::encode(&id1.keypair.secret_key)),
        "node_identity.json must never contain plaintext secret key bytes"
    );
    assert!(
        NodeIdentity::load_or_create(&id_dir, Some("wrong-passphrase")).is_err(),
        "wrong passphrase must fail to decrypt node_identity.json"
    );
    let id1_reloaded =
        NodeIdentity::load_or_create(&id_dir, Some("correct-passphrase-123")).unwrap();
    assert_eq!(id1.node_id, id1_reloaded.node_id);
    assert_eq!(id1.keypair.public_key, id1_reloaded.keypair.public_key);

    // 2. Start responder node n1 with RPC to inspect /api/status and /api/peers.
    let n1_p2p = format!("127.0.0.1:{}", find_free_port().await);
    let n1_rpc = format!("127.0.0.1:{}", find_free_port().await);
    let n1 = NodeState::new(
        tmp_root.join("n1"),
        n1_p2p.clone(),
        n1_rpc.clone(),
        fast_config(),
        None,
    )
    .unwrap();
    n1.start_background_services(vec![]).await.unwrap();
    let app = pqchain::api::build_router(Arc::clone(&n1));
    let rpc_listener = tokio::net::TcpListener::bind(&n1_rpc).await.unwrap();
    let rpc_server = tokio::spawn(async move {
        let _ = axum::serve(rpc_listener, app).await;
    });

    // 3. Valid authenticated peer connects to n1 and appears in /api/status and /api/peers.
    let n2_p2p = format!("127.0.0.1:{}", find_free_port().await);
    let n2_rpc = format!("127.0.0.1:{}", find_free_port().await);
    let mut good_pins = HashMap::new();
    good_pins.insert(n1_p2p.clone(), n1.node_id.clone());
    let n2 = NodeState::new_with_options(
        tmp_root.join("n2"),
        n2_p2p,
        n2_rpc,
        fast_config(),
        None,
        NodeOptions {
            pinned_peers: good_pins,
            ..NodeOptions::default()
        },
    )
    .unwrap();
    n2.start_background_services(vec![n1_p2p.clone()])
        .await
        .unwrap();

    wait_until(40, || async {
        !n1.list_peers().await.is_empty() && !n2.list_peers().await.is_empty()
    })
    .await;

    let client = reqwest::Client::new();
    let status: serde_json::Value = client
        .get(format!("http://{n1_rpc}/api/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["node_id"], n1.node_id);
    assert_eq!(
        status["identity_public_key_hex"],
        hex::encode(&n1.node_identity.keypair.public_key)
    );

    let peers: serde_json::Value = client
        .get(format!("http://{n1_rpc}/api/peers"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let peers_arr = peers.as_array().unwrap();
    assert_eq!(peers_arr.len(), 1);
    assert_eq!(peers_arr[0]["peer_id"], n2.node_id);
    assert_eq!(peers_arr[0]["authenticated"], true);

    // 4. Pinned peer ID mismatch must be rejected.
    let n_wrong_pin = NodeState::new_with_options(
        tmp_root.join("n_wrong_pin"),
        format!("127.0.0.1:{}", find_free_port().await),
        format!("127.0.0.1:{}", find_free_port().await),
        fast_config(),
        None,
        NodeOptions {
            pinned_peers: HashMap::from([(n1_p2p.clone(), "pqnode-0000000000000000".to_string())]),
            ..NodeOptions::default()
        },
    )
    .unwrap();
    n_wrong_pin
        .start_background_services(vec![n1_p2p.clone()])
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert!(
        n_wrong_pin.list_peers().await.is_empty(),
        "peer whose ML-DSA-65 node_id mismatches pinned ID must be rejected"
    );

    // 5. Active MITM proxy that swaps the ML-KEM-768 encapsulation key must be detected and closed!
    let mitm_addr = format!("127.0.0.1:{}", find_free_port().await);
    let mitm_listener = tokio::net::TcpListener::bind(&mitm_addr).await.unwrap();
    let n1_p2p_for_mitm = n1_p2p.clone();
    let mitm_task = tokio::spawn(async move {
        let (mut victim_stream, _) = mitm_listener.accept().await.unwrap();
        let mut real_stream = tokio::net::TcpStream::connect(&n1_p2p_for_mitm)
            .await
            .unwrap();

        // Read real responder's ek, generate MITM's own ek_mitm, send ek_mitm to victim.
        let ek_real = read_raw_frame(&mut real_stream).await.unwrap();
        let (ek_mitm, dk_mitm) = kem_keygen().unwrap();
        write_raw_frame(&mut victim_stream, &ek_mitm).await.unwrap();

        // Victim encapsulates to ek_mitm; MITM decapsulates and encapsulates separately to ek_real.
        let ct_mitm = read_raw_frame(&mut victim_stream).await.unwrap();
        let ss_victim = kem_decaps(&dk_mitm, &ct_mitm).unwrap();
        let (ss_real, ct_real) = kem_encaps(&ek_real).unwrap();
        write_raw_frame(&mut real_stream, &ct_real).await.unwrap();

        let (v_send, v_recv) = derive_p2p_keys(&ss_victim, false);
        let (r_send, r_recv) = derive_p2p_keys(&ss_real, true);

        // Relay AEAD frames 0 (HandshakeIdentity) and 1 (HandshakeAuth) verbatim across both MITM tunnels.
        for counter in 0u64..=1u64 {
            let v_ct = read_raw_frame(&mut victim_stream).await;
            let r_ct = read_raw_frame(&mut real_stream).await;
            let (Ok(v_ct), Ok(r_ct)) = (v_ct, r_ct) else {
                break;
            };
            let v_pt = aead_decrypt(&v_recv, counter, &v_ct).unwrap();
            let r_pt = aead_decrypt(&r_recv, counter, &r_ct).unwrap();
            let _ = write_raw_frame(
                &mut real_stream,
                &aead_encrypt(&r_send, counter, &v_pt).unwrap(),
            )
            .await;
            let _ = write_raw_frame(
                &mut victim_stream,
                &aead_encrypt(&v_send, counter, &r_pt).unwrap(),
            )
            .await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    });

    let n_victim = NodeState::new(
        tmp_root.join("n_victim"),
        format!("127.0.0.1:{}", find_free_port().await),
        format!("127.0.0.1:{}", find_free_port().await),
        fast_config(),
        None,
    )
    .unwrap();
    n_victim
        .start_background_services(vec![mitm_addr])
        .await
        .unwrap();
    let _ = mitm_task.await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        n_victim.list_peers().await.is_empty(),
        "MITM-intercepted session must be rejected and closed by victim"
    );
    assert_eq!(
        n1.list_peers().await.len(),
        1,
        "MITM-intercepted session must never be registered on responder n1"
    );

    // 6. Rogue peer sending a corrupted ML-DSA-65 signature must be rejected by n1.
    let rogue_id = NodeIdentity::load_or_create(&tmp_root.join("rogue"), None).unwrap();
    let my_genesis = n1.chain.read().await.genesis().hash();
    let mut rogue_stream = tokio::net::TcpStream::connect(&n1_p2p).await.unwrap();
    let ek_n1 = read_raw_frame(&mut rogue_stream).await.unwrap();
    let (ss_rogue, ct_rogue) = kem_encaps(&ek_n1).unwrap();
    write_raw_frame(&mut rogue_stream, &ct_rogue).await.unwrap();
    let (rogue_send, rogue_recv) = derive_p2p_keys(&ss_rogue, true);

    let rogue_ident = P2pMessage::HandshakeIdentity {
        node_id: rogue_id.node_id.clone(),
        identity_pk: rogue_id.keypair.public_key.clone(),
        protocol_version: PROTOCOL_VERSION,
        genesis_hash: my_genesis,
    };
    write_raw_frame(
        &mut rogue_stream,
        &aead_encrypt(&rogue_send, 0, &serde_json::to_vec(&rogue_ident).unwrap()).unwrap(),
    )
    .await
    .unwrap();
    let n1_ident_ct = read_raw_frame(&mut rogue_stream).await.unwrap();
    let _n1_ident: P2pMessage =
        serde_json::from_slice(&aead_decrypt(&rogue_recv, 0, &n1_ident_ct).unwrap()).unwrap();

    let transcript = compute_p2p_handshake_transcript(
        &ek_n1,
        &ct_rogue,
        &my_genesis,
        PROTOCOL_VERSION,
        &rogue_id.node_id,
        &n1.node_id,
    );
    let mut bad_sig = rogue_id
        .sign_handshake_transcript(&transcript, true)
        .unwrap();
    bad_sig[42] ^= 0xFF; // Corrupt ML-DSA-65 signature
    let rogue_auth = P2pMessage::HandshakeAuth { signature: bad_sig };
    write_raw_frame(
        &mut rogue_stream,
        &aead_encrypt(&rogue_send, 1, &serde_json::to_vec(&rogue_auth).unwrap()).unwrap(),
    )
    .await
    .unwrap();
    // Read n1's auth frame (counter 1), then verify n1 closes the connection (next read fails/EOF).
    let _ = read_raw_frame(&mut rogue_stream).await;
    let post_reject = read_raw_frame(&mut rogue_stream).await;
    assert!(
        post_reject.is_err(),
        "responder must immediately close connection after receiving bad ML-DSA-65 signature"
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        n1.list_peers().await.len(),
        1,
        "rogue peer with invalid signature must never be added to peer table"
    );

    rpc_server.abort();
    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[tokio::test]
async fn p0_2_rpc_lockdown_bearer_auth_dev_wallet_and_cors() {
    use std::sync::Arc;

    let tmp_root = std::env::temp_dir().join(format!(
        "pqchain_test_p0_2_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&tmp_root);

    // 1. Node with admin_token configured and dev_wallet OFF (production mode).
    let admin_token = "pq-prod-secret-token-999";
    let rpc1 = format!("127.0.0.1:{}", find_free_port().await);
    let state1 = NodeState::new_with_options(
        tmp_root.join("prod"),
        format!("127.0.0.1:{}", find_free_port().await),
        rpc1.clone(),
        fast_config(),
        None,
        NodeOptions {
            admin_token: Some(admin_token.to_string()),
            enable_dev_wallet: false,
            ..NodeOptions::default()
        },
    )
    .unwrap();
    let listener1 = tokio::net::TcpListener::bind(&rpc1).await.unwrap();
    let srv1 = tokio::spawn(async move {
        let _ = axum::serve(listener1, pqchain::api::build_router(Arc::clone(&state1))).await;
    });

    // 2. Default node with NO token and NO --enable-dev-wallet.
    let rpc2 = format!("127.0.0.1:{}", find_free_port().await);
    let state2 = NodeState::new(
        tmp_root.join("default_locked"),
        format!("127.0.0.1:{}", find_free_port().await),
        rpc2.clone(),
        fast_config(),
        None,
    )
    .unwrap();
    let listener2 = tokio::net::TcpListener::bind(&rpc2).await.unwrap();
    let srv2 = tokio::spawn(async move {
        let _ = axum::serve(listener2, pqchain::api::build_router(Arc::clone(&state2))).await;
    });

    let client = reqwest::Client::new();
    let base1 = format!("http://{rpc1}");
    let base2 = format!("http://{rpc2}");
    let miner = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();

    // Public read & launch-site routes work with NO token on BOTH nodes.
    for base in [&base1, &base2] {
        assert_eq!(
            client
                .get(format!("{base}/api/status"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            client
                .get(format!("{base}/api/blocks?limit=8"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            client
                .get(format!("{base}/api/mempool"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            client
                .get(format!("{base}/api/peers"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            client
                .get(format!("{base}/launch"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            client
                .get(format!("{base}/wallet"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            client
                .get(format!("{base}/"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }

    // Mutating & hot-wallet routes return 401 without token on BOTH nodes.
    for base in [&base1, &base2] {
        assert_eq!(
            client
                .post(format!("{base}/api/mine"))
                .json(&serde_json::json!({"address": miner.address(), "blocks": 1}))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        assert_eq!(
            client
                .post(format!("{base}/api/prune"))
                .json(&serde_json::json!({"keep_recent_blocks": 1}))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        assert_eq!(
            client
                .post(format!("{base}/api/peers/connect"))
                .json(&serde_json::json!({"addr": "127.0.0.1:19999"}))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        assert_eq!(
            client
                .post(format!("{base}/api/webhooks"))
                .json(&serde_json::json!({"url": "https://example.com/hook", "secret": "12345678"}))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        assert_eq!(
            client
                .get(format!("{base}/api/wallets"))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        assert_eq!(
            client
                .post(format!("{base}/api/wallets/new"))
                .json(&serde_json::json!({"name": "evil"}))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
    }

    // Wrong bearer token returns 401.
    assert_eq!(
        client
            .post(format!("{base1}/api/mine"))
            .bearer_auth("wrong-token")
            .json(&serde_json::json!({"address": miner.address(), "blocks": 1}))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // Valid bearer token succeeds on admin routes (/api/mine, /api/prune)...
    assert_eq!(
        client
            .post(format!("{base1}/api/mine"))
            .bearer_auth(admin_token)
            .json(&serde_json::json!({"address": miner.address(), "blocks": 1}))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .post(format!("{base1}/api/prune"))
            .bearer_auth(admin_token)
            .json(&serde_json::json!({"keep_recent_blocks": 1}))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    // ...while /api/wallets stays forbidden (403) when --enable-dev-wallet is false.
    assert_eq!(
        client
            .get(format!("{base1}/api/wallets"))
            .bearer_auth(admin_token)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // CORS is allowed on public read routes, NOT on admin routes.
    let public_cors = client
        .get(format!("{base1}/api/status"))
        .header("Origin", "https://pqchain.aemasi10.workers.dev")
        .send()
        .await
        .unwrap();
    assert!(
        public_cors
            .headers()
            .get("access-control-allow-origin")
            .is_some(),
        "public read routes must include CORS header for launch site"
    );

    let admin_cors = client
        .post(format!("{base1}/api/mine"))
        .header("Origin", "https://evil.example")
        .json(&serde_json::json!({"address": miner.address(), "blocks": 1}))
        .send()
        .await
        .unwrap();
    assert!(
        admin_cors
            .headers()
            .get("access-control-allow-origin")
            .is_none(),
        "admin mutating routes must NOT emit permissive CORS headers"
    );

    srv1.abort();
    srv2.abort();
    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[tokio::test]
async fn p0_3_dos_limits_weight_feerate_mempool_eviction_and_peer_ban() {
    use pqchain::crypto::{NodeIdentity, compute_p2p_handshake_transcript};
    use pqchain::p2p::{P2pMessage, read_raw_frame, write_raw_frame};
    use pqchain::types::{Block, BlockHeader, PROTOCOL_VERSION, Transaction, compute_merkle_root};
    use std::net::{IpAddr, Ipv4Addr};

    // 1. Oversized tx + underpriced tx rejected at mempool AND consensus.
    let mut cfg = fast_config();
    cfg.max_tx_bytes = 10_000; // ML-DSA-65 (~5.4 KB) fits; SLH-DSA-128f (~17.2 KB) exceeds cap
    cfg.min_relay_fee_per_kw = 1_000;
    let mut chain = Blockchain::new(cfg.clone());

    let alice = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();
    let bob_slh = PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128f).unwrap();

    // Mine 2 blocks: #1 to Alice (ML-DSA-65), #2 to Bob (SLH-DSA-128f).
    let b1 = mine_block_template(
        chain.create_block_template(alice.scheme, alice.pubkey_hash(), None),
        None,
    )
    .unwrap();
    chain.add_block(b1).unwrap();
    let b2 = mine_block_template(
        chain.create_block_template(bob_slh.scheme, bob_slh.pubkey_hash(), None),
        None,
    )
    .unwrap();
    chain.add_block(b2).unwrap();

    // Oversized SLH-DSA-128f tx (~17.2 KB > 10 KB) rejected at mempool AND consensus.
    let bob_utxos = chain.utxos_for_owner(bob_slh.scheme, &bob_slh.pubkey_hash());
    let oversized_tx = build_and_sign_transaction(
        &bob_slh,
        &bob_utxos,
        &alice.address(),
        10 * COIN,
        COIN / 100,
    )
    .unwrap();
    assert!(oversized_tx.raw_byte_size() > cfg.max_tx_bytes);
    assert!(
        chain.add_to_mempool(oversized_tx.clone()).is_err(),
        "oversized tx must fail mempool"
    );

    let mut bad_block_oversized =
        chain.create_block_template(alice.scheme, alice.pubkey_hash(), None);
    let cb = Transaction::new_coinbase(
        bad_block_oversized.header.height,
        alice.scheme,
        alice.pubkey_hash(),
        chain
            .config
            .block_subsidy(bad_block_oversized.header.height)
            + COIN / 100,
        None,
    );
    bad_block_oversized.transactions = vec![cb, oversized_tx];
    bad_block_oversized.header.merkle_root = compute_merkle_root(
        &bad_block_oversized
            .transactions
            .iter()
            .map(|t| t.txid())
            .collect::<Vec<_>>(),
    );
    bad_block_oversized.header.witness_root = compute_merkle_root(
        &bad_block_oversized
            .transactions
            .iter()
            .map(|t| t.wtxid())
            .collect::<Vec<_>>(),
    );
    let mined_oversized = mine_block_template(bad_block_oversized, None).unwrap();
    assert!(
        chain.add_block(mined_oversized).is_err(),
        "oversized tx must fail consensus"
    );

    // Underpriced tx (10 quanta < ~5,800 quanta min fee) rejected at mempool AND consensus.
    let alice_utxos = chain.utxos_for_owner(alice.scheme, &alice.pubkey_hash());
    let underpriced_tx =
        build_and_sign_transaction(&alice, &alice_utxos, &bob_slh.address(), 10 * COIN, 10)
            .unwrap();
    assert!(
        chain.add_to_mempool(underpriced_tx.clone()).is_err(),
        "underpriced tx must fail mempool"
    );

    let mut bad_block_cheap = chain.create_block_template(alice.scheme, alice.pubkey_hash(), None);
    let cb_cheap = Transaction::new_coinbase(
        bad_block_cheap.header.height,
        alice.scheme,
        alice.pubkey_hash(),
        chain.config.block_subsidy(bad_block_cheap.header.height) + 10,
        None,
    );
    bad_block_cheap.transactions = vec![cb_cheap, underpriced_tx];
    bad_block_cheap.header.merkle_root = compute_merkle_root(
        &bad_block_cheap
            .transactions
            .iter()
            .map(|t| t.txid())
            .collect::<Vec<_>>(),
    );
    bad_block_cheap.header.witness_root = compute_merkle_root(
        &bad_block_cheap
            .transactions
            .iter()
            .map(|t| t.wtxid())
            .collect::<Vec<_>>(),
    );
    let mined_cheap = mine_block_template(bad_block_cheap, None).unwrap();
    assert!(
        chain.add_block(mined_cheap).is_err(),
        "underpriced tx must fail consensus"
    );

    // 2. Mempool byte cap + lowest-feerate eviction + max_block_weight enforcement.
    let mut cfg2 = fast_config();
    cfg2.max_mempool_bytes = 12_000; // Fits 2 ML-DSA-65 txs (~5,400 B each), NOT 3 (~16,200 B)
    cfg2.max_block_weight = 10_000; // Fits 1 ML-DSA-65 tx (~5,817 WU) + header/coinbase, NOT 2 (~11,634 WU)
    let mut chain2 = Blockchain::new(cfg2);

    // Mine 4 independent coinbase UTXOs to Alice so we can build 4 non-conflicting txs.
    for _ in 0..4 {
        let b = mine_block_template(
            chain2.create_block_template(alice.scheme, alice.pubkey_hash(), None),
            None,
        )
        .unwrap();
        chain2.add_block(b).unwrap();
    }
    let utxos = chain2.utxos_for_owner(alice.scheme, &alice.pubkey_hash());
    assert_eq!(utxos.len(), 4);

    let tx_low = build_and_sign_transaction(
        &alice,
        &[utxos[0].clone()],
        &bob_slh.address(),
        10 * COIN,
        100_000,
    )
    .unwrap();
    let tx_mid = build_and_sign_transaction(
        &alice,
        &[utxos[1].clone()],
        &bob_slh.address(),
        10 * COIN,
        500_000,
    )
    .unwrap();
    let tx_tiny = build_and_sign_transaction(
        &alice,
        &[utxos[2].clone()],
        &bob_slh.address(),
        10 * COIN,
        50_000,
    )
    .unwrap();
    let tx_high = build_and_sign_transaction(
        &alice,
        &[utxos[3].clone()],
        &bob_slh.address(),
        10 * COIN,
        5_000_000,
    )
    .unwrap();

    assert!(chain2.add_to_mempool(tx_low.clone()).unwrap());
    assert!(chain2.add_to_mempool(tx_mid.clone()).unwrap());
    assert_eq!(chain2.mempool.len(), 2);

    // Cheaper tx cannot evict existing higher-feerate txs when mempool is full.
    assert!(
        chain2.add_to_mempool(tx_tiny).is_err(),
        "lower-feerate tx must be rejected when mempool byte cap is full"
    );
    // Higher-feerate tx evicts tx_low (lowest feerate) while keeping tx_mid.
    assert!(chain2.add_to_mempool(tx_high.clone()).unwrap());
    assert_eq!(chain2.mempool.len(), 2);
    assert!(
        !chain2.mempool.contains_key(&tx_low.txid()),
        "lowest-feerate tx must be evicted"
    );
    assert!(chain2.mempool.contains_key(&tx_mid.txid()));
    assert!(chain2.mempool.contains_key(&tx_high.txid()));

    // Miner template respects max_block_weight (selects tx_high first, leaves tx_mid for next block).
    let tmpl = chain2.create_block_template(alice.scheme, alice.pubkey_hash(), None);
    assert!(tmpl.weight() <= chain2.config.max_block_weight);
    assert_eq!(
        tmpl.transactions.len(),
        2,
        "only coinbase + 1 highest-feerate tx fit within max_block_weight"
    );
    assert_eq!(tmpl.transactions[1].txid(), tx_high.txid());

    // Manually crafted overweight block (coinbase + tx_mid + tx_high > 10_000 WU) must be rejected by consensus!
    let overweight_txs = vec![
        Transaction::new_coinbase(
            chain2.height() + 1,
            alice.scheme,
            alice.pubkey_hash(),
            chain2.config.block_subsidy(chain2.height() + 1) + 5_500_000,
            None,
        ),
        tx_mid,
        tx_high,
    ];
    let overweight_block = Block {
        header: BlockHeader {
            version: PROTOCOL_VERSION,
            height: chain2.height() + 1,
            prev_hash: chain2.tip().hash(),
            merkle_root: compute_merkle_root(
                &overweight_txs.iter().map(|t| t.txid()).collect::<Vec<_>>(),
            ),
            witness_root: compute_merkle_root(
                &overweight_txs.iter().map(|t| t.wtxid()).collect::<Vec<_>>(),
            ),
            timestamp: chain2.tip().header.timestamp + 1,
            compact_target: chain2.next_compact_target(),
            nonce: 0,
        },
        transactions: overweight_txs,
    };
    assert!(overweight_block.weight() > chain2.config.max_block_weight);
    let mined_overweight = mine_block_template(overweight_block, None).unwrap();
    assert!(
        chain2.add_block(mined_overweight).is_err(),
        "overweight block must be rejected"
    );

    // 3. Flooding P2P peer triggers rate limit + misbehavior score >= 100 -> temporary IP ban!
    let tmp_root = std::env::temp_dir().join(format!(
        "pqchain_test_p0_3_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&tmp_root);
    let p2p_addr = format!("127.0.0.1:{}", find_free_port().await);
    let victim = NodeState::new_with_options(
        tmp_root.join("victim"),
        p2p_addr.clone(),
        format!("127.0.0.1:{}", find_free_port().await),
        fast_config(),
        None,
        NodeOptions {
            p2p_rate_limit_max_msgs: 5,
            p2p_rate_limit_window_secs: 10,
            p2p_ban_duration_secs: 60,
            ..NodeOptions::default()
        },
    )
    .unwrap();
    victim.start_background_services(vec![]).await.unwrap();

    // Perform a valid authenticated handshake as flooder, then burst 15 Ping messages.
    let flooder_id = NodeIdentity::load_or_create(&tmp_root.join("flooder"), None).unwrap();
    let genesis = victim.chain.read().await.genesis().hash();
    let mut stream = tokio::net::TcpStream::connect(&p2p_addr).await.unwrap();
    let ek = read_raw_frame(&mut stream).await.unwrap();
    let (ss, ct) = kem_encaps(&ek).unwrap();
    write_raw_frame(&mut stream, &ct).await.unwrap();
    let (send_key, recv_key) = derive_p2p_keys(&ss, true);

    let ident = P2pMessage::HandshakeIdentity {
        node_id: flooder_id.node_id.clone(),
        identity_pk: flooder_id.keypair.public_key.clone(),
        protocol_version: PROTOCOL_VERSION,
        genesis_hash: genesis,
    };
    write_raw_frame(
        &mut stream,
        &aead_encrypt(&send_key, 0, &serde_json::to_vec(&ident).unwrap()).unwrap(),
    )
    .await
    .unwrap();
    let _ = aead_decrypt(&recv_key, 0, &read_raw_frame(&mut stream).await.unwrap()).unwrap();

    let transcript = compute_p2p_handshake_transcript(
        &ek,
        &ct,
        &genesis,
        PROTOCOL_VERSION,
        &flooder_id.node_id,
        &victim.node_id,
    );
    let sig = flooder_id
        .sign_handshake_transcript(&transcript, true)
        .unwrap();
    let auth = P2pMessage::HandshakeAuth { signature: sig };
    write_raw_frame(
        &mut stream,
        &aead_encrypt(&send_key, 1, &serde_json::to_vec(&auth).unwrap()).unwrap(),
    )
    .await
    .unwrap();
    let _ = aead_decrypt(&recv_key, 1, &read_raw_frame(&mut stream).await.unwrap()).unwrap();

    for i in 0u64..15u64 {
        let ping = P2pMessage::Ping(i);
        let frame = aead_encrypt(&send_key, 2 + i, &serde_json::to_vec(&ping).unwrap()).unwrap();
        if write_raw_frame(&mut stream, &frame).await.is_err() {
            break;
        }
    }

    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    wait_until(40, || async { victim.is_ip_banned(loopback).await }).await;
    assert!(
        victim.is_ip_banned(loopback).await,
        "flooding peer IP must be banned"
    );

    // Subsequent inbound connection from banned IP must be dropped immediately before KEM.
    if let Ok(mut retry_stream) = tokio::net::TcpStream::connect(&p2p_addr).await {
        assert!(
            read_raw_frame(&mut retry_stream).await.is_err(),
            "banned IP must be dropped before completing handshake"
        );
    }

    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[tokio::test]
async fn p0_4_webhook_ssrf_protection() {
    use pqchain::webhooks::{WebhookManager, is_forbidden_webhook_ip, validate_webhook_url};
    use std::net::IpAddr;

    let tmp_root = std::env::temp_dir().join(format!(
        "pqchain_test_p0_4_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&tmp_root);

    // Production webhook manager (allow_private_webhooks = false by default).
    let mgr = WebhookManager::load_or_create(&tmp_root).unwrap();

    let blocked_targets = [
        "http://127.0.0.1:8080/hook",
        "http://localhost:8080/hook",
        "http://10.0.0.1/internal",
        "http://172.16.0.10/internal",
        "http://192.168.1.50/internal",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:8080/hook",
        "http://[::ffff:127.0.0.1]:8080/hook",
        "http://100.64.0.1/cgnat",
        "http://0.0.0.0/hook",
        "ftp://1.1.1.1/not-http",
    ];
    for url in blocked_targets {
        let res = mgr
            .register(
                url.to_string(),
                "super-secret-hmac-key".to_string(),
                vec!["*".to_string()],
                None,
                Some(2),
            )
            .await;
        assert!(
            res.is_err(),
            "production webhook registration MUST reject SSRF target {url}"
        );
    }

    // Public IP literals pass SSRF IP validation (no network call needed).
    assert!(!is_forbidden_webhook_ip(
        "1.1.1.1".parse::<IpAddr>().unwrap()
    ));
    assert!(!is_forbidden_webhook_ip(
        "8.8.8.8".parse::<IpAddr>().unwrap()
    ));
    assert!(!is_forbidden_webhook_ip(
        "2606:4700:4700::1111".parse::<IpAddr>().unwrap()
    ));
    assert!(
        validate_webhook_url("https://1.1.1.1/webhook", false)
            .await
            .is_ok()
    );

    // Opt-in `--allow-private-webhooks` allows local test webhook targets.
    let dev_mgr = WebhookManager::load_or_create_with_policy(&tmp_root.join("dev"), true).unwrap();
    let ok = dev_mgr
        .register(
            "http://127.0.0.1:9999/hook".to_string(),
            "super-secret-hmac-key".to_string(),
            vec!["*".to_string()],
            None,
            Some(2),
        )
        .await;
    assert!(
        ok.is_ok(),
        "--allow-private-webhooks must allow loopback targets for local testing"
    );

    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[tokio::test]
async fn p1_1_peer_discovery_gossip_and_seed_config() {
    let tmp_root = std::env::temp_dir().join(format!(
        "pqchain_test_p1_1_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&tmp_root);

    let seed_p2p = format!("127.0.0.1:{}", find_free_port().await);
    let b_p2p = format!("127.0.0.1:{}", find_free_port().await);
    let c_p2p = format!("127.0.0.1:{}", find_free_port().await);

    let seed = NodeState::new(
        tmp_root.join("seed"),
        seed_p2p.clone(),
        format!("127.0.0.1:{}", find_free_port().await),
        fast_config(),
        None,
    )
    .unwrap();
    let node_b = NodeState::new(
        tmp_root.join("node_b"),
        b_p2p.clone(),
        format!("127.0.0.1:{}", find_free_port().await),
        fast_config(),
        None,
    )
    .unwrap();

    seed.start_background_services(vec![]).await.unwrap();
    node_b
        .start_background_services(vec![seed_p2p.clone()])
        .await
        .unwrap();

    wait_until(40, || async {
        !seed.list_peers().await.is_empty() && !node_b.list_peers().await.is_empty()
    })
    .await;

    // Mine 2 blocks on node_b so the mesh advances to height 2.
    let miner = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();
    node_b.mine_one_block(&miner.address(), None).await.unwrap();
    node_b.mine_one_block(&miner.address(), None).await.unwrap();
    wait_until(40, || async { seed.chain.read().await.height() == 2 }).await;

    // Fresh node_c configured ONLY via `ChainConfig.seed_nodes` (zero CLI bootstrap peers).
    let mut cfg_c = fast_config();
    cfg_c.seed_nodes = vec![seed_p2p.clone()];
    let node_c = NodeState::new(
        tmp_root.join("node_c"),
        c_p2p,
        format!("127.0.0.1:{}", find_free_port().await),
        cfg_c,
        None,
    )
    .unwrap();
    node_c.start_background_services(vec![]).await.unwrap();

    // Node C connects to seed, learns node_b via GetPeers/Peers gossip, dials node_b, and syncs to height 2!
    wait_until(60, || async {
        let height_ok = node_c.chain.read().await.height() == 2;
        let knows_b = node_c.address_book.read().await.contains_key(&b_p2p);
        let connected_two = node_c.list_peers().await.len() >= 2;
        height_ok && knows_b && connected_two
    })
    .await;

    assert_eq!(node_c.chain.read().await.height(), 2);
    assert!(node_c.address_book.read().await.contains_key(&b_p2p));
    assert!(tmp_root.join("node_c").join("peers.json").exists());

    // Verify address book obeys MAX_ADDRESS_BOOK_ENTRIES cap.
    for i in 0..(pqchain::node::MAX_ADDRESS_BOOK_ENTRIES + 25) {
        let port = 20_000 + (i % 40_000);
        let octet = 1 + (i / 40_000);
        let _ = node_c
            .record_known_peer(&format!("198.51.100.{octet}:{port}"), "test")
            .await;
    }
    assert!(node_c.address_book.read().await.len() <= pqchain::node::MAX_ADDRESS_BOOK_ENTRIES);

    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[tokio::test]
async fn p1_2_rate_limited_faucet_drip_confirmation_and_abuse_limits() {
    use pqchain::faucet::FaucetConfig;
    use std::sync::Arc;

    let tmp_root = std::env::temp_dir().join(format!(
        "pqchain_test_p1_2_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&tmp_root);

    let admin_token = "faucet-admin-secret-42";
    let rpc_addr = format!("127.0.0.1:{}", find_free_port().await);
    let base = format!("http://{rpc_addr}");

    let state = NodeState::new_with_options(
        tmp_root.clone(),
        format!("127.0.0.1:{}", find_free_port().await),
        rpc_addr.clone(),
        fast_config(),
        None,
        NodeOptions {
            admin_token: Some(admin_token.to_string()),
            faucet: Some(FaucetConfig {
                wallet_name: "faucet".to_string(),
                drip_amount_quanta: 5 * COIN,
                fee_quanta: COIN / 1000,
                cooldown_secs: 3600,
                max_drips_per_ip: 2,
                max_daily_quanta: 15 * COIN,
            }),
            ..NodeOptions::default()
        },
    )
    .unwrap();

    // Fund the faucet wallet with 3 independent coinbase UTXOs so 3 drips can queue cleanly.
    let faucet_addr = state.faucet.as_ref().unwrap().faucet_address.clone();
    for _ in 0..3 {
        state.mine_one_block(&faucet_addr, None).await.unwrap();
    }

    let listener = tokio::net::TcpListener::bind(&rpc_addr).await.unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, pqchain::api::build_router(Arc::clone(&state))).await;
    });

    let client = reqwest::Client::new();

    // Public status endpoint works without auth and reports live funded faucet balance.
    let status: serde_json::Value = client
        .get(format!("{base}/api/faucet/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["enabled"], true);
    assert_eq!(status["balance_quanta"], 150 * COIN);

    let u1 = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();
    let u2 = PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128f).unwrap();
    let u3 = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();
    let u4 = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();

    // Unauthenticated drip attempt must return 401.
    assert_eq!(
        client
            .post(format!("{base}/api/faucet"))
            .json(&serde_json::json!({ "address": u1.address() }))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // 1. Valid drip to u1 (IP A) succeeds and confirms on-chain.
    let drip1_resp = client
        .post(format!("{base}/api/faucet"))
        .bearer_auth(admin_token)
        .json(&serde_json::json!({ "address": u1.address(), "client_ip": "203.0.113.10" }))
        .send()
        .await
        .unwrap();
    assert_eq!(drip1_resp.status(), 200);
    let drip1: serde_json::Value = drip1_resp.json().await.unwrap();
    assert_eq!(drip1["amount_quanta"], 5 * COIN);

    // Mine a block so drip1 confirms on-chain and verify u1's balance == 5 PQC!
    assert_eq!(
        client
            .post(format!("{base}/api/mine"))
            .bearer_auth(admin_token)
            .json(&serde_json::json!({ "address": faucet_addr, "blocks": 1 }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let u1_info: serde_json::Value = client
        .get(format!("{base}/api/address/{}", u1.address()))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(u1_info["balance_quanta"], 5 * COIN);

    // 2. Per-address cooldown blocks immediate repeat drip to u1 (even from a new IP).
    assert_eq!(
        client
            .post(format!("{base}/api/faucet"))
            .bearer_auth(admin_token)
            .json(&serde_json::json!({ "address": u1.address(), "client_ip": "203.0.113.99" }))
            .send()
            .await
            .unwrap()
            .status(),
        429
    );

    // 3. Second drip from IP A to u2 succeeds (reaches max_drips_per_ip = 2).
    assert_eq!(
        client
            .post(format!("{base}/api/faucet"))
            .bearer_auth(admin_token)
            .json(&serde_json::json!({ "address": u2.address(), "client_ip": "203.0.113.10" }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // 4. Third drip from IP A to u3 is blocked by per-IP rate limit (429).
    assert_eq!(
        client
            .post(format!("{base}/api/faucet"))
            .bearer_auth(admin_token)
            .json(&serde_json::json!({ "address": u3.address(), "client_ip": "203.0.113.10" }))
            .send()
            .await
            .unwrap()
            .status(),
        429
    );

    // 5. Drip from IP B to u3 succeeds (hits 15 PQC daily cap).
    assert_eq!(
        client
            .post(format!("{base}/api/faucet"))
            .bearer_auth(admin_token)
            .json(&serde_json::json!({ "address": u3.address(), "client_ip": "203.0.113.11" }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // 6. Drip from IP C to u4 is blocked by 24h global budget cap (429).
    assert_eq!(
        client
            .post(format!("{base}/api/faucet"))
            .bearer_auth(admin_token)
            .json(&serde_json::json!({ "address": u4.address(), "client_ip": "203.0.113.12" }))
            .send()
            .await
            .unwrap()
            .status(),
        429
    );

    srv.abort();
    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[test]
fn p2_1_coinbase_maturity_100_blocks_enforcement() {
    use pqchain::types::{COINBASE_MATURITY, Transaction, compute_merkle_root};

    // Real Protocol v4 default coinbase maturity = 100 blocks.
    let cfg = ChainConfig {
        initial_difficulty_bits: 8,
        fixed_difficulty: true,
        coinbase_maturity: COINBASE_MATURITY,
        ..ChainConfig::default()
    };
    assert_eq!(cfg.coinbase_maturity, 100);
    let mut chain = Blockchain::new(cfg);

    let alice = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();
    let bob = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();

    // Block #1: coinbase reward to Alice (height = 1).
    let b1 = mine_block_template(
        chain.create_block_template(alice.scheme, alice.pubkey_hash(), None),
        None,
    )
    .unwrap();
    chain.add_block(b1).unwrap();
    let alice_cb_utxos = chain.utxos_for_owner(alice.scheme, &alice.pubkey_hash());
    assert_eq!(alice_cb_utxos.len(), 1);
    assert!(alice_cb_utxos[0].is_coinbase);
    assert_eq!(alice_cb_utxos[0].height, 1);

    // Advance chain to height 99 (98 blocks after #1 -> next block height = 100 -> depth = 99 < 100).
    for _ in 2..=99 {
        let blk = mine_block_template(
            chain.create_block_template(bob.scheme, bob.pubkey_hash(), None),
            None,
        )
        .unwrap();
        chain.add_block(blk).unwrap();
    }
    assert_eq!(chain.height(), 99);

    let spend_tx = build_and_sign_transaction(
        &alice,
        &alice_cb_utxos,
        &bob.address(),
        10 * COIN,
        COIN / 1000,
    )
    .unwrap();

    // At next_height = 100 (depth 99 < 100), mempool MUST reject immature coinbase spend.
    assert!(
        chain.add_to_mempool(spend_tx.clone()).is_err(),
        "spending coinbase at 99 confirmations must be rejected by mempool"
    );

    // Consensus MUST also reject a block at height 100 attempting to include the immature spend.
    let mut immature_block = chain.create_block_template(bob.scheme, bob.pubkey_hash(), None);
    let cb100 = Transaction::new_coinbase(
        100,
        bob.scheme,
        bob.pubkey_hash(),
        chain.config.block_subsidy(100) + COIN / 1000,
        None,
    );
    immature_block.transactions = vec![cb100, spend_tx.clone()];
    immature_block.header.merkle_root = compute_merkle_root(
        &immature_block
            .transactions
            .iter()
            .map(|t| t.txid())
            .collect::<Vec<_>>(),
    );
    immature_block.header.witness_root = compute_merkle_root(
        &immature_block
            .transactions
            .iter()
            .map(|t| t.wtxid())
            .collect::<Vec<_>>(),
    );
    let mined_immature = mine_block_template(immature_block, None).unwrap();
    assert!(
        chain.add_block(mined_immature).is_err(),
        "spending coinbase at 99 confirmations must be rejected by consensus"
    );

    // Mine block #100 -> chain height is now 100, next block is height 101 (depth 100 == COINBASE_MATURITY).
    let b100 = mine_block_template(
        chain.create_block_template(bob.scheme, bob.pubkey_hash(), None),
        None,
    )
    .unwrap();
    chain.add_block(b100).unwrap();
    assert_eq!(chain.height(), 100);

    // Now spending Alice's block #1 coinbase UTXO succeeds in mempool AND confirms in block #101!
    assert!(chain.add_to_mempool(spend_tx).unwrap());
    let b101 = mine_block_template(
        chain.create_block_template(bob.scheme, bob.pubkey_hash(), None),
        None,
    )
    .unwrap();
    assert_eq!(b101.transactions.len(), 2);
    chain.add_block(b101).unwrap();
}

#[test]
fn p2_2_median_time_past_and_future_drift_bounds() {
    use pqchain::chain::{median_time_past, unix_timestamp_secs};
    use pqchain::types::MAX_FUTURE_BLOCK_TIME_SECS;

    let mut chain = Blockchain::new(fast_config());
    let miner = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();

    // Mine 11 blocks with strictly increasing past timestamps [base, base+10, ..., base+100].
    let base_ts = unix_timestamp_secs().saturating_sub(1_000);
    for i in 0..11u64 {
        let mut tmpl = chain.create_block_template(miner.scheme, miner.pubkey_hash(), None);
        tmpl.header.timestamp = base_ts + i * 10;
        let mined = mine_block_template(tmpl, None).unwrap();
        chain.add_block(mined).unwrap();
    }

    let mtp = median_time_past(&chain.blocks);
    assert_eq!(
        mtp,
        base_ts + 50,
        "MTP of 11 blocks [0..100 step 10] must be +50"
    );

    // 1. Reject timestamp <= MTP (lower bound).
    let mut bad_eq = chain.create_block_template(miner.scheme, miner.pubkey_hash(), None);
    bad_eq.header.timestamp = mtp;
    assert!(
        chain
            .add_block(mine_block_template(bad_eq, None).unwrap())
            .is_err(),
        "block with timestamp == MTP must be rejected"
    );

    let mut bad_lt = chain.create_block_template(miner.scheme, miner.pubkey_hash(), None);
    bad_lt.header.timestamp = mtp - 1;
    assert!(
        chain
            .add_block(mine_block_template(bad_lt, None).unwrap())
            .is_err(),
        "block with timestamp < MTP must be rejected"
    );

    // 2. Reject timestamp > now + MAX_FUTURE_BLOCK_TIME_SECS (+2h upper bound).
    let mut bad_future = chain.create_block_template(miner.scheme, miner.pubkey_hash(), None);
    bad_future.header.timestamp = unix_timestamp_secs() + MAX_FUTURE_BLOCK_TIME_SECS + 300;
    assert!(
        chain
            .add_block(mine_block_template(bad_future, None).unwrap())
            .is_err(),
        "block timestamp beyond +2h future drift limit must be rejected"
    );

    // 3. Accept valid timestamp strictly > MTP (even if slightly below tip.timestamp, proving true MTP-11).
    let mut valid_mtp = chain.create_block_template(miner.scheme, miner.pubkey_hash(), None);
    valid_mtp.header.timestamp = mtp + 1;
    assert!(valid_mtp.header.timestamp < chain.tip().header.timestamp);
    chain
        .add_block(mine_block_template(valid_mtp, None).unwrap())
        .unwrap();
}

#[test]
fn p2_3_compact_target_nbits_retarget_and_u256_cumulative_work() {
    use pqchain::chain::{expected_compact_target_for_height, unix_timestamp_secs};
    use pqchain::types::{U256, compact_target_from_difficulty_bits};

    // 1. Verify canonical compact nBits encoding/decoding (including Bitcoin genesis vector 0x1d00ffff).
    let btc_target = U256::from_compact(0x1d00ffff).unwrap();
    assert_eq!(btc_target.leading_zeros(), 32);
    assert_eq!(btc_target.to_compact(), 0x1d00ffff);

    let easy = compact_target_from_difficulty_bits(8);
    let harder = compact_target_from_difficulty_bits(12);
    assert!(
        U256::work_from_compact(harder) > U256::work_from_compact(easy),
        "tighter 256-bit target must produce strictly greater U256 PoW work"
    );

    // 2. Smooth retargeting simulation with ×4 / ÷4 ratio clamping.
    let cfg = ChainConfig {
        initial_difficulty_bits: 10,
        target_block_time_secs: 60,
        difficulty_adjustment_interval: 5,
        fixed_difficulty: false,
        coinbase_maturity: 0,
        ..ChainConfig::default()
    };
    let mut chain = Blockchain::new(cfg.clone());
    let miner = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();

    // Window 1 (blocks 1..=5) arrives 10x too fast (6s/block => 24s span vs 300s target -> clamped to ÷4 = 75s).
    let t0 = unix_timestamp_secs().saturating_sub(20_000);
    for i in 1..=5u64 {
        let mut tmpl = chain.create_block_template(miner.scheme, miner.pubkey_hash(), None);
        tmpl.header.timestamp = t0 + i * 6;
        chain
            .add_block(mine_block_template(tmpl, None).unwrap())
            .unwrap();
    }
    let old_compact = chain.tip().header.compact_target;
    let old_target = U256::from_compact(old_compact).unwrap();
    let old_work = U256::work_from_compact(old_compact);

    // At height 5 -> next_height 6 is NOT % 5; let's mine to height 9 -> next_height 10 triggers retarget!
    for i in 6..=9u64 {
        let mut tmpl = chain.create_block_template(miner.scheme, miner.pubkey_hash(), None);
        tmpl.header.timestamp = t0 + i * 6;
        chain
            .add_block(mine_block_template(tmpl, None).unwrap())
            .unwrap();
    }
    let retargeted_fast = expected_compact_target_for_height(&chain.blocks, 10, &cfg);
    let fast_target = U256::from_compact(retargeted_fast).unwrap();
    let fast_work = U256::work_from_compact(retargeted_fast);
    assert!(
        fast_target < old_target,
        "fast blocks must tighten 256-bit target smoothly"
    );
    assert!(
        fast_work > old_work,
        "tightened target must yield higher U256 work per block"
    );
    // Clamped at ÷4 target (≈ 4x work): new target should be ~old_target / 4 (not 1/10th).
    let quarter_target = old_target.mul_div_u64(1, 4);
    let diff = if fast_target >= quarter_target {
        fast_target.overflowing_sub(&quarter_target).0
    } else {
        quarter_target.overflowing_sub(&fast_target).0
    };
    assert!(
        diff < old_target.mul_div_u64(1, 100),
        "fast retarget must clamp smoothly at ÷4 target"
    );

    // Mine block #10 at tighter target, then slow blocks #11..=#14 (600s each -> triggers ×4 loosen at #15).
    let mut b10 = chain.create_block_template(miner.scheme, miner.pubkey_hash(), None);
    b10.header.timestamp = t0 + 10 * 6;
    assert_eq!(b10.header.compact_target, retargeted_fast);
    chain
        .add_block(mine_block_template(b10, None).unwrap())
        .unwrap();

    for i in 1..=4u64 {
        let mut tmpl = chain.create_block_template(miner.scheme, miner.pubkey_hash(), None);
        tmpl.header.timestamp = t0 + 60 + i * 600;
        chain
            .add_block(mine_block_template(tmpl, None).unwrap())
            .unwrap();
    }
    let retargeted_slow = expected_compact_target_for_height(&chain.blocks, 15, &cfg);
    let slow_target = U256::from_compact(retargeted_slow).unwrap();
    assert!(
        slow_target > fast_target,
        "slow blocks must loosen 256-bit target smoothly"
    );

    // 3. Verify fork choice compares U256 cumulative work accurately.
    let mut fork_a = Blockchain::new(fast_config());
    let mut fork_b = Blockchain::new(fast_config());
    for _ in 0..2 {
        let b = mine_block_template(
            fork_a.create_block_template(miner.scheme, miner.pubkey_hash(), None),
            None,
        )
        .unwrap();
        fork_a.add_block(b).unwrap();
    }
    for _ in 0..3 {
        let b = mine_block_template(
            fork_b.create_block_template(miner.scheme, miner.pubkey_hash(), None),
            None,
        )
        .unwrap();
        fork_b.add_block(b).unwrap();
    }
    assert!(fork_b.total_work() > fork_a.total_work());
    assert!(fork_a.try_replace_chain(fork_b.blocks.clone()).unwrap());
    assert_eq!(fork_a.height(), 3);
}

#[test]
fn p2_5_bip143_sighash_v3_and_legacy_v2_signature_rejection() {
    use pqchain::crypto::PQ_SIG_CONTEXT_V2;
    use pqchain::types::{Transaction, compute_merkle_root};

    let mut chain = Blockchain::new(fast_config());
    let alice = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();
    let bob = PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128f).unwrap();

    let b1 = mine_block_template(
        chain.create_block_template(alice.scheme, alice.pubkey_hash(), None),
        None,
    )
    .unwrap();
    chain.add_block(b1).unwrap();

    let alice_utxos = chain.utxos_for_owner(alice.scheme, &alice.pubkey_hash());
    let spent_outputs = vec![alice_utxos[0].output.clone()];

    // Build a valid Protocol v4 transaction (BIP-143/341 sighash v3 + context pqchain-tx-sig-v3).
    let valid_tx =
        build_and_sign_transaction(&alice, &alice_utxos, &bob.address(), 10 * COIN, COIN / 1000)
            .unwrap();
    assert_eq!(valid_tx.version, pqchain::types::PROTOCOL_VERSION);

    // Verify sighash commits strictly to spent amount AND spent scheme.
    let real_sh = valid_tx.sighash(0, &spent_outputs);
    let mut wrong_amt = spent_outputs.clone();
    wrong_amt[0].amount -= 1;
    assert_ne!(
        real_sh,
        valid_tx.sighash(0, &wrong_amt),
        "v3 sighash MUST change if spent UTXO amount changes"
    );
    let mut wrong_scheme = spent_outputs.clone();
    wrong_scheme[0].scheme = SignatureScheme::SlhDsaShake128f;
    assert_ne!(
        real_sh,
        valid_tx.sighash(0, &wrong_scheme),
        "v3 sighash MUST change if spent UTXO scheme changes"
    );

    // 1. Legacy v2 sighash + legacy v2 context MUST be rejected under Protocol v4 (mempool & consensus).
    let mut legacy_tx = valid_tx.clone();
    let legacy_sh = legacy_tx.legacy_sighash_v2(0);
    legacy_tx.inputs[0].signature = alice
        .sign_with_context(legacy_sh.as_bytes(), PQ_SIG_CONTEXT_V2)
        .unwrap();
    assert!(
        chain.add_to_mempool(legacy_tx.clone()).is_err(),
        "legacy v2 signature must be rejected by v4 mempool"
    );

    let mut bad_block = chain.create_block_template(alice.scheme, alice.pubkey_hash(), None);
    let cb = Transaction::new_coinbase(
        bad_block.header.height,
        alice.scheme,
        alice.pubkey_hash(),
        chain.config.block_subsidy(bad_block.header.height) + COIN / 1000,
        None,
    );
    bad_block.transactions = vec![cb, legacy_tx];
    bad_block.header.merkle_root = compute_merkle_root(
        &bad_block
            .transactions
            .iter()
            .map(|t| t.txid())
            .collect::<Vec<_>>(),
    );
    bad_block.header.witness_root = compute_merkle_root(
        &bad_block
            .transactions
            .iter()
            .map(|t| t.wtxid())
            .collect::<Vec<_>>(),
    );
    assert!(
        chain
            .add_block(mine_block_template(bad_block, None).unwrap())
            .is_err(),
        "legacy v2 signature must be rejected by v4 consensus"
    );

    // 2. v3 sighash signed under legacy v2 context MUST also be rejected (domain separation).
    let mut wrong_ctx_tx = valid_tx.clone();
    wrong_ctx_tx.inputs[0].signature = alice
        .sign_with_context(real_sh.as_bytes(), PQ_SIG_CONTEXT_V2)
        .unwrap();
    assert!(
        chain.add_to_mempool(wrong_ctx_tx).is_err(),
        "v3 sighash signed with legacy pqchain-tx-sig-v2 context must be rejected"
    );

    // 3. Valid Protocol v4 signature succeeds in mempool and confirms on-chain!
    assert!(chain.add_to_mempool(valid_tx).unwrap());
    let b2 = mine_block_template(
        chain.create_block_template(alice.scheme, alice.pubkey_hash(), None),
        None,
    )
    .unwrap();
    assert_eq!(b2.transactions.len(), 2);
    chain.add_block(b2).unwrap();
    assert_eq!(
        chain.balance_for_owner(bob.scheme, &bob.pubkey_hash()),
        10 * COIN
    );
}

#[tokio::test]
async fn p3_1_redb_kv_storage_restart_and_legacy_json_migration() {
    let tmp_root = std::env::temp_dir().join(format!(
        "pqchain_test_p3_1_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&tmp_root);
    std::fs::create_dir_all(&tmp_root).unwrap();

    // 1. Seed a legacy `chain.json` with 4 blocks + 1 cross-scheme tx.
    let mut legacy = Blockchain::new(fast_config());
    let alice = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();
    let bob = PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128f).unwrap();
    for _ in 0..2 {
        let b = mine_block_template(
            legacy.create_block_template(alice.scheme, alice.pubkey_hash(), None),
            None,
        )
        .unwrap();
        legacy.add_block(b).unwrap();
    }
    let alice_utxos = legacy.utxos_for_owner(alice.scheme, &alice.pubkey_hash());
    let tx = build_and_sign_transaction(
        &alice,
        &[alice_utxos[0].clone()],
        &bob.address(),
        12 * COIN,
        COIN / 1000,
    )
    .unwrap();
    let txid = tx.txid();
    legacy.add_to_mempool(tx).unwrap();
    let b3 = mine_block_template(
        legacy.create_block_template(alice.scheme, alice.pubkey_hash(), None),
        None,
    )
    .unwrap();
    legacy.add_block(b3).unwrap();
    let expected_tip = legacy.tip().hash();
    legacy.save(&tmp_root.join("chain.json")).unwrap();
    assert!(tmp_root.join("chain.json").exists());

    // 2. Open NodeState -> migrates `chain.json` into `chain.redb` and renames legacy file.
    {
        let node = NodeState::new(
            tmp_root.clone(),
            "127.0.0.1:0".to_string(),
            "127.0.0.1:0".to_string(),
            fast_config(),
            None,
        )
        .unwrap();
        assert!(tmp_root.join("chain.redb").exists());
        assert!(tmp_root.join("chain.json.migrated").exists());
        assert!(!tmp_root.join("chain.json").exists());
        assert_eq!(node.chain.read().await.tip().hash(), expected_tip);
        assert_eq!(node.store.get_tx_location(&txid).unwrap(), Some((3, 1)));
        assert_eq!(
            node.store
                .get_address_balance_at_height(&bob.address(), 3)
                .unwrap(),
            12 * COIN
        );

        // Append one more block incrementally via redb.
        node.mine_one_block(&bob.address(), None).await.unwrap();
    }

    // 3. Restart node directly from `chain.redb` (verifies height 4 + indexed UTXOs survive restart).
    {
        let reloaded = NodeState::new(
            tmp_root.clone(),
            "127.0.0.1:0".to_string(),
            "127.0.0.1:0".to_string(),
            fast_config(),
            None,
        )
        .unwrap();
        assert_eq!(reloaded.chain.read().await.height(), 4);
        assert_eq!(
            reloaded
                .store
                .get_address_balance_at_height(&bob.address(), 4)
                .unwrap(),
            62 * COIN
        );
    }

    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[tokio::test]
async fn p3_2_rosetta_indexed_queries_and_historical_balance_lookup() {
    use std::sync::Arc;

    let tmp_root = std::env::temp_dir().join(format!(
        "pqchain_test_p3_2_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&tmp_root);

    let rpc_addr = format!("127.0.0.1:{}", find_free_port().await);
    let base = format!("http://{rpc_addr}");
    let state = NodeState::new(
        tmp_root.clone(),
        "127.0.0.1:0".to_string(),
        rpc_addr.clone(),
        fast_config(),
        None,
    )
    .unwrap();

    let alice = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();
    let bob = PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128f).unwrap();
    let miner = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();

    // Height 1: Alice gets 50 PQC coinbase.
    state.mine_one_block(&alice.address(), None).await.unwrap();
    // Height 2: Alice sends 20 PQC (fee 0.001) to Bob -> Alice = 29.999 PQC, Bob = 20 PQC.
    let u1 = state.store.get_address_utxos(&alice.address()).unwrap();
    let tx1 =
        build_and_sign_transaction(&alice, &u1, &bob.address(), 20 * COIN, COIN / 1000).unwrap();
    state.submit_transaction(tx1, None).await.unwrap();
    state.mine_one_block(&miner.address(), None).await.unwrap();

    // Height 3: Alice sends 10 PQC (fee 0.001) to Bob -> Alice = 19.998 PQC, Bob = 30 PQC.
    let u2 = state.store.get_address_utxos(&alice.address()).unwrap();
    let tx2 =
        build_and_sign_transaction(&alice, &u2, &bob.address(), 10 * COIN, COIN / 1000).unwrap();
    state.submit_transaction(tx2, None).await.unwrap();
    state.mine_one_block(&miner.address(), None).await.unwrap();

    let listener = tokio::net::TcpListener::bind(&rpc_addr).await.unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, pqchain::api::build_router(Arc::clone(&state))).await;
    });

    let client = reqwest::Client::new();
    let net = serde_json::json!({ "blockchain": "pqchain", "network": "testnet" });

    // Confirm historical_balance_lookup is advertised true in /rosetta/network/options.
    let opts: serde_json::Value = client
        .post(format!("{base}/rosetta/network/options"))
        .json(&serde_json::json!({ "network_identifier": net }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(opts["allow"]["historical_balance_lookup"], true);

    // Check historical balances at heights 1, 2, and 3 for Alice and Bob via O(log N) ADDR_DELTAS index!
    let check_bal = |addr: String, height: u64| {
        let c = client.clone();
        let b = base.clone();
        let n = net.clone();
        async move {
            let resp: serde_json::Value = c
                .post(format!("{b}/rosetta/account/balance"))
                .json(&serde_json::json!({
                    "network_identifier": n,
                    "account_identifier": { "address": addr },
                    "block_identifier": { "index": height }
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(resp["block_identifier"]["index"], height);
            resp["balances"][0]["value"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap()
        }
    };

    assert_eq!(check_bal(alice.address(), 1).await, 50 * COIN);
    assert_eq!(check_bal(alice.address(), 2).await, 30 * COIN - COIN / 1000);
    assert_eq!(
        check_bal(alice.address(), 3).await,
        20 * COIN - 2 * (COIN / 1000)
    );
    assert_eq!(check_bal(bob.address(), 1).await, 0);
    assert_eq!(check_bal(bob.address(), 2).await, 20 * COIN);
    assert_eq!(check_bal(bob.address(), 3).await, 30 * COIN);

    // O(log N) indexed transaction search for Bob returns both deposits.
    let search: serde_json::Value = client
        .post(format!("{base}/rosetta/search/transactions"))
        .json(&serde_json::json!({
            "network_identifier": net,
            "account_identifier": { "address": bob.address() }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(search["total_count"], 2);

    srv.abort();
    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[tokio::test]
async fn p3_3_headers_first_ibd_and_block_locator_delta_sync() {
    let tmp_root = std::env::temp_dir().join(format!(
        "pqchain_test_p3_3_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&tmp_root);

    let a_p2p = format!("127.0.0.1:{}", find_free_port().await);
    let b_p2p = format!("127.0.0.1:{}", find_free_port().await);

    let node_a = NodeState::new(
        tmp_root.join("node_a"),
        a_p2p.clone(),
        format!("127.0.0.1:{}", find_free_port().await),
        fast_config(),
        None,
    )
    .unwrap();
    let miner = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();

    // Mine 75 blocks (> 2x MAX_BLOCKS_PER_BATCH=32) on Node A before Node B ever connects!
    for _ in 0..75 {
        node_a.mine_one_block(&miner.address(), None).await.unwrap();
    }
    let expected_tip = node_a.chain.read().await.tip().hash();
    let locator = node_a.chain.read().await.build_block_locator();
    assert!(
        locator.len() <= 20,
        "exponential block locator must stay compact (got {})",
        locator.len()
    );
    assert_eq!(*locator.first().unwrap(), expected_tip);
    assert_eq!(
        *locator.last().unwrap(),
        node_a.chain.read().await.genesis().hash()
    );

    node_a.start_background_services(vec![]).await.unwrap();

    // Fresh Node B at height 0 connects to Node A and syncs all 75 blocks via Headers + 32-block delta batches!
    let node_b = NodeState::new(
        tmp_root.join("node_b"),
        b_p2p,
        format!("127.0.0.1:{}", find_free_port().await),
        fast_config(),
        None,
    )
    .unwrap();
    node_b.start_background_services(vec![a_p2p]).await.unwrap();

    wait_until(80, || async {
        node_b.chain.read().await.height() == 75
            && node_b.chain.read().await.tip().hash() == expected_tip
    })
    .await;

    assert_eq!(node_b.chain.read().await.height(), 75);
    assert_eq!(node_b.chain.read().await.tip().hash(), expected_tip);

    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[tokio::test]
async fn p3_4_webhook_reorg_finality_no_missed_or_duplicated_events() {
    use axum::{Router, extract::State, http::StatusCode, routing::post};
    use std::sync::Arc;
    use tokio::sync::Mutex;

    let tmp_root = std::env::temp_dir().join(format!(
        "pqchain_test_p3_4_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&tmp_root);

    // Mock webhook receiver capturing `(event, txid_or_empty)`.
    let events: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let hook_port = find_free_port().await;
    let hook_url = format!("http://127.0.0.1:{hook_port}/hook");
    let hook_app =
        Router::new()
            .route(
                "/hook",
                post(
                    |State(ev): State<Arc<Mutex<Vec<(String, String)>>>>,
                     body: axum::body::Bytes| async move {
                        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        let kind = parsed["event"].as_str().unwrap_or("").to_string();
                        let txid = parsed["data"]["txid"].as_str().unwrap_or("").to_string();
                        ev.lock().await.push((kind, txid));
                        StatusCode::OK
                    },
                ),
            )
            .with_state(Arc::clone(&events));
    let hook_listener = tokio::net::TcpListener::bind(format!("127.0.0.1:{hook_port}"))
        .await
        .unwrap();
    let hook_srv = tokio::spawn(async move {
        let _ = axum::serve(hook_listener, hook_app).await;
    });

    let node = NodeState::new_with_options(
        tmp_root.clone(),
        "127.0.0.1:0".to_string(),
        "127.0.0.1:0".to_string(),
        fast_config(),
        None,
        NodeOptions {
            allow_private_webhooks: true,
            ..NodeOptions::default()
        },
    )
    .unwrap();

    let alice = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();
    let bob = PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128f).unwrap();

    // Subscribe to Bob's deposits with min_confirmations = 2.
    node.webhooks
        .register(
            hook_url,
            "reorg-webhook-secret-123".to_string(),
            vec![bob.address()],
            None,
            Some(2),
        )
        .await
        .unwrap();

    // Block #1: Alice gets 50 PQC.
    node.mine_one_block(&alice.address(), None).await.unwrap();
    // Block #2: Alice deposits 10 PQC (`tx_a`) to Bob.
    let u1 = node.store.get_address_utxos(&alice.address()).unwrap();
    let tx_a =
        build_and_sign_transaction(&alice, &u1, &bob.address(), 10 * COIN, COIN / 1000).unwrap();
    let tx_a_id = tx_a.txid().to_hex();
    node.submit_transaction(tx_a, None).await.unwrap();
    node.mine_one_block(&alice.address(), None).await.unwrap();

    // Snapshot fork base at height #2 (before Block #3) to build a heavier competing fork #3'->#4'->#5'!
    let fork_base_blocks = node.chain.read().await.blocks.clone();

    // Block #3 on original chain: `tx_a` hits 2 confirmations -> `tx.finalized` fires ONCE!
    node.mine_one_block(&alice.address(), None).await.unwrap();
    wait_until(40, || async {
        events
            .lock()
            .await
            .iter()
            .any(|(e, id)| e == "tx.finalized" && id == &tx_a_id)
    })
    .await;

    // Build heavier competing fork branching at height #2 (keeping Block #2 + tx_a intact!):
    // Fork Block #3' (empty), Fork Block #4' (new deposit `tx_b` to Bob), Fork Block #5' (finalizes `tx_b`).
    let mut fork_chain = Blockchain::new(fast_config());
    fork_chain.try_replace_chain(fork_base_blocks).unwrap();
    let f3 = mine_block_template(
        fork_chain.create_block_template(alice.scheme, alice.pubkey_hash(), Some("fork-3".into())),
        None,
    )
    .unwrap();
    fork_chain.add_block(f3).unwrap();

    let fork_alice_utxos = fork_chain.utxos_for_owner(alice.scheme, &alice.pubkey_hash());
    let tx_b = build_and_sign_transaction(
        &alice,
        &[fork_alice_utxos[0].clone()],
        &bob.address(),
        7 * COIN,
        COIN / 1000,
    )
    .unwrap();
    let tx_b_id = tx_b.txid().to_hex();
    fork_chain.add_to_mempool(tx_b).unwrap();
    let f4 = mine_block_template(
        fork_chain.create_block_template(alice.scheme, alice.pubkey_hash(), Some("fork-4".into())),
        None,
    )
    .unwrap();
    fork_chain.add_block(f4).unwrap();
    let f5 = mine_block_template(
        fork_chain.create_block_template(alice.scheme, alice.pubkey_hash(), Some("fork-5".into())),
        None,
    )
    .unwrap();
    fork_chain.add_block(f5).unwrap();

    // Trigger reorg onto the heavier 5-block fork!
    assert!(node.accept_chain(fork_chain.blocks, None).await.unwrap());

    wait_until(40, || async {
        let ev = events.lock().await;
        ev.iter().any(|(e, _)| e == "chain.reorg")
            && ev
                .iter()
                .any(|(e, id)| e == "tx.finalized" && id == &tx_b_id)
    })
    .await;
    // Brief grace period to ensure no duplicate tx_a finality arrives.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let ev = events.lock().await;
    let tx_a_finalized_count = ev
        .iter()
        .filter(|(e, id)| e == "tx.finalized" && id == &tx_a_id)
        .count();
    let tx_b_finalized_count = ev
        .iter()
        .filter(|(e, id)| e == "tx.finalized" && id == &tx_b_id)
        .count();
    assert_eq!(
        tx_a_finalized_count, 1,
        "already-finalized tx_a must NOT receive duplicate tx.finalized after reorg"
    );
    assert_eq!(
        tx_b_finalized_count, 1,
        "reorg-confirmed tx_b must receive exactly one tx.finalized (not missed)"
    );
    assert!(tmp_root.join("webhook_finality.json").exists());

    hook_srv.abort();
    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[test]
fn p4_1_encrypted_cli_wallet_argon2id_and_wrong_password_rejection() {
    use pqchain::wallet::{create_wallet, create_wallet_with_password, load_wallet};

    let tmp_root = std::env::temp_dir().join(format!(
        "pqchain_test_p4_1_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&tmp_root);

    // 1. Password-protected wallet encrypted with Argon2id + ChaCha20-Poly1305.
    let wf = create_wallet_with_password(
        &tmp_root,
        "cold_vault",
        SignatureScheme::MlDsa65,
        Some("quantum-argon2id-pass-42"),
    )
    .unwrap();
    assert!(wf.encrypted);
    assert!(wf.password_protected);
    assert!(wf.secret_key_hex.is_empty());

    let kp = wf
        .to_keypair_with_password(Some("quantum-argon2id-pass-42"))
        .unwrap();
    let raw_file =
        std::fs::read_to_string(tmp_root.join("wallets").join("cold_vault.json")).unwrap();
    assert!(
        raw_file.contains("argon2id-v19"),
        "wallet file must record Argon2id KDF metadata"
    );
    assert!(
        !raw_file.contains(&hex::encode(&kp.secret_key)),
        "wallet file on disk must NEVER contain plaintext secret key bytes"
    );
    assert!(
        !raw_file.contains("\"secret_key_hex\""),
        "encrypted wallet JSON must omit secret_key_hex"
    );

    // Reload and verify missing/wrong password fails cleanly while right password decrypts identically.
    let reloaded = load_wallet(&tmp_root, "cold_vault").unwrap();
    assert!(reloaded.to_keypair_with_password(None).is_err());
    assert!(
        reloaded
            .to_keypair_with_password(Some("wrong-password"))
            .is_err()
    );
    let decrypted = reloaded
        .to_keypair_with_password(Some("quantum-argon2id-pass-42"))
        .unwrap();
    assert_eq!(decrypted.public_key, kp.public_key);
    assert_eq!(decrypted.secret_key, kp.secret_key);

    // 2. Non-password dev/faucet wallet is ALSO encrypted at rest (zero plaintext key in JSON).
    let dev_wf = create_wallet(&tmp_root, "dev_hot", SignatureScheme::SlhDsaShake128f).unwrap();
    assert!(dev_wf.encrypted);
    let dev_kp = dev_wf.to_keypair().unwrap();
    let dev_raw = std::fs::read_to_string(tmp_root.join("wallets").join("dev_hot.json")).unwrap();
    assert!(!dev_raw.contains(&hex::encode(&dev_kp.secret_key)));

    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[test]
fn p4_3_pqscript_clean_stack_minimal_encoding_and_opcode_costs() {
    use pqchain::script::{Op, ScriptContext, decode_u64, encode_u64, execute_script};
    use pqchain::types::Hash256;

    let ctx = ScriptContext {
        sighash: Hash256::ZERO,
        block_height: 50,
        tx_lock_time: 50,
    };

    // 1. Minimal integer encoding round-trip + rejection of trailing 0x00 padding.
    assert_eq!(encode_u64(0), Vec::<u8>::new());
    assert_eq!(encode_u64(1), vec![1]);
    assert_eq!(encode_u64(256), vec![0, 1]);
    assert_eq!(decode_u64(&[1]).unwrap(), 1);
    assert_eq!(decode_u64(&[0, 1]).unwrap(), 256);
    assert!(
        decode_u64(&[1, 0]).is_err(),
        "non-minimal trailing zero byte in script integer must be rejected"
    );
    assert!(
        decode_u64(&[0]).is_err(),
        "non-minimal zero encoding [0x00] must be rejected (zero must be [])"
    );

    // 2. Clean-stack rule: leftover junk below final [1] must be rejected.
    let simple_true = PqScript::new(vec![Op::True]);
    assert!(execute_script(&[], &simple_true, &ctx).is_ok());
    assert!(
        execute_script(&[vec![0xaa]], &simple_true, &ctx).is_err(),
        "clean-stack violation (2 items left on stack) must be rejected"
    );

    // 3. Minimal boolean rule (MINIMALIF & final stack): [0x02] is NOT minimal true.
    let if_script = PqScript::new(vec![Op::If, Op::True, Op::EndIf]);
    assert!(execute_script(&[vec![1u8]], &if_script, &ctx).is_ok());
    assert!(
        execute_script(&[vec![2u8]], &if_script, &ctx).is_err(),
        "non-minimal OP_IF boolean [0x02] must be rejected"
    );
    let empty_script = PqScript::new(vec![]);
    assert!(
        execute_script(&[vec![2u8]], &empty_script, &ctx).is_err(),
        "non-minimal final stack truthy [0x02] must be rejected"
    );

    // 4. Non-minimal CLTV integer in witness must be rejected.
    let cltv_script = PqScript::new(vec![Op::CheckLockTimeVerify, Op::True]);
    assert!(execute_script(&[vec![10u8]], &cltv_script, &ctx).is_ok());
    assert!(
        execute_script(&[vec![10u8, 0u8]], &cltv_script, &ctx).is_err(),
        "non-minimal padded CLTV height must be rejected"
    );

    // 5. Explicit opcode cost budget: 8x SLH-DSA-128f verifies (12,000 > 10,000) rejected immediately.
    let mut ops = Vec::new();
    for _ in 0..8 {
        ops.push(Op::PushBytes(vec![0u8; 32]));
        ops.push(Op::PushBytes(vec![0u8; 32]));
        ops.push(Op::CheckPqSig(SignatureScheme::SlhDsaShake128f));
        ops.push(Op::Drop);
    }
    ops.push(Op::True);
    let expensive_script = PqScript::new(ops);
    let err = execute_script(&[], &expensive_script, &ctx).unwrap_err();
    assert!(
        err.to_string().contains("cost budget exceeded"),
        "expected opcode cost budget error, got: {err}"
    );
}

#[test]
fn p4_4_fuzz_harnesses_smoke_corpus() {
    use pqchain::p2p::P2pMessage;
    use pqchain::script::{ScriptContext, execute_script};
    use pqchain::types::{Block, Hash256, Transaction, U256};

    let corpus: &[&[u8]] = &[
        b"",
        b"{}",
        b"null",
        b"[]",
        b"{\"ops\":[{\"op\":\"IF\"}]}",
        b"{\"ops\":[{\"op\":\"ELSE\"}]}",
        b"{\"ops\":[{\"op\":\"END_IF\"}]}",
        b"pq1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
        b"\xff\xff\xff\xff\x00\x01\x02",
    ];
    let ctx = ScriptContext {
        sighash: Hash256::ZERO,
        block_height: 100,
        tx_lock_time: 100,
    };

    for &sample in corpus {
        let _ = serde_json::from_slice::<Transaction>(sample);
        let _ = serde_json::from_slice::<Block>(sample);
        let _ = serde_json::from_slice::<P2pMessage>(sample);
        if let Ok(script) = serde_json::from_slice::<PqScript>(sample) {
            let _ = execute_script(&[], &script, &ctx);
        }
        if let Ok(s) = std::str::from_utf8(sample)
            && let Ok((sc, h)) = decode_address(s)
        {
            assert_eq!(encode_address(sc, &h), s.trim().to_ascii_lowercase());
        }
        if sample.len() >= 4 {
            let c = u32::from_be_bytes([sample[0], sample[1], sample[2], sample[3]]);
            let _ = U256::from_compact(c);
            let _ = U256::work_from_compact(c);
        }
    }
}

#[tokio::test]
async fn p5_rosetta_v1_4_13_conformance_and_balance_reconciliation() {
    use std::collections::HashMap;
    use std::sync::Arc;

    let tmp_root = std::env::temp_dir().join(format!(
        "pqchain_test_p5_rosetta_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&tmp_root);

    let rpc_addr = format!("127.0.0.1:{}", find_free_port().await);
    let base = format!("http://{rpc_addr}");
    let state = NodeState::new(
        tmp_root.clone(),
        "127.0.0.1:0".to_string(),
        rpc_addr.clone(),
        fast_config(),
        None,
    )
    .unwrap();

    // Generate multi-scheme activity across 5 blocks: coinbases + ML-DSA-65 -> SLH-DSA-128f -> SLH-DSA-128s transfers.
    let alice = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();
    let bob = PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128f).unwrap();
    let vault = PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128s).unwrap();
    let miner = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();

    // Block 1: Alice mines 50 PQC.
    state.mine_one_block(&alice.address(), None).await.unwrap();
    // Block 2: Alice sends 25 PQC to Bob (fee 0.001).
    let u1 = state.store.get_address_utxos(&alice.address()).unwrap();
    let tx1 =
        build_and_sign_transaction(&alice, &u1, &bob.address(), 25 * COIN, COIN / 1000).unwrap();
    state.submit_transaction(tx1, None).await.unwrap();
    state.mine_one_block(&miner.address(), None).await.unwrap();
    // Block 3: Bob sends 10 PQC to Vault (fee 0.002).
    let u2 = state.store.get_address_utxos(&bob.address()).unwrap();
    let tx2 = build_and_sign_transaction(&bob, &u2, &vault.address(), 10 * COIN, 2 * (COIN / 1000))
        .unwrap();
    state.submit_transaction(tx2, None).await.unwrap();
    state.mine_one_block(&miner.address(), None).await.unwrap();
    // Block 4: Vault sends 4 PQC back to Alice (fee 0.001).
    let u3 = state.store.get_address_utxos(&vault.address()).unwrap();
    let tx3 =
        build_and_sign_transaction(&vault, &u3, &alice.address(), 4 * COIN, COIN / 1000).unwrap();
    state.submit_transaction(tx3, None).await.unwrap();
    state.mine_one_block(&miner.address(), None).await.unwrap();

    let listener = tokio::net::TcpListener::bind(&rpc_addr).await.unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, pqchain::api::build_router(Arc::clone(&state))).await;
    });

    let client = reqwest::Client::new();

    // 1. Validate /rosetta/network/list, /options, /status conformance.
    let list: serde_json::Value = client
        .post(format!("{base}/rosetta/network/list"))
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let net = list["network_identifiers"][0].clone();
    assert_eq!(net["blockchain"], "pqchain");

    let opts: serde_json::Value = client
        .post(format!("{base}/rosetta/network/options"))
        .json(&serde_json::json!({ "network_identifier": net }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(opts["version"]["rosetta_version"], "1.4.13");
    assert_eq!(opts["allow"]["historical_balance_lookup"], true);

    let status: serde_json::Value = client
        .post(format!("{base}/rosetta/network/status"))
        .json(&serde_json::json!({ "network_identifier": net }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tip_height = status["current_block_identifier"]["index"]
        .as_u64()
        .unwrap();
    assert_eq!(tip_height, 4);

    // 2. Full rosetta-cli check:data reconciliation: replay every operation from block 0..=tip
    // and assert 0-quanta discrepancy against /rosetta/account/balance at EVERY height!
    let mut computed_balances: HashMap<String, i128> = HashMap::new();
    let mut prev_hash = String::new();

    for h in 0..=tip_height {
        let resp: serde_json::Value = client
            .post(format!("{base}/rosetta/block"))
            .json(&serde_json::json!({
                "network_identifier": net,
                "block_identifier": { "index": h }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let blk = &resp["block"];
        assert_eq!(blk["block_identifier"]["index"].as_u64().unwrap(), h);
        let blk_hash = blk["block_identifier"]["hash"]
            .as_str()
            .unwrap()
            .to_string();
        if h > 0 {
            assert_eq!(
                blk["parent_block_identifier"]["index"].as_u64().unwrap(),
                h - 1
            );
            assert_eq!(
                blk["parent_block_identifier"]["hash"].as_str().unwrap(),
                prev_hash
            );
        }
        prev_hash = blk_hash;

        for tx in blk["transactions"].as_array().unwrap() {
            let ops = tx["operations"].as_array().unwrap();
            for (expected_idx, op) in ops.iter().enumerate() {
                assert_eq!(
                    op["operation_identifier"]["index"].as_u64().unwrap(),
                    expected_idx as u64
                );
                assert_eq!(op["status"].as_str().unwrap(), "SUCCESS");
                if let (Some(addr), Some(amt)) = (
                    op["account"]["address"].as_str(),
                    op["amount"]["value"].as_str(),
                ) {
                    assert_eq!(op["amount"]["currency"]["symbol"], "PQC");
                    assert_eq!(op["amount"]["currency"]["decimals"], 8);
                    let delta: i128 = amt.parse().unwrap();
                    *computed_balances.entry(addr.to_string()).or_insert(0) += delta;
                }
            }
        }

        // Active balance reconciliation at height `h` for every touched account!
        for (addr, &expected_bal) in &computed_balances {
            assert!(
                expected_bal >= 0,
                "negative reconciled balance for {addr} at height {h}"
            );
            let bal_resp: serde_json::Value = client
                .post(format!("{base}/rosetta/account/balance"))
                .json(&serde_json::json!({
                    "network_identifier": net,
                    "account_identifier": { "address": addr },
                    "block_identifier": { "index": h }
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let reported: i128 = bal_resp["balances"][0]["value"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!(
                reported, expected_bal,
                "Rosetta balance discrepancy for {addr} at height {h}: reported {reported} vs replayed {expected_bal}"
            );
        }
    }

    // 3. Reconcile /rosetta/account/coins UTXO sum against tip balance for every account.
    for (addr, &expected_bal) in &computed_balances {
        let coins_resp: serde_json::Value = client
            .post(format!("{base}/rosetta/account/coins"))
            .json(&serde_json::json!({
                "network_identifier": net,
                "account_identifier": { "address": addr }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let coin_sum: i128 = coins_resp["coins"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                c["amount"]["value"]
                    .as_str()
                    .unwrap()
                    .parse::<i128>()
                    .unwrap()
            })
            .sum();
        assert_eq!(
            coin_sum, expected_bal,
            "Rosetta UTXO coin sum mismatch for {addr}: coins {coin_sum} vs balance {expected_bal}"
        );
    }

    srv.abort();
    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[tokio::test]
async fn mining_parallel_blake3_gbt_and_submitblock_e2e() {
    use pqchain::mining::{
        build_prefix_hasher, header_prefix_bytes, mine_block_template_parallel,
        pow_hash_from_prefix,
    };
    use pqchain::types::Block;

    let tmp_root = std::env::temp_dir().join(format!(
        "pqchain_test_gbt_parallel_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&tmp_root);

    let rpc_addr = format!("127.0.0.1:{}", find_free_port().await);
    let base = format!("http://{rpc_addr}");
    let state = NodeState::new_with_options(
        tmp_root.clone(),
        format!("127.0.0.1:{}", find_free_port().await),
        rpc_addr.clone(),
        fast_config(),
        None,
        NodeOptions {
            admin_token: Some("gbt-admin-only-token".to_string()),
            mining_threads: 4,
            ..NodeOptions::default()
        },
    )
    .unwrap();

    let listener = tokio::net::TcpListener::bind(&rpc_addr).await.unwrap();
    let srv = tokio::spawn(async move {
        axum::serve(listener, pqchain::api::build_router(state))
            .await
            .unwrap();
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let miner_kp = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();
    let miner_addr = miner_kp.address();
    let client = reqwest::Client::new();

    // 1. Fetch a public block template with NO admin token required.
    let tpl_resp = client
        .get(format!("{base}/api/mining/template?address={miner_addr}"))
        .send()
        .await
        .unwrap();
    assert_eq!(tpl_resp.status(), reqwest::StatusCode::OK);
    let tpl_json: serde_json::Value = tpl_resp.json().await.unwrap();
    assert_eq!(tpl_json["height"].as_u64(), Some(1));
    assert_eq!(tpl_json["header_prefix_hex"].as_str().unwrap().len(), 240);

    let mut template: Block = serde_json::from_value(tpl_json["block"].clone()).unwrap();

    // 2. Verify pre-hashed prefix BLAKE3 matches BlockHeader::pow_hash() bit-for-bit.
    let prefix = header_prefix_bytes(&template.header);
    let prefix_hasher = build_prefix_hasher(&prefix);
    for sample_nonce in [0u64, 1, 42, 0xdead_beef_cafe_babe] {
        template.header.nonce = sample_nonce;
        assert_eq!(
            pow_hash_from_prefix(&prefix_hasher, sample_nonce),
            template.header.pow_hash()
        );
    }
    template.header.nonce = 0;

    // 3. Submitting an unsolved / tampered block must be rejected with 400 Bad Request.
    let mut bad_block = template.clone();
    bad_block.header.compact_target = 0x1800ffff;
    let bad_resp = client
        .post(format!("{base}/api/mining/submit"))
        .json(&bad_block)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // 4. Mine across 4 CPU threads and submit via /api/mining/submit (no admin token).
    let (solved, stats) = mine_block_template_parallel(template, 4, None, None).unwrap();
    assert!(solved.header.meets_difficulty());
    assert_eq!(stats.threads, 4);
    assert!(stats.hashes >= 1);

    let submit_resp = client
        .post(format!("{base}/api/mining/submit"))
        .json(&solved)
        .send()
        .await
        .unwrap();
    assert_eq!(submit_resp.status(), reqwest::StatusCode::OK);
    let submit_json: serde_json::Value = submit_resp.json().await.unwrap();
    assert_eq!(submit_json["accepted"], serde_json::json!(true));
    assert_eq!(submit_json["height"].as_u64(), Some(1));

    // 5. Verify chain height advanced and miner address holds the block reward.
    let addr_json: serde_json::Value = client
        .get(format!("{base}/api/address/{miner_addr}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(addr_json["balance_quanta"].as_u64().unwrap() > 0);

    srv.abort();
    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[tokio::test]
async fn stratum_v1_pool_subscribe_authorize_share_and_block_found_e2e() {
    use pqchain::mining::{HEADER_PREFIX_LEN, mine_header_prefix_parallel};
    use pqchain::stratum::StratumConfig;
    use pqchain::types::U256;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let tmp_root = std::env::temp_dir().join(format!(
        "pqchain_test_stratum_v1_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&tmp_root);

    let pool_kp = PqKeypair::generate_with_scheme(SignatureScheme::MlDsa65).unwrap();
    let worker_kp = PqKeypair::generate_with_scheme(SignatureScheme::SlhDsaShake128f).unwrap();
    let rpc_addr = format!("127.0.0.1:{}", find_free_port().await);
    let base = format!("http://{rpc_addr}");

    let state = NodeState::new_with_options(
        tmp_root.clone(),
        format!("127.0.0.1:{}", find_free_port().await),
        rpc_addr.clone(),
        fast_config(),
        None,
        NodeOptions {
            stratum: Some(StratumConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                pool_address: pool_kp.address(),
                share_difficulty_bits: 8,
            }),
            ..NodeOptions::default()
        },
    )
    .unwrap();

    let stratum_addr = state
        .stratum
        .as_ref()
        .unwrap()
        .start(std::sync::Arc::clone(&state))
        .await
        .unwrap();

    let listener = tokio::net::TcpListener::bind(&rpc_addr).await.unwrap();
    let state_http = std::sync::Arc::clone(&state);
    let srv = tokio::spawn(async move {
        axum::serve(listener, pqchain::api::build_router(state_http))
            .await
            .unwrap();
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Connect a raw Stratum v1 TCP client.
    let stream = tokio::net::TcpStream::connect(stratum_addr).await.unwrap();
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();

    // 1. Subscribe -> receive subscription result + initial set_difficulty (job arrives after authorize
    //    so every template pays coinbase directly to the worker's own pq1... address).
    write_half
        .write_all(b"{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"test-miner/1.0\"]}\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let sub_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(sub_resp["id"], 1);
    assert!(sub_resp["error"].is_null());

    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let diff_msg: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(diff_msg["method"], "mining.set_difficulty");

    // 2. Invalid pq1 address must be rejected on mining.authorize.
    write_half
        .write_all(
            b"{\"id\":2,\"method\":\"mining.authorize\",\"params\":[\"not-a-pq1-addr.rig1\",\"x\"]}\n",
        )
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let bad_auth: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(bad_auth["result"], serde_json::json!(false));

    // 3. Valid SLH-DSA pq1 worker authorizes cleanly and immediately receives a personalized
    //    direct-payout mining.set_difficulty + mining.notify job.
    let worker_name = format!("{}.rig1", worker_kp.address());
    let auth_req = serde_json::json!({
        "id": 3,
        "method": "mining.authorize",
        "params": [worker_name, "x"]
    });
    write_half
        .write_all(format!("{auth_req}\n").as_bytes())
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let ok_auth: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(ok_auth["result"], serde_json::json!(true));

    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let worker_diff_msg: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(worker_diff_msg["method"], "mining.set_difficulty");

    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let notify_msg: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(notify_msg["method"], "mining.notify");
    let params = notify_msg["params"].as_array().unwrap();
    let job_id = params[0].as_str().unwrap().to_string();
    let prefix_bytes: [u8; HEADER_PREFIX_LEN] = hex::decode(params[3].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let net_compact = u32::from_str_radix(params[4].as_str().unwrap(), 16).unwrap();
    let net_target = U256::from_compact(net_compact).unwrap();

    // 4. Mine a valid block-meeting nonce across 2 threads and submit via mining.submit.
    let mined = mine_header_prefix_parallel(&prefix_bytes, net_target, 2, 0, None, None).unwrap();
    let nonce_hex = format!("{:016x}", mined.nonce);
    let submit_req = serde_json::json!({
        "id": 4,
        "method": "mining.submit",
        "params": [worker_name, job_id, nonce_hex]
    });
    write_half
        .write_all(format!("{submit_req}\n").as_bytes())
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let submit_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(submit_resp["id"], 4);
    assert_eq!(submit_resp["result"], serde_json::json!(true));

    // 5. Duplicate share submission for same (job_id, nonce) must be rejected (stale/duplicate).
    let dup_req = serde_json::json!({
        "id": 5,
        "method": "mining.submit",
        "params": [worker_name, job_id, nonce_hex]
    });
    write_half
        .write_all(format!("{dup_req}\n").as_bytes())
        .await
        .unwrap();
    let mut dup_resp = serde_json::Value::Null;
    for _ in 0..6 {
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let v: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
        if v.get("id") == Some(&serde_json::json!(5)) {
            dup_resp = v;
            break;
        }
    }
    assert_eq!(dup_resp["result"], serde_json::json!(false));

    // 6. Verify block confirmed on-chain AND its coinbase paid directly to the worker's SLH-DSA
    //    address (NOT to pool_kp's address!), and /api/stratum/stats reports solo_direct.
    {
        let chain = state.chain.read().await;
        assert_eq!(chain.height(), 1);
        let worker_bal = chain.balance_for_owner(worker_kp.scheme, &worker_kp.pubkey_hash());
        let pool_bal = chain.balance_for_owner(pool_kp.scheme, &pool_kp.pubkey_hash());
        assert_eq!(
            worker_bal,
            50 * COIN,
            "Solo Stratum must credit 100% of miner block reward directly to worker's pq1 address"
        );
        assert_eq!(
            pool_bal, 0,
            "Pool operator address must NOT take custody of Solo Stratum block rewards"
        );
    }
    let stats_json: serde_json::Value = reqwest::get(format!("{base}/api/stratum/stats"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stats_json["enabled"], serde_json::json!(true));
    assert_eq!(stats_json["payout_mode"], serde_json::json!("solo_direct"));
    assert_eq!(stats_json["total_accepted_shares"].as_u64(), Some(1));
    assert_eq!(stats_json["total_rejected_shares"].as_u64(), Some(1));
    assert_eq!(stats_json["blocks_found"].as_u64(), Some(1));

    srv.abort();
    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[tokio::test]
async fn mining_rpc_rate_limits_cheap_pow_guard_and_20x_retarget_smoothness() {
    use pqchain::chain::{
        ChainConfig, build_genesis_block_for_config, expected_compact_target_for_height,
    };
    use pqchain::types::{
        Block, BlockHeader, Hash256, PROTOCOL_VERSION, U256, compact_target_from_difficulty_bits,
        difficulty_bits_from_compact,
    };

    // Part A: Simulate a sudden 20x hashrate spike (3s/block) followed by a 20x drop (1200s/block)
    // using the exact live testnet ChainConfig (interval=10, target_block_time=60s, clamped [1/4, 4]).
    let testnet_cfg = ChainConfig {
        network_name: "testnet".to_string(),
        initial_difficulty_bits: 27,
        target_block_time_secs: 60,
        difficulty_adjustment_interval: 10,
        fixed_difficulty: false,
        ..ChainConfig::default()
    };
    let mut blocks = vec![build_genesis_block_for_config(&testnet_cfg)];
    let mut ts = blocks[0].header.timestamp;
    let mut cur_compact = compact_target_from_difficulty_bits(27);

    let push_epoch = |blocks: &mut Vec<Block>,
                      ts: &mut u64,
                      cur_compact: &mut u32,
                      block_spacing_secs: u64,
                      cfg: &ChainConfig| {
        for _ in 0..10 {
            let next_h = blocks.len() as u64;
            *cur_compact = expected_compact_target_for_height(blocks, next_h, cfg);
            *ts += block_spacing_secs;
            blocks.push(Block {
                header: BlockHeader {
                    version: PROTOCOL_VERSION,
                    height: next_h,
                    prev_hash: Hash256::ZERO,
                    merkle_root: Hash256::ZERO,
                    witness_root: Hash256::ZERO,
                    timestamp: *ts,
                    compact_target: *cur_compact,
                    nonce: 0,
                },
                transactions: vec![],
            });
        }
        expected_compact_target_for_height(blocks, blocks.len() as u64, cfg)
    };

    // Warm up 1 normal epoch at 60s/block -> stays at 27 bits.
    let c0 = push_epoch(&mut blocks, &mut ts, &mut cur_compact, 60, &testnet_cfg);
    assert_eq!(difficulty_bits_from_compact(c0), 27);
    let t0 = U256::from_compact(c0).unwrap();

    // Sudden 20x hashrate spike (3s/block -> 30s/epoch vs 600s target):
    // Epoch 1 clamps to 4x harder (~12s/block); Epoch 2 clamps 4x harder (~48s/block);
    // Epoch 3 adjusts final ~1.25x -> settles cleanly at ~31-32 bits (20x harder).
    let c1 = push_epoch(&mut blocks, &mut ts, &mut cur_compact, 3, &testnet_cfg);
    let t1 = U256::from_compact(c1).unwrap();
    assert!(t1 < t0, "20x spike must tighten target on epoch 1");
    let c2 = push_epoch(&mut blocks, &mut ts, &mut cur_compact, 12, &testnet_cfg);
    let t2 = U256::from_compact(c2).unwrap();
    assert!(t2 < t1, "20x spike must tighten further on epoch 2");
    let c3 = push_epoch(&mut blocks, &mut ts, &mut cur_compact, 48, &testnet_cfg);
    let t3 = U256::from_compact(c3).unwrap();
    assert!(t3 < t2, "epoch 3 converges smoothly to 20x target");
    assert!(
        (31..=33).contains(&difficulty_bits_from_compact(c3)),
        "20x (~4.32 bits) from 27 bits should settle around 31-32 bits, got {}",
        difficulty_bits_from_compact(c3)
    );

    // Sudden 20x hashrate drop (16-core miner leaves -> 1200s/block):
    // Recovers 4x easier per epoch back to ~27 bits over 3 epochs without stalling or overflow.
    let d1 = push_epoch(&mut blocks, &mut ts, &mut cur_compact, 1200, &testnet_cfg);
    let d2 = push_epoch(&mut blocks, &mut ts, &mut cur_compact, 300, &testnet_cfg);
    let d3 = push_epoch(&mut blocks, &mut ts, &mut cur_compact, 75, &testnet_cfg);
    assert!(
        (26..=28).contains(&difficulty_bits_from_compact(d3)),
        "20x drop must recover cleanly back near 27 bits, got {}",
        difficulty_bits_from_compact(d3)
    );
    assert!(U256::from_compact(d1).unwrap() > t3);
    assert!(U256::from_compact(d2).unwrap() > U256::from_compact(d1).unwrap());

    // Part B: Verify per-IP rate limits on /api/mining/template (30/min) and /api/mining/submit (20/min)
    // plus immediate cheap PoW rejection on unsolved blocks.
    let tmp_root = std::env::temp_dir().join(format!(
        "pqchain_test_mining_dos_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&tmp_root);
    let rpc_addr = format!("127.0.0.1:{}", find_free_port().await);
    let base = format!("http://{rpc_addr}");
    let state = NodeState::new_with_options(
        tmp_root.clone(),
        format!("127.0.0.1:{}", find_free_port().await),
        rpc_addr.clone(),
        fast_config(),
        None,
        NodeOptions::default(),
    )
    .unwrap();

    let listener = tokio::net::TcpListener::bind(&rpc_addr).await.unwrap();
    let srv = tokio::spawn(async move {
        axum::serve(listener, pqchain::api::build_router(state))
            .await
            .unwrap();
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let miner_addr = PqKeypair::generate().unwrap().address();
    let client = reqwest::Client::new();

    // 30 template calls from IP A succeed; 31st returns 429; IP B still succeeds.
    let mut sample_block = serde_json::Value::Null;
    for i in 0..30 {
        let r = client
            .get(format!("{base}/api/mining/template?address={miner_addr}"))
            .header("cf-connecting-ip", "198.51.100.10")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK, "call {i} should pass");
        if i == 0 {
            let v: serde_json::Value = r.json().await.unwrap();
            sample_block = v["block"].clone();
        }
    }
    let r31 = client
        .get(format!("{base}/api/mining/template?address={miner_addr}"))
        .header("cf-connecting-ip", "198.51.100.10")
        .send()
        .await
        .unwrap();
    assert_eq!(r31.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);

    let r_other = client
        .get(format!("{base}/api/mining/template?address={miner_addr}"))
        .header("cf-connecting-ip", "198.51.100.11")
        .send()
        .await
        .unwrap();
    assert_eq!(r_other.status(), reqwest::StatusCode::OK);

    // 20 unsolved block submissions from IP C are cheaply rejected (400); 21st returns 429.
    sample_block["header"]["compact_target"] = serde_json::json!(0x1d00ffffu32);
    for i in 0..20 {
        let r = client
            .post(format!("{base}/api/mining/submit"))
            .header("cf-connecting-ip", "198.51.100.20")
            .json(&sample_block)
            .send()
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "unsolved submit {i} should fail cheap PoW check"
        );
    }
    let s21 = client
        .post(format!("{base}/api/mining/submit"))
        .header("cf-connecting-ip", "198.51.100.20")
        .json(&sample_block)
        .send()
        .await
        .unwrap();
    assert_eq!(s21.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);

    srv.abort();
    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[tokio::test]
async fn p2p_ping_pong_heartbeat_updates_peer_height_and_drops_stalled_peer() {
    let tmp_root = std::env::temp_dir().join(format!(
        "pqchain_test_p2p_heartbeat_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&tmp_root);

    // Part A: Live Ping/Pong heartbeat keeps peers alive past read_timeout AND updates non-mining
    // peer's reported height in `/api/peers` (fixing stale initial-Hello height display).
    let p2p_a = format!("127.0.0.1:{}", find_free_port().await);
    let p2p_b = format!("127.0.0.1:{}", find_free_port().await);
    let hb_opts = NodeOptions {
        p2p_heartbeat_secs: 1,
        p2p_read_timeout_secs: 3,
        ..NodeOptions::default()
    };
    let node_a = NodeState::new_with_options(
        tmp_root.join("node_a"),
        p2p_a.clone(),
        format!("127.0.0.1:{}", find_free_port().await),
        fast_config(),
        None,
        hb_opts.clone(),
    )
    .unwrap();
    let node_b = NodeState::new_with_options(
        tmp_root.join("node_b"),
        p2p_b.clone(),
        format!("127.0.0.1:{}", find_free_port().await),
        fast_config(),
        None,
        hb_opts,
    )
    .unwrap();

    node_a.start_background_services(vec![]).await.unwrap();
    node_b
        .start_background_services(vec![p2p_a.clone()])
        .await
        .unwrap();

    for _ in 0..40 {
        if node_a.list_peers().await.len() == 1 && node_b.list_peers().await.len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(node_a.list_peers().await.len(), 1);
    assert_eq!(node_a.list_peers().await[0].height, 0);

    // Mine 2 blocks on Node A; Node B never mines (just like seed2), only syncs.
    let miner = PqKeypair::generate().unwrap();
    node_a.mine_one_block(&miner.address(), None).await.unwrap();
    node_a.mine_one_block(&miner.address(), None).await.unwrap();

    // Wait up to 4s to verify Node A's peer entry for non-mining Node B updates from 0 -> 2 via Ping/Pong.
    let mut updated = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let peers_a = node_a.list_peers().await;
        if peers_a.len() == 1 && peers_a[0].height == 2 && node_b.chain.read().await.height() == 2 {
            updated = true;
            break;
        }
    }
    assert!(
        updated,
        "Node A must update non-mining Node B's reported height to 2 via Ping/Pong heartbeat"
    );

    // Part B: A silent/stalled peer (no Ping/Pong or traffic for > read_timeout) is closed cleanly.
    let p2p_c = format!("127.0.0.1:{}", find_free_port().await);
    let p2p_d = format!("127.0.0.1:{}", find_free_port().await);
    let node_c = NodeState::new_with_options(
        tmp_root.join("node_c"),
        p2p_c.clone(),
        format!("127.0.0.1:{}", find_free_port().await),
        fast_config(),
        None,
        NodeOptions {
            p2p_heartbeat_secs: 60,
            p2p_read_timeout_secs: 2,
            ..NodeOptions::default()
        },
    )
    .unwrap();
    let node_d = NodeState::new_with_options(
        tmp_root.join("node_d"),
        p2p_d.clone(),
        format!("127.0.0.1:{}", find_free_port().await),
        fast_config(),
        None,
        NodeOptions {
            p2p_heartbeat_secs: 60,
            p2p_read_timeout_secs: 60,
            ..NodeOptions::default()
        },
    )
    .unwrap();

    node_c.start_background_services(vec![]).await.unwrap();
    node_d.start_background_services(vec![]).await.unwrap();
    node_d.connect_peer(p2p_c.clone()).await.unwrap();

    for _ in 0..40 {
        if node_c.list_peers().await.len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(node_c.list_peers().await.len(), 1);

    // Wait past Node C's 2s read timeout; silent peer must be dropped automatically.
    let mut dropped = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if node_c.list_peers().await.is_empty() {
            dropped = true;
            break;
        }
    }
    assert!(
        dropped,
        "Node C must drop a stalled P2P peer after read_timeout expires"
    );

    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[test]
fn cli_and_wasm_bip39_24_word_wallet_create_and_restore_exact_address_match() {
    use pqchain::crypto::derive_keypair_from_bip39;
    use pqchain::wallet::{create_wallet_with_mnemonic, restore_wallet_from_mnemonic};

    let tmp_root = std::env::temp_dir().join(format!(
        "pqchain_test_bip39_cli_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&tmp_root);

    // 1. Create a wallet in CLI -> gets a 24-word BIP-39 mnemonic -> restore into a separate dir
    //    (even with uppercase + extra whitespace) -> MUST yield byte-for-byte identical address & keys.
    for scheme in [
        SignatureScheme::MlDsa65,
        SignatureScheme::SlhDsaShake128f,
        SignatureScheme::SlhDsaShake128s,
    ] {
        let dir_a = tmp_root.join(format!("create_{}", scheme.slug()));
        let dir_b = tmp_root.join(format!("restore_{}", scheme.slug()));

        let (wf_created, mnemonic) =
            create_wallet_with_mnemonic(&dir_a, "miner", scheme, Some("test-pass-123")).unwrap();
        let words: Vec<&str> = mnemonic.split_whitespace().collect();
        assert_eq!(
            words.len(),
            24,
            "CLI wallet must emit a 24-word BIP-39 phrase"
        );

        let messy_mnemonic = format!("  {}  ", mnemonic.to_uppercase().replace(' ', "   "));
        let wf_restored = restore_wallet_from_mnemonic(
            &dir_b,
            "miner-restored",
            &messy_mnemonic,
            scheme,
            0,
            "",
            Some("other-pass-456"),
        )
        .unwrap();

        assert_eq!(
            wf_created.address,
            wf_restored.address,
            "Restored address MUST match created address for {}",
            scheme.slug()
        );
        assert_eq!(wf_created.public_key_hex, wf_restored.public_key_hex);
        assert_eq!(
            wf_created
                .to_keypair_with_password(Some("test-pass-123"))
                .unwrap()
                .secret_key,
            wf_restored
                .to_keypair_with_password(Some("other-pass-456"))
                .unwrap()
                .secret_key,
            "Restored secret key MUST match created secret key byte-for-byte"
        );
        // Plaintext mnemonic must NEVER be written to the encrypted wallet JSON file on disk.
        let disk_json = std::fs::read_to_string(dir_a.join("wallets").join("miner.json")).unwrap();
        assert!(!disk_json.contains(&mnemonic));
    }

    // 2. Standard 24-word BIP-39 test vector produces deterministic keys across calls & rejects bad checksum.
    let canonical_24 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
    let kp1 = derive_keypair_from_bip39(canonical_24, SignatureScheme::MlDsa65, 0, "").unwrap();
    let kp2 = derive_keypair_from_bip39(canonical_24, SignatureScheme::MlDsa65, 0, "").unwrap();
    assert_eq!(kp1.address(), kp2.address());
    assert_eq!(kp1.public_key, kp2.public_key);

    let bad_checksum = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
    assert!(
        derive_keypair_from_bip39(bad_checksum, SignatureScheme::MlDsa65, 0, "").is_err(),
        "invalid BIP-39 checksum must be rejected"
    );

    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[test]
fn wallet_export_import_keeps_address_and_missing_seal_is_reported() {
    use pqchain::wallet::{create_wallet_with_password, export_wallet, import_wallet, load_wallet};
    let tmp = |tag: &str| {
        let p = std::env::temp_dir().join(format!(
            "pqchain_test_export_{tag}_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&p);
        p
    };
    let (a, b, c) = (tmp("a"), tmp("b"), tmp("c"));

    // Wallet sealed with the local .wallet_seal.key (no password), like most miner wallets.
    let orig = create_wallet_with_password(&a, "miner", SignatureScheme::MlDsa65, None).unwrap();
    let backup = a.join("miner-backup.json");
    export_wallet(&a, "miner", None, "backup-pw", &backup).unwrap();
    let raw = std::fs::read_to_string(&backup).unwrap();
    assert!(!raw.contains("\"secret_key_hex\""));
    assert!(
        export_wallet(&a, "miner", None, "backup-pw", &backup).is_err(),
        "never overwrite"
    );

    assert!(import_wallet(&b, &backup, None, Some("wrong")).is_err());
    let imported = import_wallet(&b, &backup, None, Some("backup-pw")).unwrap();
    assert_eq!(imported.address, orig.address);
    let kp = load_wallet(&b, "miner")
        .unwrap()
        .to_keypair_with_password(Some("backup-pw"))
        .unwrap();
    assert_eq!(kp.public_key, orig.public_key_bytes().unwrap());

    // A wallet JSON copied without its seal key gives a clear error and does NOT create a new seal.
    std::fs::create_dir_all(c.join("wallets")).unwrap();
    std::fs::copy(a.join("wallets/miner.json"), c.join("wallets/miner.json")).unwrap();
    let err = match load_wallet(&c, "miner")
        .unwrap()
        .to_keypair_with_password(None)
    {
        Ok(_) => panic!("decrypt without seal must fail"),
        Err(e) => e,
    };
    assert!(err.to_string().contains(".wallet_seal.key"), "{err}");
    assert!(!c.join("wallets/.wallet_seal.key").exists());
    for d in [a, b, c] {
        let _ = std::fs::remove_dir_all(d);
    }
}
