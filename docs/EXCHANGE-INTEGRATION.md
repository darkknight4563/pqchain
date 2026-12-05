# PQChain Exchange & Custody Integration Guide (Mesh / Rosetta v1.4 + Webhooks)

PQChain embeds a **19-endpoint Coinbase Mesh (Rosetta) v1.4.13 Data + Indexer + Construction API** (`/rosetta/*`) AND an **HMAC-SHA3-256 signed Deposit/Withdrawal Webhook Engine** (`/api/webhooks/*`) inside every node.

---

## 1. Quick-Start Deployment (Docker)

```bash
docker build -t pqchain:latest .
docker run -d --name pqchain-exchange-node \
  -p 19001:19001 -p 8081:8081 \
  -v pqchain_data:/data \
  pqchain:latest \
  node --data-dir /data --p2p 0.0.0.0:19001 --rpc 0.0.0.0:8081 --peer <SEED_HOST>:19001
```
* **Health Check:** `GET http://127.0.0.1:8081/api/status`
* **Mesh / Rosetta Base URL:** `http://127.0.0.1:8081/rosetta`
* **Webhooks Management Base URL:** `http://127.0.0.1:8081/api/webhooks`

---

## 2. Asset & Address Specification

| Field | Value |
|---|---|
| `network_identifier.blockchain` | `"pqchain"` |
| `network_identifier.network` | Matches node's `--network` (`"testnet"` or `"mainnet"`) |
| `currency.symbol` | `"PQC"` |
| `currency.decimals` | `8` (`1 PQC = 100,000,000 quanta`) |
| Address Format | Bech32m HRP `"pq"`, 33-byte payload `[version (1B) \|\| SHA3-256 hash (32B)]` |
| Signing `curve_type`s | `"ml-dsa-65"` (`0x01`, FIPS 204), `"slh-dsa-128f"` (`0x02`, FIPS 205), `"slh-dsa-128s"` (`0x03`, FIPS 205) |
| Smart Contracts | `"pq-script"` (`0x04`, P2PQSH — Multisig / CLTV / HTLC) |

---

## 3. Mesh / Rosetta Data, Indexer & Extension Endpoints

All Mesh / Rosetta endpoints accept `POST` with `Content-Type: application/json`.

| Endpoint | Purpose |
|---|---|
| `POST /rosetta/network/list` | Discover supported `network_identifiers` |
| `POST /rosetta/network/options` | Rosetta version (`1.4.13`), supported PQ schemes, statuses (`SUCCESS`, `PENDING`), and error catalog |
| `POST /rosetta/network/status` | Current tip, genesis block, sync state, and ML-KEM-768 encrypted peers |
| `POST /rosetta/block` | Fetch block by `index` or `hash` with balanced UTXO operations (`coin_spent` / `coin_created`) |
| `POST /rosetta/block/transaction` | Fetch a single confirmed transaction inside a block |
| `POST /rosetta/account/balance` | Confirmed PQC balance + active unspent UTXO `coins` |
| `POST /rosetta/account/coins` | All unspent UTXO `coins` (`txid:vout`) for an address |
| `POST /rosetta/mempool` | Pending mempool `transaction_identifiers` |
| `POST /rosetta/mempool/transaction` | Inspect a pending mempool transaction |
| `POST /rosetta/search/transactions` | Paginated deposit/withdrawal history filtered by `account_identifier` and/or `transaction_identifier` |
| `POST /rosetta/call` | Node helpers: `method: "validate_address"` and `method: "estimate_fee"` |

---

## 4. Mesh / Rosetta Construction API (Offline HSM Withdrawals)

1. **`POST /rosetta/construction/derive`** (Offline) — Derive `pq1...` address from `{ hex_bytes, curve_type }`.
2. **`POST /rosetta/construction/preprocess`** (Offline) — Extract sender addresses & requested fee from `operations`.
3. **`POST /rosetta/construction/metadata`** (Online) — Fetch spendable non-mempool-conflicting UTXOs & `suggested_fee`.
4. **`POST /rosetta/construction/payloads`** (Offline) — Build unsigned UTXO tx and return 32-byte SHA3-256 `sighash`es.
5. **Offline HSM Signing:** Sign each 32-byte `sighash` with FIPS 204 (`ML-DSA-65`) or FIPS 205 (`SLH-DSA`) using domain context `"pqchain-tx-sig-v2"`.
6. **`POST /rosetta/construction/combine`** (Offline) — Attach PQ signatures & public keys to produce `signed_transaction`.
7. **`POST /rosetta/construction/parse`** & **`/hash`** (Offline Audit) — Verify decoded operations, signers, and deterministic `txid`.
8. **`POST /rosetta/construction/submit`** (Online) — Validate and broadcast into mempool & ML-KEM-768 P2P mesh.

---

## 5. Real-Time Deposit, Withdrawal & Reorg Webhooks

### Management Endpoints

| Method & Path | Description |
|---|---|
| `POST /api/webhooks` | Register a webhook subscription (persisted in `webhooks.json`) |
| `GET /api/webhooks` | List active subscriptions (secrets are never returned) |
| `DELETE /api/webhooks/{id}` | Remove a subscription |
| `POST /api/webhooks/{id}/test` | Trigger an immediate signed `webhook.test` ping |
| `GET /api/webhooks/deliveries` | Audit log of the last 200 delivery attempts (HTTP status, retries, errors) |

### Registering a Deposit & Withdrawal Watcher
```bash
curl -X POST http://127.0.0.1:8081/api/webhooks \
  -H "Content-Type: application/json" \
  -d '{
    "url": "https://exchange.example.com/hooks/pqchain",
    "secret": "replace-with-32-byte-random-hmac-secret",
    "addresses": ["pq1q...deposit_addr_1", "pq1q...hot_wallet"],
    "events": ["tx.mempool", "tx.confirmed", "tx.finalized", "chain.reorg"],
    "min_confirmations": 6
  }'
```
*(Pass `"addresses": ["*"]` to watch every address on the chain.)*

### Webhook Event Lifecycle

| Event | Trigger | Exchange Action |
|---|---|---|
| `tx.mempool` | Transaction enters mempool (0 confirmations) | Display "Pending Deposit / Withdrawal Broadcast" in user UI |
| `tx.confirmed` | Transaction included in a newly mined block (1 confirmation) | Show `1 / 6 confirmations` progress |
| `tx.finalized` | Transaction reaches subscription's `min_confirmations` (e.g., 6) | **Credit user trading balance** / mark withdrawal settled |
| `chain.reorg` | Node switched to a heavier competing fork | Freeze unfinalized credits and re-query `/rosetta/block` + `/rosetta/account/balance` |

### Sample `tx.finalized` Payload
```json
{
  "delivery_id": "dlv_4a8b9c1d2e3f4051",
  "event": "tx.finalized",
  "network": "testnet",
  "timestamp_unix": 1764875200,
  "data": {
    "txid": "b55e5ae044ba7aa8...",
    "wtxid": "9f10c32177ba12ee...",
    "is_coinbase": false,
    "block_height": 124,
    "block_hash": "00004a1e8f92...",
    "confirmations": 6,
    "debits": [
      { "address": "pq1q...sender", "amount_quanta": 5000000000 }
    ],
    "credits": [
      { "vout": 0, "address": "pq1q...deposit", "scheme": "slh-dsa-128f", "amount_quanta": 1250000000 },
      { "vout": 1, "address": "pq1q...sender", "scheme": "ml-dsa-65", "amount_quanta": 3749900000 }
    ]
  }
}
```

### Verifying `X-PQChain-Signature` (HMAC-SHA3-256)

Every webhook request includes:
* `X-PQChain-Event`: event name (`tx.mempool`, `tx.confirmed`, `tx.finalized`, `chain.reorg`, `webhook.test`)
* `X-PQChain-Delivery-Id`: unique idempotency key (deduplicate retries!)
* `X-PQChain-Timestamp`: Unix timestamp in seconds (reject if older than 300s to block replays)
* `X-PQChain-Signature`: `sha3-256=<hex(HMAC-SHA3-256(secret, "{timestamp}.{raw_body}"))>`

#### Node.js Verification Example
```js
import crypto from 'node:crypto';

export function verifyPqChainWebhook(rawBodyBuffer, headers, secret) {
  const ts = headers['x-pqchain-timestamp'];
  const sig = headers['x-pqchain-signature'];
  if (!ts || !sig) return false;
  if (Math.abs(Date.now() / 1000 - Number(ts)) > 300) return false;

  const expected = 'sha3-256=' + crypto
    .createHmac('sha3-256', secret)
    .update(`${ts}.`)
    .update(rawBodyBuffer)
    .digest('hex');

  return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(sig));
}
```

#### Python Verification Example
```python
import hmac, hashlib, time

def verify_pqchain_webhook(raw_body: bytes, headers: dict, secret: str) -> bool:
    ts = headers.get("X-PQChain-Timestamp")
    sig = headers.get("X-PQChain-Signature", "")
    if not ts or abs(time.time() - int(ts)) > 300:
        return False
    expected = "sha3-256=" + hmac.new(
        secret.encode("utf-8"),
        f"{ts}.".encode("utf-8") + raw_body,
        hashlib.sha3_256,
    ).hexdigest()
    return hmac.compare_digest(expected, sig)
```

### Delivery & Retry Policy
* Retries up to **3 times** with exponential backoff (`300ms`, `600ms`) on non-2xx responses or transport timeouts (`5s` per attempt).
* Receivers should return `200 OK` quickly and process credits asynchronously, deduplicating on `X-PQChain-Delivery-Id` + `txid`.
