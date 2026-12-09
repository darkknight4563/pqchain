import test from "node:test";
import assert from "node:assert/strict";
import { handlePublicFaucetRequest } from "./faucet.js";
import { checkEdgeMiningRateLimit, resetMiningRateLimiter } from "./ratelimit.js";

const BASE_ENV = {
  PUBLIC_SEED_RPC: "https://seed1.pqchain.net",
  PQCHAIN_ADMIN_TOKEN: "test-admin-bearer-token",
  TURNSTILE_SECRET: "test-turnstile-secret",
  TURNSTILE_HOSTNAMES: "pqchain.net,www.pqchain.net",
};

test("rejects missing Turnstile token without calling upstream", async () => {
  let calls = 0;
  const mockFetch = async () => {
    calls += 1;
    throw new Error("should not call fetch");
  };
  const req = new Request("https://pqchain.net/api/faucet", {
    method: "POST",
    headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.7" },
    body: JSON.stringify({ address: "pq1qtestaddr" }),
  });

  const resp = await handlePublicFaucetRequest(req, BASE_ENV, mockFetch);
  assert.equal(resp.status, 403);
  assert.equal(calls, 0);
});

test("rejects failed Turnstile siteverify or wrong action/hostname", async () => {
  for (const verifyBody of [
    { success: false, "error-codes": ["invalid-input-response"] },
    { success: true, action: "wrong-action", hostname: "pqchain.net" },
    { success: true, action: "faucet", hostname: "evil.example.com" },
  ]) {
    let upstreamCalled = false;
    const mockFetch = async (url) => {
      if (String(url).includes("siteverify")) {
        return new Response(JSON.stringify(verifyBody), { status: 200 });
      }
      upstreamCalled = true;
      return new Response("{}", { status: 200 });
    };
    const req = new Request("https://pqchain.net/api/faucet", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.8" },
      body: JSON.stringify({ address: "pq1qtestaddr", turnstile_token: "tok-123" }),
    });

    const resp = await handlePublicFaucetRequest(req, BASE_ENV, mockFetch);
    assert.equal(resp.status, 403);
    assert.equal(upstreamCalled, false);
  }
});

test("ignores client-supplied client_ip and extra fields, sets Bearer auth, and passes through upstream JSON/status", async () => {
  let capturedUpstreamUrl = null;
  let capturedUpstreamHeaders = null;
  let capturedUpstreamBody = null;

  const mockFetch = async (url, init) => {
    if (String(url).includes("siteverify")) {
      return new Response(
        JSON.stringify({ success: true, action: "faucet", hostname: "pqchain.net" }),
        { status: 200 }
      );
    }
    capturedUpstreamUrl = String(url);
    capturedUpstreamHeaders = init.headers;
    capturedUpstreamBody = JSON.parse(init.body);
    return new Response(
      JSON.stringify({ error: "faucet cooldown active; retry in 3599s" }),
      { status: 429, headers: { "Content-Type": "application/json" } }
    );
  };

  const req = new Request("https://pqchain.net/api/faucet", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "CF-Connecting-IP": "203.0.113.42",
    },
    body: JSON.stringify({
      address: "  pq1qvalidrecipient  ",
      turnstile_token: "valid-token-xyz",
      client_ip: "1.2.3.4-spoofed",
      amount_quanta: 999999999999,
      admin: true,
    }),
  });

  const resp = await handlePublicFaucetRequest(req, BASE_ENV, mockFetch);
  assert.equal(resp.status, 429);
  assert.equal(capturedUpstreamUrl, "https://seed1.pqchain.net/api/faucet");
  assert.equal(capturedUpstreamHeaders.Authorization, "Bearer test-admin-bearer-token");
  assert.deepEqual(capturedUpstreamBody, {
    address: "pq1qvalidrecipient",
    client_ip: "203.0.113.42",
  });
  const body = await resp.json();
  assert.match(body.error, /cooldown/i);
});

test("edge rate limiter enforces 30/min on /api/mining/template and 20/min on /api/mining/submit per IP", async () => {
  resetMiningRateLimiter();
  const baseTime = 1_700_000_000_000;
  const makeReq = (path, ip) =>
    new Request(`https://pqchain.net${path}`, {
      method: path.includes("submit") ? "POST" : "GET",
      headers: { "CF-Connecting-IP": ip },
    });

  for (let i = 0; i < 30; i++) {
    assert.equal(checkEdgeMiningRateLimit(makeReq("/api/mining/template", "198.51.100.1"), "/api/mining/template", baseTime + i * 100), null);
  }
  const limitedTpl = checkEdgeMiningRateLimit(makeReq("/api/mining/template", "198.51.100.1"), "/api/mining/template", baseTime + 5000);
  assert.equal(limitedTpl?.status, 429);
  assert.equal(checkEdgeMiningRateLimit(makeReq("/api/mining/template", "198.51.100.2"), "/api/mining/template", baseTime + 5000), null);

  for (let i = 0; i < 20; i++) {
    assert.equal(checkEdgeMiningRateLimit(makeReq("/api/mining/submit", "198.51.100.9"), "/api/mining/submit", baseTime + i * 100), null);
  }
  const limitedSubmit = checkEdgeMiningRateLimit(makeReq("/api/mining/submit", "198.51.100.9"), "/api/mining/submit", baseTime + 5000);
  assert.equal(limitedSubmit?.status, 429);
  // After 61s window expires, same IP is allowed again.
  assert.equal(checkEdgeMiningRateLimit(makeReq("/api/mining/submit", "198.51.100.9"), "/api/mining/submit", baseTime + 65_000), null);
});
