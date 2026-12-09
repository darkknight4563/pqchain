const DEFAULT_TURNSTILE_HOSTNAMES = "pqchain.net,www.pqchain.net,pqchain.aemasi10.workers.dev";
const EXPECTED_FAUCET_ACTION = "faucet";
const TURNSTILE_SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
  });
}

// Public Turnstile-gated faucet proxy: verifies Cloudflare Turnstile server-side, injects
// CF-Connecting-IP as the ONLY client_ip (ignoring any client-supplied client_ip or extra fields),
// authenticates to PUBLIC_SEED_RPC with env.PQCHAIN_ADMIN_TOKEN, and passes through status + JSON.
export async function handlePublicFaucetRequest(request, env, fetchImpl = fetch) {
  const seedRpc = (env.PUBLIC_SEED_RPC || "").trim().replace(/\/+$/, "");
  const adminToken = (env.PQCHAIN_ADMIN_TOKEN || "").trim();
  const turnstileSecret = (env.TURNSTILE_SECRET || "").trim();

  if (!seedRpc || !adminToken || !turnstileSecret) {
    return jsonResponse(
      { error: "Public faucet proxy is not configured on this deployment yet." },
      503
    );
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ error: "Invalid JSON request body." }, 400);
  }

  const address = typeof body?.address === "string" ? body.address.trim() : "";
  if (!address) {
    return jsonResponse({ error: "Missing recipient pq1... address." }, 400);
  }

  const rawToken =
    typeof body?.turnstile_token === "string"
      ? body.turnstile_token
      : typeof body?.["cf-turnstile-response"] === "string"
        ? body["cf-turnstile-response"]
        : "";
  const token = rawToken.trim();

  const expectedHostnames = new Set(
    (env.TURNSTILE_HOSTNAMES || DEFAULT_TURNSTILE_HOSTNAMES)
      .split(",")
      .map((h) => h.trim().toLowerCase())
      .filter(Boolean)
  );

  if (token.length === 0 || token.length > 2048 || expectedHostnames.size === 0) {
    return jsonResponse({ error: "Turnstile verification is required before claiming." }, 403);
  }

  // Always derive client_ip from Cloudflare's edge header — NEVER trust body.client_ip.
  const cfConnectingIp = (request.headers.get("CF-Connecting-IP") || "").trim();

  const verifyParams = new URLSearchParams({
    secret: turnstileSecret,
    response: token,
  });
  if (cfConnectingIp) {
    verifyParams.set("remoteip", cfConnectingIp);
  }

  let verifyResult;
  try {
    const verifyResp = await fetchImpl(TURNSTILE_SITEVERIFY_URL, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      signal: AbortSignal.timeout(10_000),
      body: verifyParams,
    });
    if (!verifyResp.ok) {
      throw new Error(`siteverify HTTP ${verifyResp.status}`);
    }
    verifyResult = await verifyResp.json();
  } catch {
    return jsonResponse(
      { error: "Turnstile verification service unavailable; please retry." },
      403
    );
  }

  const verifiedHost =
    typeof verifyResult?.hostname === "string" ? verifyResult.hostname.toLowerCase() : "";
  const verifiedAction = typeof verifyResult?.action === "string" ? verifyResult.action : "";

  if (
    verifyResult?.success !== true ||
    verifiedAction !== EXPECTED_FAUCET_ACTION ||
    !expectedHostnames.has(verifiedHost)
  ) {
    return jsonResponse(
      {
        error: "Turnstile verification failed. Refresh the challenge and try again.",
        error_codes: Array.isArray(verifyResult?.["error-codes"])
          ? verifyResult["error-codes"]
          : undefined,
      },
      403
    );
  }

  // Forward ONLY { address, client_ip } — drop any extra fields or spoofed client_ip from client.
  const upstreamPayload = {
    address,
    client_ip: cfConnectingIp || "unknown",
  };

  const upstreamResp = await fetchImpl(`${seedRpc}/api/faucet`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${adminToken}`,
    },
    body: JSON.stringify(upstreamPayload),
  });

  const outHeaders = new Headers(upstreamResp.headers);
  outHeaders.set("Cache-Control", "no-store");
  outHeaders.set("X-PQChain-Proxy", "faucet-turnstile");
  return new Response(upstreamResp.body, {
    status: upstreamResp.status,
    headers: outHeaders,
  });
}
