import { ogImage, rewritePreviewMeta } from "./og.js";

const ROUTE_MAP = {
  "/": "/index.html",
  "/launch": "/index.html",
  "/wallet": "/wallet.html",
  "/wallet/": "/wallet.html",
  "/wallet/pqchain_wallet.wasm": "/pqchain_wallet.wasm",
  "/whitepaper": "/whitepaper.html",
  "/whitepaper/": "/whitepaper.html",
};

// Strictly allowlist read-only public RPC + signed-tx broadcast paths when proxying to PUBLIC_SEED_RPC.
function isAllowedPublicRpcPath(pathname, method) {
  if (method === "GET") {
    return (
      pathname === "/api/status" ||
      pathname === "/api/blocks" ||
      pathname.startsWith("/api/blocks/") ||
      pathname === "/api/mempool" ||
      pathname === "/api/peers" ||
      pathname === "/api/bench" ||
      pathname === "/api/faucet/status" ||
      pathname.startsWith("/api/tx/") ||
      pathname.startsWith("/api/address/") ||
      pathname.startsWith("/api/spv/proof/")
    );
  }
  if (method === "POST") {
    return pathname === "/api/tx" || pathname === "/api/spv/verify";
  }
  return false;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Expose public seed RPC discovery metadata to site/index.html & site/wallet.html.
    if (url.pathname === "/config.json") {
      const seedRpc = (env.PUBLIC_SEED_RPC || "").trim().replace(/\/+$/, "");
      return new Response(
        JSON.stringify({
          public_seed_rpc: seedRpc || null,
          proxy_enabled: Boolean(seedRpc),
        }),
        {
          headers: {
            "Content-Type": "application/json",
            "Cache-Control": "public, max-age=60",
          },
        }
      );
    }

    // Optional HTTPS read-only proxy to configured PUBLIC_SEED_RPC (never forwards admin routes).
    const seedRpc = (env.PUBLIC_SEED_RPC || "").trim().replace(/\/+$/, "");
    if (seedRpc && isAllowedPublicRpcPath(url.pathname, request.method)) {
      const upstream = `${seedRpc}${url.pathname}${url.search}`;
      const resp = await fetch(upstream, {
        method: request.method,
        headers: request.method === "POST" ? { "Content-Type": "application/json" } : undefined,
        body: request.method === "POST" ? request.body : undefined,
      });
      const outHeaders = new Headers(resp.headers);
      outHeaders.set("X-PQChain-Proxy", "read-only");
      return new Response(resp.body, { status: resp.status, headers: outHeaders });
    }

    // Link-preview card: live testnet stats when a seed node is configured, static card otherwise.
    if (url.pathname === "/og.png" && (request.method === "GET" || request.method === "HEAD")) {
      return ogImage(request, env, url, seedRpc);
    }

    const mapped = ROUTE_MAP[url.pathname];
    const targetUrl = mapped ? new URL(mapped, url.origin) : url;

    const assetResp = await env.ASSETS.fetch(new Request(targetUrl, request));
    const headers = new Headers(assetResp.headers);
    headers.set("X-Content-Type-Options", "nosniff");
    headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
    if (targetUrl.pathname.endsWith(".wasm")) {
      headers.set("Content-Type", "application/wasm");
      headers.set("Cache-Control", "public, max-age=3600");
    }

    const out = new Response(assetResp.body, {
      status: assetResp.status,
      statusText: assetResp.statusText,
      headers,
    });
    if (targetUrl.pathname === "/index.html" && assetResp.ok) {
      return rewritePreviewMeta(out, url.origin);
    }
    return out;
  },
};
