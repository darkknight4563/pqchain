// Link-preview card for X / Open Graph, served at /og.png.
//
// - No PUBLIC_SEED_RPC configured, or the seed node is unreachable/slow: serve the static
//   branded card (site/og-static.png).
// - PUBLIC_SEED_RPC configured and answering: render a 1200x630 PNG with live testnet stats
//   from the node's /api/status (height, transactions, mined supply, peers).
//
// X caches a card per posted URL for several days, so the card is a recent snapshot, not a ticker.

import { ImageResponse } from "workers-og";

const STATUS_TIMEOUT_MS = 2500;
const LIVE_CACHE = "public, max-age=600";
const STATIC_CACHE = "public, max-age=3600";
const LOGO = "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSI2NCIgaGVpZ2h0PSI2NCIgdmlld0JveD0iMCAwIDY0IDY0Ij48cGF0aCBkPSJNMTAgMTJoMjJsMjAgMjAtMjAgMjBIMTBsMjAtMjB6IiBmaWxsPSJub25lIiBzdHJva2U9IiMzOGJkZjgiIHN0cm9rZS13aWR0aD0iNiIgc3Ryb2tlLWxpbmVqb2luPSJyb3VuZCIvPjwvc3ZnPg==";

function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
    .slice(0, 40);
}

function num(value) {
  const n = Number(value);
  return Number.isFinite(n) ? n.toLocaleString("en-US") : "—";
}

async function staticCard(env, origin) {
  const resp = await env.ASSETS.fetch(new Request(new URL("/og-static.png", origin)));
  const headers = new Headers(resp.headers);
  headers.set("Content-Type", "image/png");
  headers.set("Cache-Control", STATIC_CACHE);
  headers.set("X-PQChain-Card", "static");
  return new Response(resp.body, { status: resp.status, headers });
}

async function loadFont(env, origin, path) {
  const resp = await env.ASSETS.fetch(new Request(new URL(path, origin)));
  if (!resp.ok) throw new Error(`font ${path}: HTTP ${resp.status}`);
  return resp.arrayBuffer();
}

function stat(label, value, sub) {
  return `<div style="display:flex;flex-direction:column;flex:1;margin-right:18px;padding:18px 20px;border-radius:14px;border:1px solid #1f2a37;background:#0a0f16;">
    <div style="display:flex;font-size:16px;color:#7b8794;letter-spacing:1.5px;">${label}</div>
    <div style="display:flex;margin-top:6px;font-size:34px;font-weight:800;color:#ffffff;">${value}</div>
    <div style="display:flex;margin-top:4px;font-size:18px;color:#7dd3fc;">${sub}</div>
  </div>`;
}

function liveCardHtml(s, stratum) {
  const chain = s.chain || {};
  const protocol = esc(chain.protocol_version ?? "4");
  const diffSub = chain.next_difficulty_bits != null ? `blocks · diff ${num(chain.next_difficulty_bits)}b` : "blocks";
  const workers = Array.isArray(stratum?.workers) ? stratum.workers : [];
  const uniqueAddrs = new Set(workers.map((w) => w?.address).filter(Boolean)).size;
  const fourthBox =
    uniqueAddrs > 0
      ? stat(
          "TESTNET MINERS",
          `${num(uniqueAddrs)} rigs`,
          `${num(stratum.blocks_found)} solo blks · ${num(s.peer_count)} P2P`
        )
      : stat("PEERS", num(s.peer_count), "ML-KEM-768 mesh");
  return `<div style="display:flex;flex-direction:column;width:1200px;height:630px;padding:64px 72px;background:#000000;background-image:radial-gradient(circle at 92% 8%, rgba(56,189,248,0.28), rgba(37,99,235,0.08) 38%, rgba(0,0,0,0) 62%);color:#ffffff;font-family:Inter;">
    <div style="display:flex;align-items:center;">
      <img src="${LOGO}" width="64" height="64" />
      <div style="display:flex;margin-left:18px;font-size:34px;font-weight:600;">PQChain</div>
      <div style="display:flex;margin-left:auto;padding:8px 18px;border-radius:999px;border:1px solid #38bdf8;color:#7dd3fc;font-size:20px;font-weight:600;">Testnet live · Protocol v${protocol}</div>
    </div>
    <div style="display:flex;flex-direction:column;margin-top:48px;font-size:62px;font-weight:800;line-height:1.08;">
      <div style="display:flex;">The ledger built</div>
      <div style="display:flex;">for the quantum era.</div>
    </div>
    <div style="display:flex;margin-top:20px;font-size:24px;color:#a5b4c3;">Post-quantum UTXO Layer-1 · pure safe Rust · unaudited</div>
    <div style="display:flex;margin-top:auto;margin-right:-18px;">
      ${stat("CHAIN HEIGHT", `#${num(chain.height)}`, diffSub)}
      ${stat("TRANSACTIONS", num(chain.total_transactions), `${num(chain.utxo_count)} UTXOs`)}
      ${stat("MINED SUPPLY", esc(String(s.total_supply_formatted ?? "—").replace(/\s*PQC$/i, "")), "PQC of 21M max")}
      ${fourthBox}
    </div>
  </div>`;
}

export async function ogImage(request, env, url, seedRpc) {
  if (!seedRpc) return staticCard(env, url.origin);
  try {
    const [statusResp, stratumResp] = await Promise.all([
      fetch(`${seedRpc}/api/status`, {
        signal: AbortSignal.timeout(STATUS_TIMEOUT_MS),
        headers: { Accept: "application/json" },
      }),
      fetch(`${seedRpc}/api/stratum/stats`, {
        signal: AbortSignal.timeout(STATUS_TIMEOUT_MS),
        headers: { Accept: "application/json" },
      }).catch(() => null),
    ]);
    if (!statusResp.ok) throw new Error(`status HTTP ${statusResp.status}`);
    const status = await statusResp.json();
    if (!status || typeof status !== "object" || !status.chain) throw new Error("unexpected status shape");
    const stratum = stratumResp && stratumResp.ok ? await stratumResp.json().catch(() => null) : null;

    const [w600, w800] = await Promise.all([
      loadFont(env, url.origin, "/fonts/inter-latin-600-normal.woff"),
      loadFont(env, url.origin, "/fonts/inter-latin-800-normal.woff"),
    ]);
    const image = new ImageResponse(liveCardHtml(status, stratum), {
      width: 1200,
      height: 630,
      fonts: [
        { name: "Inter", data: w600, weight: 600, style: "normal" },
        { name: "Inter", data: w800, weight: 800, style: "normal" },
      ],
    });
    const png = await image.arrayBuffer();
    return new Response(png, {
      headers: {
        "Content-Type": "image/png",
        "Cache-Control": LIVE_CACHE,
        "X-PQChain-Card": "live",
      },
    });
  } catch (err) {
    console.warn("og.png live render failed, serving static card:", String(err));
    return staticCard(env, url.origin);
  }
}

// Point og:url / og:image / twitter:image at whichever origin served the page
// (workers.dev today, a custom domain later) with a 10-minute cache-busting bucket
// so X / Open Graph crawlers fetch fresh stats instead of pinning a week-old snapshot.
export function rewritePreviewMeta(response, origin, nowMs = Date.now()) {
  const bucket = Math.floor(nowMs / 600_000);
  const ogUrl = `${origin}/og.png?v=${bucket}`;
  const setContent = (value) => ({
    element(el) {
      el.setAttribute("content", value);
    },
  });
  return new HTMLRewriter()
    .on('meta[property="og:url"]', setContent(`${origin}/`))
    .on('meta[property="og:image"]', setContent(ogUrl))
    .on('meta[name="twitter:image"]', setContent(ogUrl))
    .transform(response);
}
