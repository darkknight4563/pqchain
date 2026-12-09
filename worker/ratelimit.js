const MAX_TRACKED_KEYS = 2048;

export const MINING_RATE_LIMITS = {
  "/api/mining/template": { maxRequests: 30, windowMs: 60_000, bucket: "gbt" },
  "/api/mining/submit": { maxRequests: 20, windowMs: 60_000, bucket: "submit" },
  "/api/submitblock": { maxRequests: 20, windowMs: 60_000, bucket: "submit" },
};

const isolateBuckets = new Map();

export function resetMiningRateLimiter() {
  isolateBuckets.clear();
}

export function checkEdgeMiningRateLimit(request, pathname, nowMs = Date.now()) {
  const rule = MINING_RATE_LIMITS[pathname];
  if (!rule) return null;

  const ip =
    (request.headers.get("CF-Connecting-IP") || "").trim() ||
    (request.headers.get("X-Forwarded-For") || "").split(",")[0].trim() ||
    "unknown";
  const key = `${rule.bucket}:${ip}`;

  if (isolateBuckets.size >= MAX_TRACKED_KEYS && !isolateBuckets.has(key)) {
    for (const [k, stamps] of isolateBuckets) {
      const fresh = stamps.filter((t) => nowMs - t < rule.windowMs);
      if (fresh.length === 0) isolateBuckets.delete(k);
      else isolateBuckets.set(k, fresh);
    }
    if (isolateBuckets.size >= MAX_TRACKED_KEYS) {
      const oldestKey = isolateBuckets.keys().next().value;
      if (oldestKey) isolateBuckets.delete(oldestKey);
    }
  }

  const prev = isolateBuckets.get(key) || [];
  const active = prev.filter((t) => nowMs - t < rule.windowMs);
  if (active.length >= rule.maxRequests) {
    const oldest = active[0];
    const retryAfterSecs = Math.max(1, Math.ceil((rule.windowMs - (nowMs - oldest)) / 1000));
    isolateBuckets.set(key, active);
    return new Response(
      JSON.stringify({
        error: `Rate limit exceeded for ${pathname} (${rule.maxRequests} req/${Math.round(rule.windowMs / 1000)}s per IP). Retry in ${retryAfterSecs}s.`,
      }),
      {
        status: 429,
        headers: {
          "Content-Type": "application/json",
          "Retry-After": String(retryAfterSecs),
          "Cache-Control": "no-store",
        },
      }
    );
  }

  active.push(nowMs);
  isolateBuckets.set(key, active);
  return null;
}
