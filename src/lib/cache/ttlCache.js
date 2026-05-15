// ── P1-P3: In-memory TTL cache cho các DB query lặp lại ──────────────

const stores = new Map();

/**
 * Get-or-fetch pattern with TTL.
 * If cached value exists and not expired, return it.
 * Otherwise call fetcher, cache result, return.
 *
 * @param {string} namespace - cache store name
 * @param {() => Promise<any>} fetcher - async function to call on miss
 * @param {number} ttlMs - TTL in milliseconds (default 30s)
 * @returns {Promise<any>}
 */
export async function ttlCache(namespace, fetcher, ttlMs = 30_000) {
  const now = Date.now();
  const entry = stores.get(namespace);

  if (entry && now - entry.ts < entry.ttl) {
    return entry.value;
  }

  const value = await fetcher();
  stores.set(namespace, { value, ts: now, ttl: ttlMs });
  return value;
}

/**
 * Invalidate a cache entry.
 * Call this after any DB write that would affect the cached data.
 *
 * @param {string} namespace - cache store name
 */
export function invalidateCache(namespace) {
  stores.delete(namespace);
}

/**
 * Invalidate all cache entries that start with a prefix.
 *
 * @param {string} prefix - namespace prefix
 */
export function invalidateCachePrefix(prefix) {
  for (const key of stores.keys()) {
    if (key.startsWith(prefix)) stores.delete(key);
  }
}
