export class TtlCache<T> {
  constructor(
    private readonly maxEntries: number,
    private readonly defaultTtlMs: number
  ) {}

  private readonly store = new Map<string, { value: T; expiresAt: number }>();

  get(key: string): T | undefined {
    const entry = this.store.get(key);
    if (!entry) return undefined;
    if (entry.expiresAt <= Date.now()) {
      this.store.delete(key);
      return undefined;
    }
    return entry.value;
  }

  set(key: string, value: T, ttlMs?: number): void {
    if (this.store.size >= this.maxEntries && !this.store.has(key)) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey !== undefined) {
        this.store.delete(oldestKey);
      }
    }
    this.store.set(key, {
      value,
      expiresAt: Date.now() + (ttlMs ?? this.defaultTtlMs),
    });
  }

  del(key: string): void {
    this.store.delete(key);
  }

  clear(): void {
    this.store.clear();
  }

  get size(): number {
    return this.store.size;
  }
}

// Per-user bounded caches for high-concurrency reads (thousands of concurrent users)
export const profileCache = new TtlCache<Record<string, unknown>>(5000, 15_000);
export const banksCache = new TtlCache<unknown[]>(5000, 20_000);
export const ordersCache = new TtlCache<unknown[]>(5000, 8_000);
export const withdrawalsCache = new TtlCache<unknown[]>(5000, 10_000);
export const ledgerCache = new TtlCache<unknown[]>(5000, 15_000);
export const configCache = new TtlCache<Record<string, unknown>>(10, 60_000);
export const proofImageCache = new TtlCache<{ buffer: Buffer; contentType: string }>(
  40,
  120_000
);

export function invalidateUserCaches(uid: string): void {
  profileCache.del(uid);
  banksCache.del(uid);
  ordersCache.del(uid);
  withdrawalsCache.del(uid);
  ledgerCache.del(uid);
}

export function getCacheStats() {
  return {
    profiles: profileCache.size,
    banks: banksCache.size,
    orders: ordersCache.size,
    withdrawals: withdrawalsCache.size,
    proofImages: proofImageCache.size,
  };
}
