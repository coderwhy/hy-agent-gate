import type { RevocationSnapshot, StorageAdapter } from "../storage/index.js";

export class RevocationGuard {
  private snapshot: RevocationSnapshot | null = null;
  private lastError: string | null = null;
  private refreshIntervalMs: number;
  private failClosedMs: number;
  private timer: NodeJS.Timeout | null = null;

  constructor(
    private storage: StorageAdapter,
    options?: { refreshIntervalMs?: number; failClosedMs?: number },
  ) {
    this.refreshIntervalMs = options?.refreshIntervalMs ?? 15_000;
    this.failClosedMs = options?.failClosedMs ?? 15 * 60 * 1000;
  }

  async syncNow(): Promise<void> {
    try {
      this.snapshot = await this.storage.getRevocationSnapshot();
      this.lastError = null;
    } catch (err) {
      this.lastError = err instanceof Error ? err.message : String(err);
      throw err;
    }
  }

  startBackgroundSync(): void {
    if (this.timer) return;
    this.timer = setInterval(() => {
      this.syncNow().catch(() => {
        // Tracked via snapshot staleness; fails closed past failClosedMs
      });
    }, this.refreshIntervalMs);
    this.timer.unref();
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  markGrantRevokedLocally(grantId: string): void {
    if (!this.snapshot) {
      this.snapshot = {
        revokedGrantIds: new Set([grantId]),
        revokedEnvironmentIds: new Set(),
        fetchedAtMs: Date.now(),
      };
      return;
    }
    this.snapshot.revokedGrantIds.add(grantId);
    this.snapshot.fetchedAtMs = Date.now();
  }

  markEnvironmentRevokedLocally(envId: string): void {
    if (!this.snapshot) {
      this.snapshot = {
        revokedGrantIds: new Set(),
        revokedEnvironmentIds: new Set([envId]),
        fetchedAtMs: Date.now(),
      };
      return;
    }
    this.snapshot.revokedEnvironmentIds.add(envId);
    this.snapshot.fetchedAtMs = Date.now();
  }

  /**
   * Checks revocation state. Enforces FAIL-CLOSED if the revocation list has
   * never been fetched or has gone stale beyond failClosedMs.
   */
  check(grantId: string, environmentId: string, nowMs = Date.now()): {
    allowed: boolean;
    failClosed?: boolean;
    reason?: string;
  } {
    if (!this.snapshot) {
      return {
        allowed: false,
        failClosed: true,
        reason: `revocation_store_unavailable:${this.lastError ?? "not_initialized"}`,
      };
    }

    if (nowMs - this.snapshot.fetchedAtMs > this.failClosedMs) {
      return {
        allowed: false,
        failClosed: true,
        reason: "revocation_list_stale_fail_closed",
      };
    }

    if (this.snapshot.revokedGrantIds.has(grantId)) {
      return { allowed: false, reason: "grant_revoked" };
    }
    if (this.snapshot.revokedEnvironmentIds.has(environmentId)) {
      return { allowed: false, reason: "environment_revoked" };
    }

    return { allowed: true };
  }

  /** Exposed for testing stale fail-closed behavior */
  _setLastSyncedAtForTest(timestampMs: number): void {
    if (this.snapshot) {
      this.snapshot.fetchedAtMs = timestampMs;
    }
  }
}
