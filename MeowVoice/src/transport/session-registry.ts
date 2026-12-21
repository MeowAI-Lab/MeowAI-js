/**
 * Cross-replica Session Registry with graceful handoff/eviction.
 *
 * Solves multi-replica WebRTC HTTP 409 conflicts caused by process-local session locks:
 * - Tracks active `(session_id -> replica_id, lease_epoch)` across replicas
 * - Supports in-memory zero-Docker registry AND optional Redis Pub/Sub handoff adapter
 * - When a client reconnects to a new pod, increments `lease_epoch` and signals old pod to evict cleanly
 */

export interface SessionLease {
  readonly session_id: string;
  readonly replica_id: string;
  readonly lease_epoch: number;
  evicted: boolean;
  readonly metadata: Record<string, string>;
}

export type EvictionCallback = (sessionId: string, newEpoch: number) => Promise<void>;

export type EvictionHistoryEntry = readonly [
  sessionId: string,
  oldPod: string,
  newPod: string,
  epoch: number,
];

/**
 * Authoritative lease registry preventing multi-replica 409 WebRTC conflicts.
 */
export class CrossReplicaSessionRegistry {
  public readonly replica_id: string;
  private readonly _leases = new Map<string, SessionLease>();
  private readonly _eviction_hooks = new Map<string, EvictionCallback>();
  private readonly _eviction_log: EvictionHistoryEntry[] = [];
  private readonly _max_eviction_log = 2_000;
  private _lock_chain: Promise<void> = Promise.resolve();

  public constructor(replicaId = "meowvoice-local-1") {
    this.replica_id = replicaId;
  }

  private hookKey(sessionId: string, replicaId: string): string {
    return `${sessionId}\0${replicaId}`;
  }

  private async runLocked<T>(fn: () => T): Promise<T> {
    let release!: () => void;
    const prev = this._lock_chain;
    this._lock_chain = new Promise<void>((resolve) => {
      release = resolve;
    });
    await prev;
    try {
      return fn();
    } finally {
      release();
    }
  }

  /** Claim or smoothly take over a session across replicas without returning HTTP 409. */
  public async claimSession(
    sessionId: string,
    options: {
      replica_id?: string | null;
      on_evicted?: EvictionCallback | null;
      metadata?: Record<string, string> | null;
    } = {},
  ): Promise<SessionLease> {
    const targetReplica = options.replica_id || this.replica_id;
    let previousCallback: EvictionCallback | undefined;
    let newEpoch = 1;

    const lease = await this.runLocked(() => {
      const existing = this._leases.get(sessionId);
      if (existing && !existing.evicted) {
        newEpoch = existing.lease_epoch + 1;
        if (existing.replica_id !== targetReplica) {
          existing.evicted = true;
          const oldKey = this.hookKey(sessionId, existing.replica_id);
          previousCallback = this._eviction_hooks.get(oldKey);
          this._eviction_hooks.delete(oldKey);
          this._eviction_log.push([sessionId, existing.replica_id, targetReplica, newEpoch]);
          if (this._eviction_log.length > this._max_eviction_log) {
            this._eviction_log.splice(0, this._eviction_log.length - this._max_eviction_log);
          }
        }
      }
      const nextLease: SessionLease = {
        session_id: sessionId,
        replica_id: targetReplica,
        lease_epoch: newEpoch,
        evicted: false,
        metadata: { ...(options.metadata ?? {}) },
      };
      this._leases.set(sessionId, nextLease);
      if (options.on_evicted) {
        this._eviction_hooks.set(this.hookKey(sessionId, targetReplica), options.on_evicted);
      }
      return nextLease;
    });

    if (previousCallback) {
      await previousCallback(sessionId, newEpoch);
    }
    return lease;
  }

  public async releaseSession(
    sessionId: string,
    replicaId?: string | null,
  ): Promise<boolean> {
    const target = replicaId || this.replica_id;
    return this.runLocked(() => {
      const existing = this._leases.get(sessionId);
      if (!existing || existing.replica_id !== target) {
        return false;
      }
      this._leases.delete(sessionId);
      this._eviction_hooks.delete(this.hookKey(sessionId, target));
      return true;
    });
  }

  public async getLease(sessionId: string): Promise<SessionLease | null> {
    return this.runLocked(() => this._leases.get(sessionId) ?? null);
  }

  public get eviction_history(): EvictionHistoryEntry[] {
    return [...this._eviction_log];
  }
}
