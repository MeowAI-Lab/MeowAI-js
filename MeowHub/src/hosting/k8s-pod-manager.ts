/**
 * Tier 3 Kubernetes Pod-per-Session Gateway, Redis Route Table & Standby Prewarm Pool Orchestrator.
 */

import crypto from "node:crypto";

import { utcNowIso } from "../models.js";
import { K8sOneShotPrewarmPool, type PrewarmedPodSlot } from "../sandbox/containers-cloud.js";

export class CrossTenantPodAccessError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "CrossTenantPodAccessError";
  }
}

export interface PodRouteEntry {
  readonly session_id: string;
  readonly tenant_id: string;
  readonly pod_name: string;
  readonly pod_uid: string;
  readonly pod_ip: string;
  readonly port: number;
  readonly created_at: string;
  readonly expires_at_epoch: number;
}

export interface SessionRouteStoreProtocol {
  putRoute(entry: PodRouteEntry, options?: { ttl_seconds?: number }): void;
  getRoute(sessionId: string): PodRouteEntry | null;
  deleteRoute(sessionId: string): boolean;
  listRoutes(options?: { tenant_id?: string | null }): PodRouteEntry[];
}

export class InMemorySessionRouteStore implements SessionRouteStoreProtocol {
  private readonly _routes = new Map<string, PodRouteEntry>();

  public putRoute(entry: PodRouteEntry, options: { ttl_seconds?: number } = {}): void {
    const ttl = Math.max(1, Math.floor(options.ttl_seconds ?? 3600));
    this._routes.set(
      entry.session_id,
      Object.freeze({
        ...entry,
        expires_at_epoch: Date.now() / 1000 + ttl,
      }),
    );
  }

  public getRoute(sessionId: string): PodRouteEntry | null {
    const entry = this._routes.get(sessionId);
    if (!entry) return null;
    if (entry.expires_at_epoch > 0 && Date.now() / 1000 > entry.expires_at_epoch) {
      this._routes.delete(sessionId);
      return null;
    }
    return entry;
  }

  public deleteRoute(sessionId: string): boolean {
    return this._routes.delete(sessionId);
  }

  public listRoutes(options: { tenant_id?: string | null } = {}): PodRouteEntry[] {
    const now = Date.now() / 1000;
    const out: PodRouteEntry[] = [];
    for (const [sid, entry] of Array.from(this._routes.entries())) {
      if (entry.expires_at_epoch > 0 && now > entry.expires_at_epoch) {
        this._routes.delete(sid);
        continue;
      }
      if (!options.tenant_id || entry.tenant_id === options.tenant_id) {
        out.push(entry);
      }
    }
    return out;
  }
}

function deterministicPodIp(podUid: string): string {
  const digest = crypto.createHash("sha256").update(podUid, "utf8").digest();
  const oct3 = 1 + ((digest[0] ?? 0) % 250);
  const oct4 = 2 + ((digest[1] ?? 0) % 250);
  return `10.244.${oct3}.${oct4}`;
}

export class PodPerSessionGateway {
  public readonly pool: K8sOneShotPrewarmPool;
  public readonly route_store: SessionRouteStoreProtocol;
  public readonly route_ttl_seconds: number;
  private readonly _podIpResolver: (slot: PrewarmedPodSlot) => string;
  private _replenishRuns = 0;

  public constructor(
    options: {
      standby_pool_size?: number;
      route_store?: SessionRouteStoreProtocol;
      pool?: K8sOneShotPrewarmPool;
      pod_ip_resolver?: (slot: PrewarmedPodSlot) => string;
      route_ttl_seconds?: number;
    } = {},
  ) {
    this.pool = options.pool ?? new K8sOneShotPrewarmPool(Math.max(1, options.standby_pool_size ?? 2));
    this.route_store = options.route_store ?? new InMemorySessionRouteStore();
    this._podIpResolver = options.pod_ip_resolver ?? ((slot) => deterministicPodIp(slot.uid));
    this.route_ttl_seconds = Math.max(30, Math.floor(options.route_ttl_seconds ?? 3600));
  }

  public allocatePodForSession(input: { session_id: string; tenant_id: string }): PodRouteEntry {
    const slot = this.pool.claimOneShot(input.session_id);
    const entry: PodRouteEntry = Object.freeze({
      session_id: input.session_id,
      tenant_id: input.tenant_id,
      pod_name: slot.pod_name,
      pod_uid: slot.uid,
      pod_ip: this._podIpResolver(slot),
      port: 8040,
      created_at: utcNowIso(),
      expires_at_epoch: Date.now() / 1000 + this.route_ttl_seconds,
    });
    this.route_store.putRoute(entry, { ttl_seconds: this.route_ttl_seconds });
    return entry;
  }

  public resolvePodForRequest(input: {
    session_id: string;
    caller_tenant_id: string;
  }): PodRouteEntry {
    const entry = this.route_store.getRoute(input.session_id);
    if (!entry) {
      throw new Error(`POD_ROUTE_NOT_FOUND:${input.session_id}`);
    }
    if (entry.tenant_id !== input.caller_tenant_id) {
      throw new CrossTenantPodAccessError(
        `CROSS_TENANT_POD_ACCESS_FORBIDDEN:caller=${input.caller_tenant_id} owner=${entry.tenant_id}`,
      );
    }
    return entry;
  }

  public destroySessionPod(sessionId: string): string | null {
    const uid = this.pool.destroyWithUidPrecondition(sessionId);
    this.route_store.deleteRoute(sessionId);
    return uid;
  }

  public replenishStandbyOnce(): number {
    const added = this.pool.refill();
    this._replenishRuns += 1;
    return added;
  }

  public startBackgroundReplenishTimer(intervalSeconds = 5.0): NodeJS.Timeout {
    const ms = Math.max(50, Math.floor(intervalSeconds * 1000));
    const timer = setInterval(() => {
      this.replenishStandbyOnce();
    }, ms);
    timer.unref();
    return timer;
  }

  public statusSnapshot(): Record<string, unknown> {
    return {
      target_standby: this.pool.target_standby,
      current_standby: this.pool.standby_count,
      active_routes: this.route_store.listRoutes().length,
      replenish_runs: this._replenishRuns,
    };
  }
}
