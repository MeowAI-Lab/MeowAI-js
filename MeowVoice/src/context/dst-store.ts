/**
 * External Dialog State Tracker (DST) + Persist-First Monotonic Revision + Silent Session Rotation.
 */

import { performance } from "node:perf_hooks";

import {
  type DialogStateTracker,
  createDialogStateTracker,
  utcNowIso,
} from "../models.js";

export interface RotationDecision {
  readonly rotated: boolean;
  readonly new_rotation_count: number;
  readonly carryover_system_prompt: string;
}

class AsyncMutex {
  private chain: Promise<void> = Promise.resolve();

  public async runExclusive<T>(fn: () => Promise<T> | T): Promise<T> {
    const prev = this.chain;
    let release!: () => void;
    this.chain = new Promise<void>((res) => {
      release = res;
    });
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }
}

const FORBIDDEN_SLOT_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function mergeSafeSlots(
  target: Record<string, unknown>,
  source: Record<string, unknown>,
): void {
  for (const [k, v] of Object.entries(source)) {
    if (FORBIDDEN_SLOT_KEYS.has(k)) continue;
    Object.defineProperty(target, k, {
      value: v,
      writable: true,
      enumerable: true,
      configurable: true,
    });
  }
}

export interface DstRedisStoreLike {
  saveSession(sessionId: string, state: Record<string, unknown>): Promise<void>;
  loadSession(sessionId: string): Promise<Record<string, unknown> | null>;
  deleteSession?(sessionId: string): Promise<void>;
}

export type DstRedisStoreProvider =
  | DstRedisStoreLike
  | (() => Promise<DstRedisStoreLike | null> | DstRedisStoreLike | null);

export class ExternalDstStore {
  public readonly rotation_seconds: number;
  private readonly states = new Map<string, DialogStateTracker>();
  private readonly sessionStartedAt = new Map<string, number>();
  private readonly mutex = new AsyncMutex();
  private _redis_store_provider: DstRedisStoreProvider | null;

  public constructor(
    options: { rotationMinutes?: number; redisStore?: DstRedisStoreProvider | null } = {},
  ) {
    this.rotation_seconds = Math.max(60, (options.rotationMinutes ?? 30) * 60);
    this._redis_store_provider = options.redisStore ?? null;
  }

  public setRedisStore(store: DstRedisStoreProvider | null): void {
    this._redis_store_provider = store;
  }

  private async resolveRedisStore(): Promise<DstRedisStoreLike | null> {
    if (!this._redis_store_provider) return null;
    if (typeof this._redis_store_provider === "function") {
      try {
        return await this._redis_store_provider();
      } catch {
        return null;
      }
    }
    return this._redis_store_provider;
  }

  private async persistState(state: DialogStateTracker): Promise<void> {
    const store = await this.resolveRedisStore();
    if (!store) return;
    const startedAtS = this.sessionStartedAt.get(state.session_id) ?? performance.now() / 1000;
    const elapsedMs = Math.max(0, Math.round((performance.now() / 1000 - startedAtS) * 1000));
    const startedWallMs = Date.now() - elapsedMs;
    try {
      await store.saveSession(`dst:${state.session_id}`, {
        ...state,
        started_at_ms: startedWallMs,
      });
    } catch {
      // Transient Redis errors must not fail active turns
    }
  }

  private async hydrateFromRedisLocked(sessionId: string): Promise<DialogStateTracker | undefined> {
    const store = await this.resolveRedisStore();
    if (!store) return undefined;
    try {
      const loaded = await store.loadSession(`dst:${sessionId}`);
      if (!loaded || typeof loaded["session_id"] !== "string") {
        return undefined;
      }
      const hydrated = createDialogStateTracker({
        session_id: String(loaded["session_id"]),
        tenant_id: typeof loaded["tenant_id"] === "string" ? loaded["tenant_id"] : undefined,
        current_intent:
          typeof loaded["current_intent"] === "string" ? loaded["current_intent"] : undefined,
        entity_id: typeof loaded["entity_id"] === "string" ? loaded["entity_id"] : null,
        verified_slots:
          loaded["verified_slots"] && typeof loaded["verified_slots"] === "object"
            ? (loaded["verified_slots"] as Record<string, unknown>)
            : undefined,
        consent_records: Array.isArray(loaded["consent_records"])
          ? loaded["consent_records"].map(String)
          : undefined,
        recording_consented:
          typeof loaded["recording_consented"] === "boolean"
            ? loaded["recording_consented"]
            : undefined,
        pci_recording_paused:
          typeof loaded["pci_recording_paused"] === "boolean"
            ? loaded["pci_recording_paused"]
            : undefined,
        revision:
          typeof loaded["revision"] === "number" && Number.isFinite(loaded["revision"])
            ? Math.max(0, Math.trunc(loaded["revision"]))
            : 0,
        rotation_count:
          typeof loaded["rotation_count"] === "number" && Number.isFinite(loaded["rotation_count"])
            ? Math.max(0, Math.trunc(loaded["rotation_count"]))
            : 0,
        updated_at: typeof loaded["updated_at"] === "string" ? loaded["updated_at"] : undefined,
      });
      this.states.set(sessionId, hydrated);
      const nowS = performance.now() / 1000;
      const startedWallMs = loaded["started_at_ms"];
      if (typeof startedWallMs === "number" && Number.isFinite(startedWallMs)) {
        const elapsedS = Math.max(0, (Date.now() - startedWallMs) / 1000);
        this.sessionStartedAt.set(sessionId, nowS - elapsedS);
      } else {
        this.sessionStartedAt.set(sessionId, nowS);
      }
      return hydrated;
    } catch {
      return undefined;
    }
  }

  public async getOrCreate(
    sessionId: string,
    options: { tenantId?: string; initialRevision?: number } = {},
  ): Promise<DialogStateTracker> {
    return await this.mutex.runExclusive(async () => {
      let existing = this.states.get(sessionId);
      if (!existing) {
        existing = await this.hydrateFromRedisLocked(sessionId);
      }
      if (!existing) {
        existing = createDialogStateTracker({
          session_id: sessionId,
          tenant_id: options.tenantId ?? "tenant_default",
          revision:
            typeof options.initialRevision === "number" && Number.isFinite(options.initialRevision)
              ? Math.max(0, Math.trunc(options.initialRevision))
              : 0,
        });
        this.states.set(sessionId, existing);
        this.sessionStartedAt.set(sessionId, performance.now() / 1000);
        await this.persistState(existing);
      }
      return structuredClone(existing);
    });
  }

  public async persistRevisionBump(sessionId: string): Promise<number> {
    return await this.mutex.runExclusive(async () => {
      let state = this.states.get(sessionId);
      if (!state) {
        state = await this.hydrateFromRedisLocked(sessionId);
      }
      if (!state) {
        state = createDialogStateTracker({ session_id: sessionId });
        this.states.set(sessionId, state);
        this.sessionStartedAt.set(sessionId, performance.now() / 1000);
      }
      state.revision += 1;
      state.updated_at = utcNowIso();
      await this.persistState(state);
      return state.revision;
    });
  }

  public async currentRevision(sessionId: string): Promise<number> {
    return await this.mutex.runExclusive(async () => {
      let state = this.states.get(sessionId);
      if (!state) {
        state = await this.hydrateFromRedisLocked(sessionId);
      }
      return state?.revision ?? 0;
    });
  }

  public async updateSlots(
    sessionId: string,
    options: {
      currentIntent?: string | null;
      entityId?: string | null;
      slots?: Record<string, unknown> | null;
      consentRecord?: string | null;
      recordingConsented?: boolean | null;
      pciRecordingPaused?: boolean | null;
    } = {},
  ): Promise<DialogStateTracker> {
    return await this.mutex.runExclusive(async () => {
      let state = this.states.get(sessionId);
      if (!state) {
        state = await this.hydrateFromRedisLocked(sessionId);
      }
      if (!state) {
        state = createDialogStateTracker({ session_id: sessionId });
        this.states.set(sessionId, state);
        this.sessionStartedAt.set(sessionId, performance.now() / 1000);
      }
      if (options.currentIntent !== undefined && options.currentIntent !== null) {
        state.current_intent = options.currentIntent;
      }
      if (options.entityId !== undefined && options.entityId !== null) {
        state.entity_id = options.entityId;
      }
      if (options.slots) {
        if (Object.getPrototypeOf(state.verified_slots) !== null) {
          const safe = Object.create(null) as Record<string, unknown>;
          mergeSafeSlots(safe, state.verified_slots);
          state.verified_slots = safe;
        }
        mergeSafeSlots(state.verified_slots, options.slots);
      }
      if (options.consentRecord !== undefined && options.consentRecord !== null) {
        state.consent_records.push(options.consentRecord);
      }
      if (options.recordingConsented !== undefined && options.recordingConsented !== null) {
        state.recording_consented = options.recordingConsented;
      }
      if (options.pciRecordingPaused !== undefined && options.pciRecordingPaused !== null) {
        state.pci_recording_paused = options.pciRecordingPaused;
      }
      state.updated_at = utcNowIso();
      await this.persistState(state);
      return structuredClone(state);
    });
  }

  public async maybeRotateSessionOnTurnGap(
    sessionId: string,
    options: { elapsedOverrideS?: number | null } = {},
  ): Promise<RotationDecision> {
    return await this.mutex.runExclusive(async () => {
      let state = this.states.get(sessionId);
      if (!state) {
        state = await this.hydrateFromRedisLocked(sessionId);
      }
      if (!state) {
        return Object.freeze({
          rotated: false,
          new_rotation_count: 0,
          carryover_system_prompt: "",
        });
      }
      const nowS = performance.now() / 1000;
      const started = this.sessionStartedAt.get(sessionId) ?? nowS;
      const elapsed =
        options.elapsedOverrideS !== undefined && options.elapsedOverrideS !== null
          ? options.elapsedOverrideS
          : nowS - started;
      if (elapsed < this.rotation_seconds) {
        return Object.freeze({
          rotated: false,
          new_rotation_count: state.rotation_count,
          carryover_system_prompt: "",
        });
      }
      state.rotation_count += 1;
      this.sessionStartedAt.set(sessionId, nowS);
      state.updated_at = utcNowIso();
      await this.persistState(state);
      const carryover =
        `[SILENT_ROTATION #${state.rotation_count}] Continue active audio call seamlessly. ` +
        `Intent=${state.current_intent}, Entity=${state.entity_id ?? "unknown"}, ` +
        `VerifiedSlots=${JSON.stringify(state.verified_slots)}, Revision=${state.revision}.`;
      return Object.freeze({
        rotated: true,
        new_rotation_count: state.rotation_count,
        carryover_system_prompt: carryover,
      });
    });
  }

  public async deleteSession(sessionId: string): Promise<boolean> {
    return await this.mutex.runExclusive(async () => {
      const existed = this.states.delete(sessionId);
      this.sessionStartedAt.delete(sessionId);
      const store = await this.resolveRedisStore();
      if (store && typeof store.deleteSession === "function") {
        try {
          await store.deleteSession(`dst:${sessionId}`);
        } catch {
          // Ignore transient Redis errors during cleanup
        }
      }
      return existed;
    });
  }

  public get session_count(): number {
    return this.states.size;
  }
}
