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

export class ExternalDstStore {
  public readonly rotation_seconds: number;
  private readonly states = new Map<string, DialogStateTracker>();
  private readonly sessionStartedAt = new Map<string, number>();
  private readonly mutex = new AsyncMutex();

  public constructor(options: { rotationMinutes?: number } = {}) {
    this.rotation_seconds = Math.max(60, (options.rotationMinutes ?? 30) * 60);
  }

  public async getOrCreate(
    sessionId: string,
    options: { tenantId?: string; initialRevision?: number } = {},
  ): Promise<DialogStateTracker> {
    return await this.mutex.runExclusive(() => {
      let existing = this.states.get(sessionId);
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
      }
      return structuredClone(existing);
    });
  }

  public async persistRevisionBump(sessionId: string): Promise<number> {
    return await this.mutex.runExclusive(() => {
      let state = this.states.get(sessionId);
      if (!state) {
        state = createDialogStateTracker({ session_id: sessionId });
        this.states.set(sessionId, state);
        this.sessionStartedAt.set(sessionId, performance.now() / 1000);
      }
      state.revision += 1;
      state.updated_at = utcNowIso();
      return state.revision;
    });
  }

  public async currentRevision(sessionId: string): Promise<number> {
    return await this.mutex.runExclusive(() => this.states.get(sessionId)?.revision ?? 0);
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
    return await this.mutex.runExclusive(() => {
      let state = this.states.get(sessionId);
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
      return structuredClone(state);
    });
  }

  public async maybeRotateSessionOnTurnGap(
    sessionId: string,
    options: { elapsedOverrideS?: number | null } = {},
  ): Promise<RotationDecision> {
    return await this.mutex.runExclusive(() => {
      const state = this.states.get(sessionId);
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
    return await this.mutex.runExclusive(() => {
      const existed = this.states.delete(sessionId);
      this.sessionStartedAt.delete(sessionId);
      return existed;
    });
  }

  public get session_count(): number {
    return this.states.size;
  }
}
