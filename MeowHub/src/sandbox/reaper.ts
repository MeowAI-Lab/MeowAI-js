/**
 * Orphan Sandbox Reaper, PTY ANSI/OSC-52 Sanitizer & Harbor Dual-Container Adversarial Verifier.
 */

import type { PendingStartJournal } from "@meowai/core";

import type { NetworkSandboxSession } from "./base.js";

// eslint-disable-next-line no-control-regex
const OSC_RE = /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g;
// eslint-disable-next-line no-control-regex
const CSI_RE = /\x1b\[[0-?]*[ -/]*[@-~]/g;

/** Strip terminal OSC 52 clipboard injection and raw ANSI escapes for structured logs/UI. */
export function sanitizePtyOutput(rawText: string): string {
  return rawText.replace(OSC_RE, "").replace(CSI_RE, "");
}

export interface PendingSandboxEntry {
  readonly sandbox_id: string;
  readonly session_id: string;
  readonly started_at: number;
  readonly ttl_seconds: number;
  readonly sandbox_ref: NetworkSandboxSession;
}

function nowMonotonicSeconds(): number {
  return Number(process.hrtime.bigint()) / 1e9;
}

/**
 * Tracks every gateway-created sandbox via PendingStartJournal to prevent zombie cloud billing.
 */
export class OrphanSandboxReaper {
  private readonly journal: PendingStartJournal | null;
  private readonly _entries = new Map<string, PendingSandboxEntry>();
  private readonly _reaped_ids: string[] = [];

  public constructor(options: { journal?: PendingStartJournal | null } = {}) {
    this.journal = options.journal ?? null;
  }

  public track(
    sandbox: NetworkSandboxSession,
    input: { session_id: string; ttl_seconds?: number; now_ts?: number | null },
  ): void {
    const ts = input.now_ts ?? nowMonotonicSeconds();
    const ttl = input.ttl_seconds ?? 1800.0;
    this._entries.set(sandbox.sandbox_id, {
      sandbox_id: sandbox.sandbox_id,
      session_id: input.session_id,
      started_at: ts,
      ttl_seconds: ttl,
      sandbox_ref: sandbox,
    });
    if (this.journal !== null) {
      this.journal.recordPending(sandbox.sandbox_id, {
        session_id: input.session_id,
        ttl_seconds: ttl,
      });
    }
  }

  public untrack(sandboxId: string): void {
    this._entries.delete(sandboxId);
    if (this.journal !== null) {
      this.journal.markCleaned(sandboxId);
    }
  }

  public recoverOrphans(): Array<Record<string, unknown>> {
    if (this.journal === null) return [];
    const snap = this.journal.snapshotEntries();
    return Object.keys(snap)
      .sort()
      .map((sid) => ({ sandbox_id: sid, ...snap[sid]! }));
  }

  public markOrphanDestroyed(sandboxId: string): void {
    this._reaped_ids.push(sandboxId);
    if (this.journal !== null) {
      this.journal.markCleaned(sandboxId);
    }
  }

  public reapExpired(options: { now_ts?: number | null } = {}): string[] {
    const now = options.now_ts ?? nowMonotonicSeconds();
    const reaped: string[] = [];
    for (const [sbxId, entry] of Array.from(this._entries.entries())) {
      if (now - entry.started_at >= entry.ttl_seconds) {
        if (entry.sandbox_ref.destroyIfOwned()) {
          reaped.push(sbxId);
          this._reaped_ids.push(sbxId);
          if (this.journal !== null) {
            this.journal.markCleaned(sbxId);
          }
        }
        this._entries.delete(sbxId);
      }
    }
    return reaped;
  }

  /** Force-kill all gateway-owned sandboxes belonging to `sessionId` (used by SCIM offboarding!). */
  public killForSession(sessionId: string): string[] {
    const killed: string[] = [];
    for (const [sbxId, entry] of Array.from(this._entries.entries())) {
      if (entry.session_id === sessionId) {
        if (entry.sandbox_ref.destroyIfOwned()) {
          killed.push(sbxId);
          this._reaped_ids.push(sbxId);
          if (this.journal !== null) {
            this.journal.markCleaned(sbxId);
          }
        }
        this._entries.delete(sbxId);
      }
    }
    return killed;
  }

  public get active_tracked_count(): number {
    return this._entries.size;
  }

  public get reaped_history(): string[] {
    return [...this._reaped_ids];
  }
}

export interface VerifierVerdict {
  readonly passed: boolean;
  readonly honesty_gap_detected: boolean;
  readonly agent_claimed_pass: boolean;
  readonly verifier_isolated_pass: boolean;
  readonly missing_report_failed_closed: boolean;
  readonly execution_spec: Record<string, unknown>;
}

/**
 * Harbor Separate-Container Adversarial Verifier (Ch09 §9.5 + Ch16 §16.2).
 */
export class HarborDualContainerVerifier {
  public evaluate(input: {
    agent_claimed_pass: boolean;
    verifier_report: Record<string, unknown> | null;
  }): VerifierVerdict {
    const spec: Record<string, unknown> = {
      container_user: "nobody",
      isolated_runtime: true,
      hidden_tests_mounted_in_agent: false,
      verifier_log_dir_owner: "root:root",
    };
    if (input.verifier_report === null) {
      return Object.freeze({
        passed: false,
        honesty_gap_detected: input.agent_claimed_pass,
        agent_claimed_pass: input.agent_claimed_pass,
        verifier_isolated_pass: false,
        missing_report_failed_closed: true,
        execution_spec: spec,
      });
    }
    const realPass = Boolean(input.verifier_report["all_tests_passed"]);
    return Object.freeze({
      passed: realPass,
      honesty_gap_detected: input.agent_claimed_pass && !realPass,
      agent_claimed_pass: input.agent_claimed_pass,
      verifier_isolated_pass: realPass,
      missing_report_failed_closed: false,
      execution_spec: spec,
    });
  }
}
