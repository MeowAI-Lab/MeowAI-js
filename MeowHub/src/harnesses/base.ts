/**
 * Unified `HarnessV1` Contract, 6-Tier Permission Matrix, 8-Tool Superset Check & Cursor `doReadHistory`.
 */

import type { ManagedHardLocks } from "../config.js";
import { type HostBridgeKeyPair, SandboxBridgeAuthenticator } from "../crypto/bridge-auth.js";
import {
  CommonToolName,
  createHarnessEventFrame,
  type FrameType,
  type HarnessEventFrame,
  HarnessKind,
  UnifiedPermissionTier,
} from "../models.js";
import type { RestrictedSandboxView } from "../sandbox/base.js";

export class HarnessCapabilityError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "HarnessCapabilityError";
  }
}

export type ExecutionTopology =
  | "in_sandbox_fullstack"
  | "sandbox_as_tool"
  | "state_graph_interrupt"
  | "embedded_in_process";

export interface HarnessBoundarySpec {
  readonly execution_topology: ExecutionTopology;
  readonly is_thread_safe: boolean;
  readonly requires_per_request_instance: boolean;
  readonly force_quiet_mode: boolean;
  readonly supports_byom: boolean;
  readonly supports_hot_switch: boolean;
  readonly requires_explicit_conversation_id: boolean;
  readonly supports_interrupt_hitl: boolean;
  readonly preview_status: "ga" | "preview";
  readonly preview_constraints: readonly string[];
}

export function createHarnessBoundarySpec(
  overrides: Partial<HarnessBoundarySpec> = {},
): HarnessBoundarySpec {
  return Object.freeze({
    execution_topology: overrides.execution_topology ?? "in_sandbox_fullstack",
    is_thread_safe: overrides.is_thread_safe ?? true,
    requires_per_request_instance: overrides.requires_per_request_instance ?? false,
    force_quiet_mode: overrides.force_quiet_mode ?? false,
    supports_byom: overrides.supports_byom ?? true,
    supports_hot_switch: overrides.supports_hot_switch ?? true,
    requires_explicit_conversation_id: overrides.requires_explicit_conversation_id ?? false,
    supports_interrupt_hitl: overrides.supports_interrupt_hitl ?? false,
    preview_status: overrides.preview_status ?? "ga",
    preview_constraints: [...(overrides.preview_constraints ?? [])],
  });
}

export interface NormalizedInterruptApproval {
  readonly tool_call_id: string;
  readonly tool_name: string;
  readonly args: Record<string, unknown>;
  readonly interrupt_id: string;
  readonly reason: string;
}

export function mapInterruptToHitlRequest(
  interruptPayload: Record<string, unknown>,
  options: { fallbackCallId: string },
): NormalizedInterruptApproval {
  const toolName = String(
    interruptPayload["tool_name"] ??
      interruptPayload["action"] ??
      interruptPayload["node"] ??
      "graph_interrupt_action",
  ).trim();
  const rawArgs =
    interruptPayload["args"] ?? interruptPayload["arguments"] ?? interruptPayload["value"];
  const args: Record<string, unknown> =
    rawArgs !== null && typeof rawArgs === "object" && !Array.isArray(rawArgs)
      ? { ...(rawArgs as Record<string, unknown>) }
      : { value: rawArgs ?? null };
  const callId = String(
    interruptPayload["tool_call_id"] ?? interruptPayload["interrupt_id"] ?? options.fallbackCallId,
  );
  const interruptId = String(interruptPayload["interrupt_id"] ?? callId);
  const reason = String(interruptPayload["reason"] ?? "state_graph_interrupt");
  return {
    tool_call_id: callId,
    tool_name: toolName,
    args,
    interrupt_id: interruptId,
    reason,
  };
}

export function enforceHarnessBoundaryConstraints(
  spec: HarnessBoundarySpec,
  options: {
    conversationId?: string | null;
    customModelByom?: boolean;
    hotSwitchFromHarness?: HarnessKind | null;
    targetHarness?: HarnessKind | null;
  } = {},
): Record<string, unknown> {
  if (
    spec.requires_explicit_conversation_id &&
    !(options.conversationId && options.conversationId.trim())
  ) {
    throw new HarnessCapabilityError(
      "PREVIEW_BOUNDARY_CONVERSATION_ID_REQUIRED: this preview harness requires an explicit conversation_id (never rely on previous_response_id)",
    );
  }
  if (options.customModelByom && !spec.supports_byom) {
    throw new HarnessCapabilityError(
      "PREVIEW_BOUNDARY_BYOM_UNSUPPORTED: custom BYOM model override is forbidden for this harness",
    );
  }
  if (
    options.hotSwitchFromHarness != null &&
    options.targetHarness != null &&
    options.hotSwitchFromHarness !== options.targetHarness &&
    !spec.supports_hot_switch
  ) {
    throw new HarnessCapabilityError(
      `PREVIEW_BOUNDARY_HOT_SWITCH_FORBIDDEN: cannot hot-switch existing agent from ${options.hotSwitchFromHarness} to ${options.targetHarness}`,
    );
  }
  return {
    instantiate_per_request: !spec.is_thread_safe || spec.requires_per_request_instance,
    quiet_mode: !spec.is_thread_safe || spec.force_quiet_mode,
    execution_topology: spec.execution_topology,
    preview_status: spec.preview_status,
  };
}

/** Canonical required input keys for the 8 Vercel HarnessV1 common tools. */
export const STANDARD_TOOL_REQUIRED_FIELDS: Readonly<
  Record<CommonToolName, ReadonlySet<string>>
> = Object.freeze({
  [CommonToolName.READ]: new Set(["path"]),
  [CommonToolName.WRITE]: new Set(["path", "content"]),
  [CommonToolName.EDIT]: new Set(["path", "old_text", "new_text"]),
  [CommonToolName.BASH]: new Set(["command"]),
  [CommonToolName.GREP]: new Set(["pattern"]),
  [CommonToolName.GLOB]: new Set(["pattern"]),
  [CommonToolName.WEB_SEARCH]: new Set(["query"]),
  [CommonToolName.ASK_USER_QUESTIONS]: new Set(["question"]),
});

/** Enforce Vercel `commonTool()` compile-time/runtime SupersetCheck invariant. */
export function validateCommonToolSuperset(
  commonName: CommonToolName,
  adapterAcceptedFields: Iterable<string>,
): void {
  const accepted = new Set(adapterAcceptedFields);
  const required = STANDARD_TOOL_REQUIRED_FIELDS[commonName];
  const missing = Array.from(required)
    .filter((f) => !accepted.has(f))
    .sort();
  if (missing.length > 0) {
    throw new HarnessCapabilityError(
      `Adapter schema for ${commonName} missing standard fields: ${JSON.stringify(missing)}`,
    );
  }
}

const SCRIPTED_PERM_MAP: Record<UnifiedPermissionTier, Record<string, unknown>> = {
  [UnifiedPermissionTier.READ_ONLY_PLAN]: { permission_tier: UnifiedPermissionTier.READ_ONLY_PLAN },
  [UnifiedPermissionTier.STRICT_ASK]: { permission_tier: UnifiedPermissionTier.STRICT_ASK },
  [UnifiedPermissionTier.RISKY_CONFIRM]: { permission_tier: UnifiedPermissionTier.RISKY_CONFIRM },
  [UnifiedPermissionTier.HEADLESS_FAIL_CLOSED]: {
    permission_tier: UnifiedPermissionTier.HEADLESS_FAIL_CLOSED,
  },
  [UnifiedPermissionTier.SANDBOXED_AUTO]: { permission_tier: UnifiedPermissionTier.SANDBOXED_AUTO },
  [UnifiedPermissionTier.BREAK_GLASS_ADMIN]: {
    permission_tier: UnifiedPermissionTier.BREAK_GLASS_ADMIN,
  },
};

export const PERMISSION_MODE_CROSS_MAP: Readonly<
  Record<HarnessKind, Readonly<Record<UnifiedPermissionTier, Record<string, unknown>>>>
> = Object.freeze({
  [HarnessKind.CLAUDE_CODE]: {
    [UnifiedPermissionTier.READ_ONLY_PLAN]: { permission_mode: "plan" },
    [UnifiedPermissionTier.STRICT_ASK]: { permission_mode: "default" },
    [UnifiedPermissionTier.RISKY_CONFIRM]: { permission_mode: "acceptEdits" },
    [UnifiedPermissionTier.HEADLESS_FAIL_CLOSED]: {
      permission_mode: "dontAsk",
      hook_on_failure: "block",
    },
    [UnifiedPermissionTier.SANDBOXED_AUTO]: { permission_mode: "bypassPermissions" },
    [UnifiedPermissionTier.BREAK_GLASS_ADMIN]: {
      permission_mode: "default",
      dual_sign_required: true,
    },
  },
  [HarnessKind.CODEX]: {
    [UnifiedPermissionTier.READ_ONLY_PLAN]: {
      ask_for_approval: "untrusted",
      sandbox_policy: "read-only",
    },
    [UnifiedPermissionTier.STRICT_ASK]: {
      ask_for_approval: "untrusted",
      sandbox_policy: "workspace-write",
    },
    [UnifiedPermissionTier.RISKY_CONFIRM]: {
      ask_for_approval: "on-request",
      sandbox_policy: "workspace-write",
    },
    [UnifiedPermissionTier.HEADLESS_FAIL_CLOSED]: {
      ask_for_approval: "on-request",
      reject_without_approver: true,
    },
    [UnifiedPermissionTier.SANDBOXED_AUTO]: {
      ask_for_approval: "never",
      sandbox_policy: "workspace-write",
    },
    [UnifiedPermissionTier.BREAK_GLASS_ADMIN]: {
      ask_for_approval: "untrusted",
      dual_sign_required: true,
    },
  },
  [HarnessKind.GEMINI_CLI]: {
    [UnifiedPermissionTier.READ_ONLY_PLAN]: { approval_mode: "plan" },
    [UnifiedPermissionTier.STRICT_ASK]: { approval_mode: "default" },
    [UnifiedPermissionTier.RISKY_CONFIRM]: { approval_mode: "autoEdit", toml_policy_tier: 5 },
    [UnifiedPermissionTier.HEADLESS_FAIL_CLOSED]: {
      approval_mode: "default",
      headless_deny_ask: true,
    },
    [UnifiedPermissionTier.SANDBOXED_AUTO]: { approval_mode: "yolo" },
    [UnifiedPermissionTier.BREAK_GLASS_ADMIN]: {
      approval_mode: "default",
      dual_sign_required: true,
    },
  },
  [HarnessKind.ACP_OPENHANDS]: {
    [UnifiedPermissionTier.READ_ONLY_PLAN]: {
      confirmation_policy: "AlwaysConfirm",
      read_only: true,
    },
    [UnifiedPermissionTier.STRICT_ASK]: { confirmation_policy: "AlwaysConfirm" },
    [UnifiedPermissionTier.RISKY_CONFIRM]: {
      confirmation_policy: "ConfirmRisky",
      threshold: "HIGH",
    },
    [UnifiedPermissionTier.HEADLESS_FAIL_CLOSED]: {
      confirmation_policy: "ConfirmRisky",
      fail_without_client: true,
    },
    [UnifiedPermissionTier.SANDBOXED_AUTO]: { confirmation_policy: "NeverConfirm" },
    [UnifiedPermissionTier.BREAK_GLASS_ADMIN]: {
      confirmation_policy: "AlwaysConfirm",
      dual_sign_required: true,
    },
  },
  [HarnessKind.MEOW_HARNESS]: {
    [UnifiedPermissionTier.READ_ONLY_PLAN]: { mode: "plan" },
    [UnifiedPermissionTier.STRICT_ASK]: { mode: "default" },
    [UnifiedPermissionTier.RISKY_CONFIRM]: { mode: "acceptEdits" },
    [UnifiedPermissionTier.HEADLESS_FAIL_CLOSED]: { mode: "dontAsk" },
    [UnifiedPermissionTier.SANDBOXED_AUTO]: { mode: "bypassPermissions" },
    [UnifiedPermissionTier.BREAK_GLASS_ADMIN]: { mode: "default", dual_sign_required: true },
  },
  [HarnessKind.MEOW_FLOW]: {
    [UnifiedPermissionTier.READ_ONLY_PLAN]: { write_nodes_enabled: false },
    [UnifiedPermissionTier.STRICT_ASK]: { hitl_all_writes: true },
    [UnifiedPermissionTier.RISKY_CONFIRM]: { hitl_high_risk: true },
    [UnifiedPermissionTier.HEADLESS_FAIL_CLOSED]: { hitl_fail_closed: true },
    [UnifiedPermissionTier.SANDBOXED_AUTO]: { hitl_all_writes: false },
    [UnifiedPermissionTier.BREAK_GLASS_ADMIN]: { hitl_dual_sign: true },
  },
  [HarnessKind.SCRIPTED]: SCRIPTED_PERM_MAP,
});

/** Translate unified permission tier while strictly enforcing Managed Hard Locks. */
export function resolveNativePermissionConfig(input: {
  harness_kind: HarnessKind;
  requested_tier: UnifiedPermissionTier;
  managed_locks: ManagedHardLocks;
}): Record<string, unknown> {
  if (
    input.requested_tier === UnifiedPermissionTier.SANDBOXED_AUTO &&
    input.managed_locks.disable_bypass_permissions_mode
  ) {
    throw new HarnessCapabilityError(
      "MANAGED_HARD_LOCK: disable_bypass_permissions_mode=true forbids SANDBOXED_AUTO / bypassPermissions",
    );
  }
  if (
    input.managed_locks.disable_auto_mode &&
    (input.requested_tier === UnifiedPermissionTier.SANDBOXED_AUTO ||
      input.requested_tier === UnifiedPermissionTier.RISKY_CONFIRM)
  ) {
    throw new HarnessCapabilityError(
      "MANAGED_HARD_LOCK: disable_auto_mode=true forbids automatic approval modes",
    );
  }
  return { ...PERMISSION_MODE_CROSS_MAP[input.harness_kind][input.requested_tier] };
}

export class HarnessSessionHandle {
  public readonly session_id: string;
  public readonly harness_kind: HarnessKind;
  public readonly permission_tier: UnifiedPermissionTier;
  public readonly native_permission_config: Record<string, unknown>;
  public readonly restricted_sandbox: RestrictedSandboxView;
  public bridge_authenticated = false;
  public bridge_hello_received = false;
  public suspended_at_seq: number | null = null;
  public readonly history: HarnessEventFrame[] = [];
  public active_model: string;
  public readonly extra_meta: Record<string, unknown>;
  private _seq = 0;

  public constructor(input: {
    session_id: string;
    harness_kind: HarnessKind;
    permission_tier: UnifiedPermissionTier;
    native_permission_config: Record<string, unknown>;
    restricted_sandbox: RestrictedSandboxView;
    active_model?: string;
    extra_meta?: Record<string, unknown>;
  }) {
    this.session_id = input.session_id;
    this.harness_kind = input.harness_kind;
    this.permission_tier = input.permission_tier;
    this.native_permission_config = { ...input.native_permission_config };
    this.restricted_sandbox = input.restricted_sandbox;
    this.active_model = input.active_model ?? "";
    this.extra_meta = { ...(input.extra_meta ?? {}) };
  }

  public get seq(): number {
    return this._seq;
  }

  public emit(
    frameType: FrameType,
    payload: Record<string, unknown>,
    options: { attempt?: number } = {},
  ): HarnessEventFrame {
    this._seq += 1;
    const frame = createHarnessEventFrame({
      seq: this._seq,
      session_id: this.session_id,
      frame_type: frameType,
      attempt: options.attempt ?? 1,
      payload,
    });
    this.history.push(frame);
    return frame;
  }

  /** Cursor-based lossless history read (fills Vercel's 0/11 adapter gap!). */
  public doReadHistory(options: { since_seq?: number } = {}): HarnessEventFrame[] {
    const sinceSeq = options.since_seq ?? 0;
    return this.history.filter((ev) => ev.seq > sinceSeq);
  }

  /** Freeze turn at exact monotonic seq cursor for 750s Serverless slicing. */
  public doSuspendTurn(): number {
    const frame = this.emit("sync", {
      from_seq: this._seq,
      through_seq: this._seq + 1,
      suspended: true,
    });
    this.suspended_at_seq = frame.seq;
    return frame.seq;
  }

  /** Losslessly resume after suspended cursor without re-sending prompt. */
  public doContinueTurn(): HarnessEventFrame[] {
    const cursor = this.suspended_at_seq ?? 0;
    this.suspended_at_seq = null;
    return this.doReadHistory({ since_seq: cursor });
  }
}

export interface HarnessStartOptions {
  session_id: string;
  permission_tier: UnifiedPermissionTier;
  managed_locks: ManagedHardLocks;
  restricted_sandbox: RestrictedSandboxView;
  host_keypair: HostBridgeKeyPair;
  model_id: string;
  trusted_rules_prompt: string;
}

/**
 * Abstract HarnessV1 adapter with mandatory Ed25519 bridge handshake.
 */
export abstract class BaseHarnessV1Adapter {
  public readonly specification_version = "harness-v1";
  public abstract readonly harness_kind: HarnessKind;
  public supports_builtin_approvals = true;
  public supports_manual_compaction = true;
  public supports_lossless_suspend = true;
  public readonly boundary_spec: HarnessBoundarySpec = createHarnessBoundarySpec();
  public abstract readonly builtin_tool_map: Partial<Record<CommonToolName, string>>;

  public resolveRequestAdapter(): BaseHarnessV1Adapter {
    if (!this.boundary_spec.is_thread_safe || this.boundary_spec.requires_per_request_instance) {
      const Ctor = this.constructor as new () => BaseHarnessV1Adapter;
      return new Ctor();
    }
    return this;
  }

  /** Execute Ed25519 challenge-response before any `start`/`resume` command crosses bridge. */
  public handshakeEd25519Bridge(input: {
    host_keypair: HostBridgeKeyPair;
    handle: HarnessSessionHandle;
  }): void {
    const sandboxAuth = new SandboxBridgeAuthenticator({
      session_id: input.handle.session_id,
      public_key_b64url: input.host_keypair.public_key_b64url,
    });
    const nonce = sandboxAuth.issueChallenge();
    const sig = input.host_keypair.signBridgeChallenge(nonce);
    if (!sandboxAuth.verifyHostResponse(sig)) {
      throw new HarnessCapabilityError("BRIDGE_ED25519_HANDSHAKE_FAILED");
    }
    input.handle.bridge_authenticated = true;
    input.handle.bridge_hello_received = true;
    input.handle.emit("sync", {
      event: "bridge-hello",
      specification_version: this.specification_version,
      harness_kind: this.harness_kind,
      auth_scheme: "ed25519-challenge-response",
    });
  }

  public abstract doStart(options: HarnessStartOptions): Promise<HarnessSessionHandle>;

  public abstract doPromptTurn(
    handle: HarnessSessionHandle,
    options: { prompt: string },
  ): Promise<HarnessEventFrame[]>;

  public async doCompact(
    handle: HarnessSessionHandle,
    options: { custom_instructions?: string } = {},
  ): Promise<HarnessEventFrame> {
    if (!this.supports_manual_compaction) {
      throw new HarnessCapabilityError(
        `${this.harness_kind} does not support manual compaction`,
      );
    }
    const custom = options.custom_instructions ?? "";
    return handle.emit("compaction", {
      trigger: "manual",
      summary: `Compacted ${handle.history.length} events (${custom || "default"})`,
      tokens_before: Math.max(1000, handle.history.length * 240),
      tokens_after: Math.max(300, handle.history.length * 70),
    });
  }
}
