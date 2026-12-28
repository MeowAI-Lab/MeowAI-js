/**
 * Canonical typed contracts for HarnessV1, Sandboxes, Egress Proxy, OPA, FIDES, HITL, SCIM & FinOps.
 */

export function utcNowIso(): string {
  return new Date().toISOString();
}

export enum HarnessKind {
  CLAUDE_CODE = "claude-code",
  CODEX = "codex",
  GEMINI_CLI = "gemini-cli",
  ACP_OPENHANDS = "acp-openhands",
  MEOW_HARNESS = "meowharness",
  MEOW_FLOW = "meowflow",
  SCRIPTED = "scripted",
}

/** 6-tier unified permission vocabulary mapped across all heterogeneous harnesses. */
export enum UnifiedPermissionTier {
  READ_ONLY_PLAN = "READ_ONLY_PLAN",
  STRICT_ASK = "STRICT_ASK",
  RISKY_CONFIRM = "RISKY_CONFIRM",
  HEADLESS_FAIL_CLOSED = "HEADLESS_FAIL_CLOSED",
  SANDBOXED_AUTO = "SANDBOXED_AUTO",
  BREAK_GLASS_ADMIN = "BREAK_GLASS_ADMIN",
}

/** Vercel HarnessV1 8 canonical builtin tool names. */
export enum CommonToolName {
  READ = "read",
  WRITE = "write",
  EDIT = "edit",
  BASH = "bash",
  GREP = "grep",
  GLOB = "glob",
  WEB_SEARCH = "webSearch",
  ASK_USER_QUESTIONS = "askUserQuestions",
}

export enum SandboxBackendKind {
  LOCAL_ISOLATED = "local_isolated",
  OS_NATIVE = "os_native",
  DOCKER = "docker",
  K8S_POD_POOL = "k8s_pod_pool",
  E2B = "e2b",
  DAYTONA = "daytona",
  MODAL = "modal",
}

/** FIDES Information-Flow Integrity Lattice. */
export enum IntegrityLabel {
  TRUSTED = "TRUSTED",
  UNTRUSTED = "UNTRUSTED",
}

/** FIDES Information-Flow Confidentiality Lattice. */
export enum ConfidentialityLabel {
  PUBLIC = "PUBLIC",
  INTERNAL = "INTERNAL",
  CONFIDENTIAL = "CONFIDENTIAL",
  SECRET = "SECRET",
}

export interface FidesLabel {
  integrity: IntegrityLabel;
  confidentiality: ConfidentialityLabel;
  source: string;
}

export function createFidesLabel(overrides: Partial<FidesLabel> = {}): FidesLabel {
  return {
    integrity: overrides.integrity ?? IntegrityLabel.TRUSTED,
    confidentiality: overrides.confidentiality ?? ConfidentialityLabel.PUBLIC,
    source: overrides.source ?? "system",
  };
}

/** Microsoft AG-UI server-authoritative 8-state approval FSM. */
export enum ApprovalStatus {
  PENDING = "PENDING",
  CLAIMED = "CLAIMED",
  EXECUTING = "EXECUTING",
  SETTLED = "SETTLED",
  REJECTED = "REJECTED",
  CANCELLED = "CANCELLED",
  EXPIRED = "EXPIRED",
  INDETERMINATE = "INDETERMINATE",
}

export enum KillSwitchLevel {
  NORMAL = "normal",
  DEGRADED_READ_ONLY = "degraded_read_only",
  SHED_WRITES_AND_NEW_SANDBOX = "shed_writes_and_new_sandbox",
  GLOBAL_KILL = "global_kill",
}

/** 7-dimensional enterprise FinOps Chargeback/Showback attribution tags (+ Stage 5 app/workspace). */
export interface BillingAttribution {
  org_id: string;
  workspace_id: string;
  cost_center: string;
  team_id: string;
  app_id: string;
  project_id: string;
  principal_id: string;
  user_id: string;
  harness_id: string;
  model_id: string;
}

export function createBillingAttribution(
  overrides: Partial<BillingAttribution> = {},
): BillingAttribution {
  const principalId = overrides.principal_id ?? overrides.user_id ?? "usr_lin";
  return {
    org_id: overrides.org_id ?? "org-default",
    workspace_id: overrides.workspace_id ?? "ws-default",
    cost_center: overrides.cost_center ?? "CC-RD-01",
    team_id: overrides.team_id ?? "platform-team",
    app_id: overrides.app_id ?? "default-app",
    project_id: overrides.project_id ?? "default-project",
    principal_id: principalId,
    user_id: overrides.user_id ?? principalId,
    harness_id: overrides.harness_id ?? HarnessKind.CLAUDE_CODE,
    model_id: overrides.model_id ?? "claude-sonnet-4-6",
  };
}

export type FrameType =
  | "sync"
  | "durable"
  | "transient"
  | "item_started"
  | "delta"
  | "tool_call"
  | "tool_approval_request"
  | "file_change"
  | "compaction"
  | "item_aborted"
  | "error";

/** OpenHands 7-frame + Vercel HarnessV1 + AG-UI 1.0 unified wire frame. */
export interface HarnessEventFrame {
  readonly seq: number;
  readonly session_id: string;
  readonly frame_type: FrameType;
  readonly attempt: number;
  readonly timestamp: string;
  readonly payload: Record<string, unknown>;
}

export function createHarnessEventFrame(input: {
  seq: number;
  session_id: string;
  frame_type: FrameType;
  attempt?: number;
  timestamp?: string;
  payload?: Record<string, unknown>;
}): HarnessEventFrame {
  return {
    seq: input.seq,
    session_id: input.session_id,
    frame_type: input.frame_type,
    attempt: input.attempt ?? 1,
    timestamp: input.timestamp ?? utcNowIso(),
    payload: { ...(input.payload ?? {}) },
  };
}

export type HubSessionStatus =
  | "starting"
  | "active"
  | "suspended"
  | "awaiting_approval"
  | "closed"
  | "killed";

export interface SessionSummary {
  session_id: string;
  harness_kind: HarnessKind;
  sandbox_backend: SandboxBackendKind;
  requested_sandbox_backend?: SandboxBackendKind;
  sandbox_id: string;
  token_in_sandbox: boolean;
  permission_tier: UnifiedPermissionTier;
  attribution: BillingAttribution;
  status: HubSessionStatus;
  last_seq: number;
  suspended_cursor_seq: number | null;
  created_at: string;
  spent_usd_fraction: string;
}

/** Zero-trust human or ServiceAccount (`sa:`) principal with atomic SCIM tombstone. */
export interface PrincipalRecord {
  principal_id: string;
  org_id: string;
  team_id: string;
  kind: "human" | "service_account";
  capabilities: string[];
  allowed_harnesses: HarnessKind[];
  disabled: boolean;
  password_version: number;
  human_sponsor: string | null;
  updated_at: string;
}

export function createPrincipalRecord(
  input: Pick<PrincipalRecord, "principal_id" | "org_id" | "team_id"> &
    Partial<Omit<PrincipalRecord, "principal_id" | "org_id" | "team_id">>,
): PrincipalRecord {
  return {
    principal_id: input.principal_id,
    org_id: input.org_id,
    team_id: input.team_id,
    kind: input.kind ?? "human",
    capabilities: [...(input.capabilities ?? [])],
    allowed_harnesses: [...(input.allowed_harnesses ?? Object.values(HarnessKind))],
    disabled: input.disabled ?? false,
    password_version: input.password_version ?? 1,
    human_sponsor: input.human_sponsor ?? null,
    updated_at: input.updated_at ?? utcNowIso(),
  };
}

/** Crash-safe side-effect ledger (`started` -> `unknown_after_crash`). */
export interface ToolEffectRecord {
  tool_call_id: string;
  session_id: string;
  tool_name: string;
  idempotency_key: string;
  state: "started" | "completed" | "failed" | "unknown_after_crash";
  recorded_at: string;
}
