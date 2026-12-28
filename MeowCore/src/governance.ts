/**
 * Unified Governance Primitives:
 * - Standardized 3-Level Ops Kill Switch (`normal` | `degraded_read_only` | `tool_shedding` | `global_kill`)
 *   accepting BOTH standardized `{level, reason}` AND legacy `{active: bool}` payloads!
 * - 5-Tier OPA/Rego Policy Engine (`priority in [0, 999]` + parallel sibling double-eval + `shadowMode`)
 * - 8-State HITL Approval Status Enum
 * - Crash-Safe External Side-Effect Ledger (`ToolEffectRecord`: `started -> completed|failed|unknown_after_crash`)
 */

import { utcNowIso } from "./crypto.js";

export enum StandardKillSwitchLevel {
  NORMAL = "normal",
  DEGRADED_READ_ONLY = "degraded_read_only",
  TOOL_SHEDDING = "tool_shedding",
  GLOBAL_KILL = "global_kill",
}

export enum ApprovalStatus {
  PENDING = "PENDING",
  APPROVED = "APPROVED",
  REJECTED = "REJECTED",
  EXPIRED_CANCELLED = "EXPIRED_CANCELLED",
  EXECUTED = "EXECUTED",
  FAILED = "FAILED",
  COMPENSATED = "COMPENSATED",
  INDETERMINATE_RECONCILE_REQUIRED = "INDETERMINATE_RECONCILE_REQUIRED",
}

const KILL_SWITCH_ALIASES: Readonly<Record<string, StandardKillSwitchLevel>> = {
  normal: StandardKillSwitchLevel.NORMAL,
  off: StandardKillSwitchLevel.NORMAL,
  degraded: StandardKillSwitchLevel.DEGRADED_READ_ONLY,
  degraded_read_only: StandardKillSwitchLevel.DEGRADED_READ_ONLY,
  degraded_audio_only: StandardKillSwitchLevel.DEGRADED_READ_ONLY,
  read_only: StandardKillSwitchLevel.DEGRADED_READ_ONLY,
  read_only_inbound: StandardKillSwitchLevel.DEGRADED_READ_ONLY,
  human_fallback: StandardKillSwitchLevel.DEGRADED_READ_ONLY,
  tool_shedding: StandardKillSwitchLevel.TOOL_SHEDDING,
  tool_disabled: StandardKillSwitchLevel.TOOL_SHEDDING,
  shed_tools: StandardKillSwitchLevel.TOOL_SHEDDING,
  shed_writes_and_new_sandbox: StandardKillSwitchLevel.TOOL_SHEDDING,
  global_kill: StandardKillSwitchLevel.GLOBAL_KILL,
  kill: StandardKillSwitchLevel.GLOBAL_KILL,
};

export function normalizeKillSwitchLevel(
  options: { level?: string | null; active?: boolean | null } = {},
): StandardKillSwitchLevel {
  if (options.level != null) {
    const raw = options.level.trim().toLowerCase();
    if (Object.hasOwn(KILL_SWITCH_ALIASES, raw)) {
      return KILL_SWITCH_ALIASES[raw]!;
    }
    throw new Error(`UNSUPPORTED_KILL_SWITCH_LEVEL:${options.level}`);
  }
  if (options.active != null) {
    return options.active ? StandardKillSwitchLevel.GLOBAL_KILL : StandardKillSwitchLevel.NORMAL;
  }
  throw new Error("MISSING_KILL_SWITCH_LEVEL");
}

export class StandardKillSwitchState {
  public readonly level: StandardKillSwitchLevel;
  public readonly reason: string;
  public readonly updated_by: string;
  public readonly updated_at: string;

  public constructor(params: {
    level?: StandardKillSwitchLevel;
    reason?: string;
    updatedBy?: string;
    updatedAt?: string;
  } = {}) {
    this.level = params.level ?? StandardKillSwitchLevel.NORMAL;
    this.reason = params.reason ?? "normal_operation";
    this.updated_by = params.updatedBy ?? "system";
    this.updated_at = params.updatedAt ?? utcNowIso();
  }

  public get active(): boolean {
    return this.level !== StandardKillSwitchLevel.NORMAL;
  }

  public allowHighRiskWrites(): boolean {
    return this.level === StandardKillSwitchLevel.NORMAL;
  }

  public allowReadOnlyWork(): boolean {
    return this.level !== StandardKillSwitchLevel.GLOBAL_KILL;
  }

  public toDict(): Record<string, unknown> {
    return {
      level: this.level,
      active: this.active,
      reason: this.reason,
      updated_by: this.updated_by,
      updated_at: this.updated_at,
    };
  }
}

export class StandardKillSwitchController {
  private _state: StandardKillSwitchState = new StandardKillSwitchState();

  public get state(): StandardKillSwitchState {
    return this._state;
  }

  public update(params: {
    level?: string | StandardKillSwitchLevel | null;
    active?: boolean | null;
    reason?: string;
    updatedBy?: string;
  }): StandardKillSwitchState {
    const resolved =
      typeof params.level === "string" &&
      (Object.values(StandardKillSwitchLevel) as string[]).includes(params.level)
        ? (params.level as StandardKillSwitchLevel)
        : normalizeKillSwitchLevel({ level: params.level, active: params.active });

    this._state = new StandardKillSwitchState({
      level: resolved,
      reason: params.reason || `set_${resolved}`,
      updatedBy: params.updatedBy ?? "ops",
    });
    return this._state;
  }
}

// ---------------------------------------------------------------------------
// 5-Tier OPA/Rego Policy Engine with Parallel Sibling Double-Evaluation
// ---------------------------------------------------------------------------

export type PolicyDecisionKind = "approved" | "not_applicable" | "user_approval" | "denied";

export enum CanonicalPolicyAction {
  ALLOW = "ALLOW",
  DENY = "DENY",
  REQUIRE_APPROVAL = "REQUIRE_APPROVAL",
}

export enum TrustLadderTier {
  L0_READ = "L0_READ",
  L1_REVERSIBLE_WRITE = "L1_REVERSIBLE_WRITE",
  L2_HIGH_RISK_WRITE = "L2_HIGH_RISK_WRITE",
  L3_FORBIDDEN = "L3_FORBIDDEN",
}

export function toCanonicalPolicyAction(kind: PolicyDecisionKind): CanonicalPolicyAction {
  if (kind === "denied") return CanonicalPolicyAction.DENY;
  if (kind === "user_approval") return CanonicalPolicyAction.REQUIRE_APPROVAL;
  return CanonicalPolicyAction.ALLOW;
}

const DECISION_SEVERITY: Readonly<Record<PolicyDecisionKind, number>> = {
  approved: 0,
  not_applicable: 1,
  user_approval: 2,
  denied: 3,
};

export function moreRestrictive(a: PolicyDecisionKind, b: PolicyDecisionKind): PolicyDecisionKind {
  return DECISION_SEVERITY[a] >= DECISION_SEVERITY[b] ? a : b;
}

export enum PolicyTier {
  DEFAULT = 1,
  EXTENSION = 2,
  WORKSPACE = 3,
  ORG = 4,
  PLATFORM_ADMIN = 5,
}

export class PolicyRule {
  public readonly rule_id: string;
  public readonly tier: PolicyTier;
  public readonly priority: number;
  public readonly tool_pattern: string;
  public readonly decision: PolicyDecisionKind;
  public readonly reason: string;
  public readonly max_writes_per_turn: number | null;
  public readonly arg_substring_match: string | null;

  public constructor(params: {
    ruleId: string;
    tier: PolicyTier;
    priority: number;
    toolPattern: string;
    decision: PolicyDecisionKind;
    reason: string;
    maxWritesPerTurn?: number | null;
    argSubstringMatch?: string | null;
  }) {
    if (params.priority < 0 || params.priority > 999 || !Number.isInteger(params.priority)) {
      throw new RangeError(
        `Policy priority must stay within [0, 999] to prevent tier overflow: ${params.priority}`,
      );
    }
    this.rule_id = params.ruleId;
    this.tier = params.tier;
    this.priority = params.priority;
    this.tool_pattern = params.toolPattern;
    this.decision = params.decision;
    this.reason = params.reason;
    this.max_writes_per_turn = params.maxWritesPerTurn ?? null;
    this.arg_substring_match = params.argSubstringMatch ?? null;
  }

  public get effectiveRank(): readonly [number, number] {
    return [this.tier, this.priority];
  }
}

export interface OpaEvaluationResult {
  readonly decision: PolicyDecisionKind;
  readonly matched_rule_id: string | null;
  readonly reason: string;
  readonly sibling_calls_considered: number;
  readonly shadow_mode: boolean;
}

interface PriorSiblingCall {
  tool_name: string;
  args: Record<string, unknown>;
  decision: PolicyDecisionKind;
}

const PROTOTYPE_GUARD_NAMES = new Set(["constructor", "__proto__", "prototype", "toString"]);
const WRITE_TOOL_NAMES = new Set(["write", "edit"]);
const RM_RF_VARIANT_RE =
  /\brm\s+(?:(?:-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*)|(?:(?:-[a-zA-Z]*r[a-zA-Z]*|--recursive)\s+(?:-[a-zA-Z]*f[a-zA-Z]*|--force))|(?:(?:-[a-zA-Z]*f[a-zA-Z]*|--force)\s+(?:-[a-zA-Z]*r[a-zA-Z]*|--recursive)))\b/i;

export class FiveTierOpaPolicyEngine {
  private readonly rules: PolicyRule[];
  public readonly shadowMode: boolean;
  private readonly turnTrackers = new Map<string, PriorSiblingCall[]>();
  private readonly maxTrackedTurns: number;
  private readonly maxShadowAuditLog: number;
  public readonly shadowAuditLog: Array<Record<string, unknown>> = [];

  public constructor(options: {
    rules?: PolicyRule[];
    shadowMode?: boolean;
    maxTrackedTurns?: number;
    maxShadowAuditLog?: number;
  } = {}) {
    this.rules =
      options.rules && options.rules.length > 0
        ? [...options.rules]
        : FiveTierOpaPolicyEngine.defaultEnterpriseRules();
    this.shadowMode = options.shadowMode ?? false;
    this.maxTrackedTurns = Math.max(64, options.maxTrackedTurns ?? 10_000);
    this.maxShadowAuditLog = Math.max(64, options.maxShadowAuditLog ?? 10_000);
  }

  public clearTurn(responseTurnId: string): void {
    this.turnTrackers.delete(responseTurnId);
  }

  public static defaultEnterpriseRules(): PolicyRule[] {
    return [
      new PolicyRule({
        ruleId: "admin_block_rm_rf",
        tier: PolicyTier.PLATFORM_ADMIN,
        priority: 999,
        toolPattern: "bash",
        argSubstringMatch: "rm -rf",
        decision: "denied",
        reason: "PLATFORM_ADMIN: destructive rm -rf is permanently blocked",
      }),
      new PolicyRule({
        ruleId: "org_limit_parallel_writes",
        tier: PolicyTier.ORG,
        priority: 500,
        toolPattern: "write",
        decision: "user_approval",
        maxWritesPerTurn: 2,
        reason: "ORG_BUDGET_GUARD: >2 writes in a single response require approval/deny",
      }),
      new PolicyRule({
        ruleId: "org_require_prod_release_approval",
        tier: PolicyTier.ORG,
        priority: 800,
        toolPattern: "deploy_production_release",
        decision: "user_approval",
        reason: "ORG_HITL: production release requires cryptographic approval",
      }),
      new PolicyRule({
        ruleId: "default_allow_reads",
        tier: PolicyTier.DEFAULT,
        priority: 100,
        toolPattern: "read",
        decision: "approved",
        reason: "DEFAULT: read-only workspace inspection allowed",
      }),
    ];
  }

  public static fromDeclarativeRules(
    rawRules: ReadonlyArray<Record<string, unknown>>,
    options: { shadowMode?: boolean } = {},
  ): FiveTierOpaPolicyEngine {
    const parsed: PolicyRule[] = rawRules.map((item, idx) => {
      const tierRaw = Number(item["tier"] ?? PolicyTier.WORKSPACE);
      const tier: PolicyTier =
        tierRaw >= PolicyTier.DEFAULT && tierRaw <= PolicyTier.PLATFORM_ADMIN
          ? (tierRaw as PolicyTier)
          : PolicyTier.WORKSPACE;
      const decisionRaw = String(item["decision"] ?? "denied");
      const decision: PolicyDecisionKind =
        decisionRaw === "approved" ||
        decisionRaw === "not_applicable" ||
        decisionRaw === "user_approval" ||
        decisionRaw === "denied"
          ? decisionRaw
          : "denied";
      return new PolicyRule({
        ruleId: String(item["rule_id"] ?? `decl_rule_${idx}`),
        tier,
        priority: Math.max(0, Math.min(999, Math.trunc(Number(item["priority"] ?? 500)))),
        toolPattern: String(item["tool_pattern"] ?? "*"),
        decision,
        reason: String(item["reason"] ?? "Declarative policy rule"),
        maxWritesPerTurn:
          typeof item["max_writes_per_turn"] === "number" ? item["max_writes_per_turn"] : null,
        argSubstringMatch:
          typeof item["arg_substring_match"] === "string" ? item["arg_substring_match"] : null,
      });
    });
    return new FiveTierOpaPolicyEngine({ rules: parsed, shadowMode: options.shadowMode });
  }

  public addRule(rule: PolicyRule): void {
    this.rules.push(rule);
  }

  public filterVisibleTools(toolNames: readonly string[]): string[] {
    const ordered = [...this.rules].sort((a, b) => {
      if (b.tier !== a.tier) return b.tier - a.tier;
      return b.priority - a.priority;
    });
    const allowed: string[] = [];
    for (const name of toolNames) {
      if (PROTOTYPE_GUARD_NAMES.has(name)) continue;
      const topUnconditional = ordered.find(
        (r) =>
          r.arg_substring_match === null &&
          r.max_writes_per_turn === null &&
          FiveTierOpaPolicyEngine.matchesTool(r.tool_pattern, name),
      );
      if (topUnconditional?.decision !== "denied") {
        allowed.push(name);
      }
    }
    return allowed;
  }

  public evaluateToolCall(params: {
    responseTurnId: string;
    toolName: string;
    args: Record<string, unknown>;
  }): OpaEvaluationResult {
    if (PROTOTYPE_GUARD_NAMES.has(params.toolName)) {
      return {
        decision: "denied",
        matched_rule_id: "anti_prototype_guard",
        reason: "PROTOTYPE_TOOL_NAME_DENIED",
        sibling_calls_considered: 0,
        shadow_mode: false,
      };
    }

    let priorCalls = this.turnTrackers.get(params.responseTurnId);
    if (!priorCalls) {
      if (this.turnTrackers.size >= this.maxTrackedTurns) {
        const oldestKey = this.turnTrackers.keys().next().value;
        if (oldestKey !== undefined) this.turnTrackers.delete(oldestKey);
      }
      priorCalls = [];
      this.turnTrackers.set(params.responseTurnId, priorCalls);
    } else {
      // Refresh LRU position
      this.turnTrackers.delete(params.responseTurnId);
      this.turnTrackers.set(params.responseTurnId, priorCalls);
    }

    let result: OpaEvaluationResult;
    try {
      const evalBaseline = this.evalSingle(params.toolName, params.args, []);
      const evalWithSiblings = this.evalSingle(params.toolName, params.args, priorCalls);
      const combinedDecision = moreRestrictive(evalBaseline.decision, evalWithSiblings.decision);
      const winner =
        DECISION_SEVERITY[evalWithSiblings.decision] >= DECISION_SEVERITY[evalBaseline.decision]
          ? evalWithSiblings
          : evalBaseline;
      result = {
        decision: combinedDecision,
        matched_rule_id: winner.matched_rule_id,
        reason: winner.reason,
        sibling_calls_considered: priorCalls.length,
        shadow_mode: this.shadowMode,
      };
    } catch (err) {
      result = {
        decision: "denied",
        matched_rule_id: "opa_fail_closed",
        reason: `POLICY_EVALUATION_FAILED_CLOSED:${err instanceof Error ? err.message : String(err)}`,
        sibling_calls_considered: priorCalls.length,
        shadow_mode: this.shadowMode,
      };
    }

    priorCalls.push({
      tool_name: params.toolName,
      args: params.args,
      decision: result.decision,
    });

    if (this.shadowMode) {
      this.shadowAuditLog.push({
        response_turn_id: params.responseTurnId,
        tool_name: params.toolName,
        would_decide: result.decision,
        reason: result.reason,
      });
      if (this.shadowAuditLog.length > this.maxShadowAuditLog) {
        this.shadowAuditLog.splice(0, this.shadowAuditLog.length - this.maxShadowAuditLog);
      }
      return {
        decision: "approved",
        matched_rule_id: result.matched_rule_id,
        reason: `SHADOW_OBSERVED:${result.decision}`,
        sibling_calls_considered: result.sibling_calls_considered,
        shadow_mode: true,
      };
    }
    return result;
  }

  private evalSingle(
    toolName: string,
    args: Record<string, unknown>,
    priorSiblings: readonly PriorSiblingCall[],
  ): OpaEvaluationResult {
    const argsFlat = JSON.stringify(args).toLowerCase();
    const ordered = [...this.rules].sort((a, b) => {
      if (b.tier !== a.tier) return b.tier - a.tier;
      return b.priority - a.priority;
    });

    for (const rule of ordered) {
      if (!FiveTierOpaPolicyEngine.matchesTool(rule.tool_pattern, toolName)) {
        continue;
      }
      if (rule.arg_substring_match !== null) {
        const needle = rule.arg_substring_match.toLowerCase();
        const normalizedFlat = argsFlat.replace(/\s+/g, " ");
        const matchedArg =
          normalizedFlat.includes(needle) ||
          (needle === "rm -rf" && RM_RF_VARIANT_RE.test(argsFlat));
        if (!matchedArg) {
          continue;
        }
      }
      if (rule.max_writes_per_turn !== null) {
        const priorWrites = priorSiblings.filter((s) =>
          WRITE_TOOL_NAMES.has(s.tool_name.toLowerCase()),
        ).length;
        if (priorWrites + 1 > rule.max_writes_per_turn) {
          return {
            decision: "denied",
            matched_rule_id: rule.rule_id,
            reason: `${rule.reason} (parallel_writes=${priorWrites + 1}>${rule.max_writes_per_turn})`,
            sibling_calls_considered: priorSiblings.length,
            shadow_mode: false,
          };
        }
        continue;
      }
      return {
        decision: rule.decision,
        matched_rule_id: rule.rule_id,
        reason: rule.reason,
        sibling_calls_considered: priorSiblings.length,
        shadow_mode: false,
      };
    }

    const lower = toolName.toLowerCase();
    if (lower === "read" || lower === "grep" || lower === "glob") {
      return {
        decision: "approved",
        matched_rule_id: "implicit_ro",
        reason: "read-only default",
        sibling_calls_considered: priorSiblings.length,
        shadow_mode: false,
      };
    }
    return {
      decision: "user_approval",
      matched_rule_id: "default_unknown_requires_approval",
      reason: "unknown mutation defaults to approval",
      sibling_calls_considered: priorSiblings.length,
      shadow_mode: false,
    };
  }

  private static matchesTool(pattern: string, toolName: string): boolean {
    const p = pattern.toLowerCase();
    const t = toolName.toLowerCase();
    if (p === "*" || p === t) return true;
    if (p.endsWith("*")) return t.startsWith(p.slice(0, -1));
    return false;
  }
}

// ---------------------------------------------------------------------------
// Crash-Safe External Side-Effect Ledger (`ToolEffectRecord`)
// ---------------------------------------------------------------------------

export type ToolEffectState = "started" | "completed" | "failed" | "unknown_after_crash";

export interface ToolEffectRecord {
  tool_call_id: string;
  session_id: string;
  tool_name: string;
  idempotency_key: string;
  state: ToolEffectState;
  updated_at: string;
}

export class CrashSafeToolEffectLedger {
  private readonly records = new Map<string, ToolEffectRecord>();
  private readonly maxRecords: number;

  public constructor(options: { maxRecords?: number } = {}) {
    this.maxRecords = Math.max(100, options.maxRecords ?? 50_000);
  }

  public recordStarted(params: {
    toolCallId: string;
    sessionId: string;
    toolName: string;
    idempotencyKey: string;
  }): ToolEffectRecord {
    if (this.records.size >= this.maxRecords && !this.records.has(params.toolCallId)) {
      const oldestKey = this.records.keys().next().value;
      if (oldestKey !== undefined) this.records.delete(oldestKey);
    }
    const rec: ToolEffectRecord = {
      tool_call_id: params.toolCallId,
      session_id: params.sessionId,
      tool_name: params.toolName,
      idempotency_key: params.idempotencyKey,
      state: "started",
      updated_at: utcNowIso(),
    };
    this.records.set(params.toolCallId, rec);
    return rec;
  }

  public recordCompleted(toolCallId: string): void {
    const rec = this.records.get(toolCallId);
    if (rec) {
      rec.state = "completed";
      rec.updated_at = utcNowIso();
    }
  }

  public recordFailed(toolCallId: string): void {
    const rec = this.records.get(toolCallId);
    if (rec) {
      rec.state = "failed";
      rec.updated_at = utcNowIso();
    }
  }

  public reconcileAfterCrash(sessionId: string): ToolEffectRecord[] {
    const unresolved: ToolEffectRecord[] = [];
    for (const rec of this.records.values()) {
      if (rec.session_id === sessionId && rec.state === "started") {
        rec.state = "unknown_after_crash";
        rec.updated_at = utcNowIso();
        unresolved.push(rec);
      }
    }
    return unresolved;
  }

  public listUnresolved(sessionId: string): ToolEffectRecord[] {
    const out: ToolEffectRecord[] = [];
    for (const rec of this.records.values()) {
      if (
        rec.session_id === sessionId &&
        (rec.state === "started" || rec.state === "unknown_after_crash")
      ) {
        out.push(rec);
      }
    }
    return out;
  }
}

// ---------------------------------------------------------------------------
// Stage 5: On-Behalf-Of (OBO) Intersection, Principal Anti-Spoofing,
// Pre-Action Risk Tiering (Never Default LOW) & Blind Approval Classifier
// ---------------------------------------------------------------------------

export class PrincipalSpoofingError extends Error {
  public readonly error_code = "PRINCIPAL_SPOOFING_DENIED";
  public readonly field_name: string;

  public constructor(fieldName: string, expected: string, got: string) {
    super(
      `PRINCIPAL_SPOOFING_DENIED: tool argument '${fieldName}'=${JSON.stringify(got)} conflicts with authenticated principal value ${JSON.stringify(expected)}.`,
    );
    this.name = "PrincipalSpoofingError";
    this.field_name = fieldName;
  }
}

export function intersectOnBehalfOfScopes(
  userScopes: readonly string[],
  agentScopes?: readonly string[] | null,
): readonly string[] {
  const cleanUser: string[] = [];
  for (const s of userScopes) {
    const trimmed = s.trim();
    if (trimmed && !cleanUser.includes(trimmed)) {
      cleanUser.push(trimmed);
    }
  }
  if (agentScopes == null) {
    return Object.freeze(cleanUser);
  }
  const agentSet = new Set(agentScopes.map((s) => s.trim()).filter(Boolean));
  return Object.freeze(cleanUser.filter((s) => agentSet.has(s)));
}

const DEFAULT_TENANT_IDENTITY_KEYS = new Set([
  "tenant_id",
  "org_id",
  "tenantid",
  "orgid",
]);
const DEFAULT_USER_IDENTITY_KEYS = new Set([
  "user_id",
  "principal_id",
  "actor_id",
  "userid",
  "principalid",
  "actorid",
]);

function normalizeIdentityKey(k: string): string {
  return k.trim().toLowerCase().replace(/[\s-]+/g, "_");
}

export function assertNoPrincipalSpoofing(
  args: Record<string, unknown>,
  options: {
    authenticatedTenantId: string;
    authenticatedUserId: string;
    tenantKeys?: ReadonlySet<string>;
    userKeys?: ReadonlySet<string>;
  },
): void {
  const tenantKeys = options.tenantKeys
    ? new Set([...options.tenantKeys].map(normalizeIdentityKey))
    : DEFAULT_TENANT_IDENTITY_KEYS;
  const userKeys = options.userKeys
    ? new Set([...options.userKeys].map(normalizeIdentityKey))
    : DEFAULT_USER_IDENTITY_KEYS;

  const walk = (node: unknown): void => {
    if (Array.isArray(node)) {
      for (const item of node) walk(item);
      return;
    }
    if (node !== null && typeof node === "object") {
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        const keyLow = normalizeIdentityKey(k);
        const keyCompact = keyLow.replace(/_/g, "");
        const isTenantKey = tenantKeys.has(keyLow) || tenantKeys.has(keyCompact);
        const isUserKey = userKeys.has(keyLow) || userKeys.has(keyCompact);
        if (isTenantKey || isUserKey) {
          if (v === undefined || v === null) continue;
          const expected = isTenantKey ? options.authenticatedTenantId : options.authenticatedUserId;
          if (typeof v !== "string") {
            throw new PrincipalSpoofingError(keyLow, expected, String(v));
          }
          const val = v.trim();
          if (!val || val !== expected) {
            throw new PrincipalSpoofingError(keyLow, expected, val);
          }
        } else {
          walk(v);
        }
      }
    }
  };

  walk(args);
}

export enum ActionRiskLevel {
  LOW = "low",
  MEDIUM = "medium",
  HIGH = "high",
  CRITICAL = "critical",
}

const KNOWN_LOW_RISK_READ_TOOLS = new Set([
  "read_file",
  "ls_dir",
  "ls",
  "glob_files",
  "glob",
  "grep_search",
  "grep",
  "tool_search",
  "read_spilled_output",
  "todo_write",
]);

export function classifyActionRisk(options: {
  toolName: string;
  permissionTier?: string | null;
  mutatesWorkspace?: boolean;
  isEgress?: boolean;
  explicitRisk?: ActionRiskLevel | null;
}): ActionRiskLevel {
  if (options.explicitRisk != null) {
    return options.explicitRisk;
  }
  const tierNorm = (options.permissionTier ?? "").trim().toUpperCase();
  if (tierNorm === "L3_FORBIDDEN" || tierNorm === "L3_MUTATE") {
    return ActionRiskLevel.CRITICAL;
  }
  if (tierNorm === "L2_HIGH_RISK_WRITE" || tierNorm === "L2_DRAFT" || options.isEgress) {
    return ActionRiskLevel.HIGH;
  }
  if (tierNorm === "L1_REVERSIBLE_WRITE" || options.mutatesWorkspace) {
    return ActionRiskLevel.MEDIUM;
  }
  if (
    (tierNorm === "L0_READ" || tierNorm === "L1_READ") &&
    KNOWN_LOW_RISK_READ_TOOLS.has(options.toolName.trim().toLowerCase())
  ) {
    return ActionRiskLevel.LOW;
  }
  return ActionRiskLevel.MEDIUM;
}

export interface BlindApprovalRequest {
  readonly user_intent: string;
  readonly tool_name: string;
  readonly arg_keys: readonly string[];
  readonly arg_summary: string;
  readonly risk_level: ActionRiskLevel;
}

export function createBlindApprovalRequest(options: {
  userIntent: string;
  toolName: string;
  arguments: Record<string, unknown>;
  riskLevel: ActionRiskLevel;
  maxSummaryChars?: number;
}): BlindApprovalRequest {
  const maxSummary = options.maxSummaryChars ?? 240;
  const keys = Object.keys(options.arguments).sort();
  const parts = keys.map((k) => `${k}=${String(options.arguments[k]).slice(0, 60)}`);
  return Object.freeze({
    user_intent: options.userIntent.trim().slice(0, 300),
    tool_name: options.toolName.trim(),
    arg_keys: Object.freeze(keys),
    arg_summary: parts.join(", ").slice(0, maxSummary),
    risk_level: options.riskLevel,
  });
}

export interface BlindApprovalDecision {
  readonly approved: boolean;
  readonly reason: string;
  readonly risk_level: ActionRiskLevel;
  readonly tripped_to_default: boolean;
}

export type BlindClassifierFn = (request: BlindApprovalRequest) => readonly [boolean, string];

export class BlindToolApprovalClassifier {
  private readonly evaluator: BlindClassifierFn | null;
  public readonly consecutive_block_limit: number;
  public readonly total_block_limit: number;
  public consecutive_blocks = 0;
  public total_blocks = 0;
  public tripped_to_default = false;

  public constructor(
    options: {
      evaluator?: BlindClassifierFn | null;
      consecutiveBlockLimit?: number;
      totalBlockLimit?: number;
    } = {},
  ) {
    this.evaluator = options.evaluator ?? null;
    this.consecutive_block_limit = Math.max(1, options.consecutiveBlockLimit ?? 3);
    this.total_block_limit = Math.max(this.consecutive_block_limit, options.totalBlockLimit ?? 20);
  }

  public resetCircuit(): void {
    this.consecutive_blocks = 0;
    this.total_blocks = 0;
    this.tripped_to_default = false;
  }

  public evaluate(request: BlindApprovalRequest): BlindApprovalDecision {
    if (this.tripped_to_default) {
      return Object.freeze({
        approved: false,
        reason: "AUTO_MODE_CIRCUIT_TRIPPED: reverted to DEFAULT manual approval.",
        risk_level: request.risk_level,
        tripped_to_default: true,
      });
    }

    let ok = false;
    let reason = "";
    if (request.risk_level === ActionRiskLevel.CRITICAL) {
      ok = false;
      reason = "CRITICAL_RISK_FORBIDDEN_IN_AUTO_MODE";
    } else if (this.evaluator !== null) {
      try {
        [ok, reason] = this.evaluator(request);
      } catch (err) {
        ok = false;
        reason = `BLIND_CLASSIFIER_FAIL_CLOSED:${err instanceof Error ? err.name : "Error"}`;
      }
    } else if (request.risk_level === ActionRiskLevel.LOW) {
      ok = true;
      reason = "LOW_RISK_AUTO_APPROVED";
    } else {
      ok = false;
      reason = `AUTO_CLASSIFIER_BLOCKED_${request.risk_level.toUpperCase()}_RISK`;
    }

    if (ok) {
      this.consecutive_blocks = 0;
      return Object.freeze({
        approved: true,
        reason,
        risk_level: request.risk_level,
        tripped_to_default: false,
      });
    }

    this.consecutive_blocks += 1;
    this.total_blocks += 1;
    if (
      this.consecutive_blocks >= this.consecutive_block_limit ||
      this.total_blocks >= this.total_block_limit
    ) {
      this.tripped_to_default = true;
    }
    return Object.freeze({
      approved: false,
      reason,
      risk_level: request.risk_level,
      tripped_to_default: this.tripped_to_default,
    });
  }
}
