/**
 * Shared MeowFlowService coordinating Sessions, Runs, SSE Replay, A2A Tasks, OAuth & Kill Switch.
 */

import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import {
  ASYNC_TASK_PROMOTION_THRESHOLD_SECONDS,
  BearerAuthError,
  type FeedbackKind,
  type ModelAdapterProtocol,
  PrCiResumeForbiddenError,
  Rational,
  type ReleaseBundle,
  type TraceFeedbackRecord,
  TraceFeedbackStore,
  type TrajectoryStepRecord,
  VendorAdapterConfig,
  assertPrCiFreshSession,
  assertProductionDurableStore,
  buildAsyncTaskCard,
  canonicalizeJcs,
  createModelAdapter,
  createReleaseBundle,
  exportTrajectoryJsonl,
  exportTrajectoryReplayHtml,
  formatW3cTraceparent,
  incidentToGoldenCase,
  isDevEnvironment,
  isStickyCanaryTenant as coreIsStickyCanaryTenant,
  parseW3cTraceparent,
  resolveStrictEnvironment,
  resolveVendorAdapterProvider,
  timingSafeEqualStr,
  validateProductionSecret,
  verifyReleaseBundlePinnedForProduction,
  verifySignedBearerToken,
} from "@meowai/core";

import type { FlowSettings } from "../config.js";

import { PolicyDeniedError, ToolResultEnvelope, WorkflowBlockedError } from "../domain/errors.js";
import {
  ApprovalDecisionType,
  type ConfidentialityLabel,
  type IntegrityLabel,
  type Message,
  PermissionTier,
  Principal,
  type RunEvent,
  TaintLabels,
  type ToolResult,
  createMessage,
  createReasoningBlock,
  createRunEvent,
  createToolCall,
  createToolResult,
} from "../domain/models.js";
import { DeterministicEnv, sha256Hex } from "../domain/ports.js";
import { ToolSpec } from "../domain/protocols.js";
import { SQLiteCheckpointer } from "../graph/durable/sqlite-journal.js";
import {
  type CompiledGraph,
  DoubleTextingStrategy,
  END,
  type NodeContext,
  RuntimeContext,
  START,
  StateGraph,
} from "../graph/engine.js";
import { createResumeCommand } from "../graph/hitl.js";
import { LastValue, StateSchema, Topic } from "../graph/state.js";
import { CapabilityBus } from "../harness/bus.js";
import {
  ExactBudgetAndLoopGuardCapability,
  ModelPricingRegistry,
} from "../harness/capabilities/budget-and-loop.js";
import {
  ContextCompactionCapability,
  projectToolPairClosure,
} from "../harness/capabilities/compaction.js";
import {
  type DegradationLevel,
  ResilienceAndGatewayCapability,
  type RouteDecision,
} from "../harness/capabilities/gateway-resilience.js";
import { ObservabilityCapability } from "../harness/capabilities/observability.js";
import {
  KillSwitchLevel,
  PolicyAuthzCapability,
  RuntimeControlPlane,
} from "../harness/capabilities/policy-and-authz.js";
import {
  SecurityGuardrailCapability,
  runTwoStageSecurityAudit,
} from "../harness/capabilities/security-guardrails.js";
import { StructuredVerifierCapability } from "../harness/capabilities/verifier-gate.js";
import { RunContext, createToolExecutionRequest } from "../harness/context.js";
import {
  type RoutingRoiSnapshot,
  TieredWorkflowDispatcher,
  type WorkflowTarget,
  WorkflowTier,
} from "../harness/dispatcher.js";
import { FourTierPreRouter, ReviewFeedbackQueue } from "../harness/pre-router.js";
import { MEOWFLOW_VERSION } from "../version.js";
import {
  type RedisEventStreamClientLike,
  RunEventLogStore,
  type RunEventListener,
} from "./event-store.js";
import { AlwaysOnCronGuard, DurableStreamQueue, WebhookHmacVerifier } from "./triggers.js";
import {
  McpAppRegistry,
  buildSafeApprovalCard,
  sanitizeAndValidateUiCard,
} from "./ui-security.js";

export class NotFoundError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "NotFoundError";
  }
}

export interface SessionRecord {
  session_id: string;
  tenant_id: string;
  user_id: string;
  title: string;
  tags: string[];
  messages: Message[];
  latest_run_id?: string | null;
  checkpoint_thread_id?: string | null;
  workflow_name?: string | null;
}

export interface RunStateRecord {
  run_id: string;
  session_id: string;
  tenant_id: string;
  workflow_name?: string;
  requester_user_id?: string;
  status: "running" | "completed" | "aborted" | "interrupted" | "failed";
  answer: string;
  steers: string[];
  checkpoint_id: string | null;
  pending_interrupt: Record<string, unknown> | null;
  async_task_card?: Record<string, unknown> | null;
  interrupted_at_ms?: number | null;
  executed_nodes: string[];
  trace_id?: string;
  traceparent?: string;
}

export function isStickyCanaryTenant(
  tenantId: string,
  options: { rolloutPct: number; salt?: string },
): boolean {
  return coreIsStickyCanaryTenant(tenantId, options);
}

export async function runReadonlyShadowWorkflow<T>(options: {
  primaryFn: () => Promise<T>;
  shadowFn: () => Promise<unknown>;
  shadowHasWriteSideEffects?: boolean;
}): Promise<[T, Record<string, unknown>]> {
  const primary = await options.primaryFn();
  if (options.shadowHasWriteSideEffects) {
    return [primary, { shadow_executed: false, reason: "BLOCKED_SHADOW_WRITE_SIDE_EFFECT" }];
  }
  try {
    const shadow = await options.shadowFn();
    const matched = canonicalizeJcs(shadow) === canonicalizeJcs(primary);
    return [primary, { shadow_executed: true, matched, shadow_result: shadow }];
  } catch (err) {
    return [
      primary,
      {
        shadow_executed: true,
        matched: false,
        shadow_error: err instanceof Error ? err.message : String(err),
      },
    ];
  }
}

export interface A2ATaskRecord {
  task_id: string;
  tenant_id: string;
  status: "submitted" | "working" | "input-required" | "completed" | "failed" | "canceled";
  input_text: string;
  artifacts: Array<Record<string, unknown>>;
}

export const DEFAULT_DEV_FLOW_HMAC_SECRET =
  "meowcore-dev-hmac-secret-must-be-32bytes-minimum!";

export function resolveFlowEnvironment(
  explicitEnv?: string | null,
  env: NodeJS.ProcessEnv = process.env,
): string {
  return resolveStrictEnvironment("MEOWFLOW", env, {
    explicitEnvironment: explicitEnv ?? null,
    fallbackToMeow: true,
  });
}

export class OAuthResourceConfig {
  public readonly resource_id: string;
  public readonly authorization_servers: readonly string[];
  public readonly expected_audience: string;
  public readonly valid_tokens: Record<string, Record<string, unknown>>;
  public readonly environment: string;
  private readonly hmacSecret: string | null;

  public constructor(
    options: {
      resourceId?: string;
      authorizationServers?: readonly string[];
      expectedAudience?: string;
      validTokens?: Record<string, Record<string, unknown>>;
      hmacSecret?: string | null;
      environment?: string | null;
      env?: NodeJS.ProcessEnv;
    } = {},
  ) {
    const procEnv = options.env ?? process.env;
    this.resource_id = options.resourceId ?? "https://meowflow.local/mcp";
    this.authorization_servers = Object.freeze([
      ...(options.authorizationServers ?? ["https://auth.meowflow.local"]),
    ]);
    this.expected_audience = options.expectedAudience ?? "https://meowflow.local/mcp";
    this.environment = resolveFlowEnvironment(options.environment, procEnv);
    const isDev = isDevEnvironment(this.environment);

    const rawStaticTokens = { ...(options.validTokens ?? {}) };
    if (!isDev && Object.keys(rawStaticTokens).length > 0) {
      throw new Error(
        `[SECURITY] Static OAuth validTokens are forbidden in non-dev environment '${this.environment}'. ` +
          "Use signed Bearer tokens (v1.<payload>.<sig>) with a strong MEOWFLOW_HMAC_SECRET.",
      );
    }
    this.valid_tokens = isDev ? rawStaticTokens : {};

    const envHmac = (
      procEnv["MEOWFLOW_HMAC_SECRET"] ??
      procEnv["MEOW_HMAC_SECRET"] ??
      ""
    ).trim();
    const explicitHmac =
      typeof options.hmacSecret === "string" ? options.hmacSecret.trim() : null;

    if (!isDev) {
      const prodSecret = options.hmacSecret !== undefined ? (explicitHmac ?? "") : envHmac;
      validateProductionSecret(prodSecret, {
        fieldName: "MEOWFLOW_HMAC_SECRET",
        environment: this.environment,
        minLength: 32,
      });
      this.hmacSecret = prodSecret;
    } else {
      this.hmacSecret = explicitHmac || envHmac || DEFAULT_DEV_FLOW_HMAC_SECRET;
    }
  }

  public metadataDocument(): Record<string, unknown> {
    return {
      resource: this.resource_id,
      authorization_servers: [...this.authorization_servers],
      bearer_methods_supported: ["header"],
      scopes_supported: ["read", "write", "admin"],
    };
  }

  public verifyBearer(authHeader: string | null | undefined): Principal {
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      throw new PolicyDeniedError("Missing Bearer token.", { ruleId: "OAUTH_MISSING_TOKEN" });
    }
    const token = authHeader.slice(7).trim();
    if (!token) {
      throw new PolicyDeniedError("Invalid or expired Bearer token.", {
        ruleId: "OAUTH_INVALID_TOKEN",
      });
    }

    // 1. Cryptographically signed HMAC-SHA256 Bearer tokens (`v1.<payload>.<sig>`)
    if (token.startsWith("v1.")) {
      if (!this.hmacSecret) {
        throw new PolicyDeniedError("Signed Bearer token verification secret not configured.", {
          ruleId: "OAUTH_INVALID_TOKEN",
        });
      }
      try {
        const claims = verifySignedBearerToken(authHeader, {
          secret: this.hmacSecret,
          expectedAudience: this.expected_audience,
        });
        return new Principal({
          tenant_id: claims.tenant_id,
          user_id: claims.user_id,
          roles: claims.roles,
          scopes: claims.scopes,
        });
      } catch (err) {
        if (err instanceof BearerAuthError) {
          const ruleId =
            err.code === "OAUTH_AUD_MISMATCH" ? "OAUTH_AUD_MISMATCH" : "OAUTH_INVALID_TOKEN";
          throw new PolicyDeniedError(err.message, { ruleId });
        }
        throw new PolicyDeniedError("Invalid or expired Bearer token.", {
          ruleId: "OAUTH_INVALID_TOKEN",
        });
      }
    }

    // 2. Constant-time lookup against configured static tokens (strictly disabled in non-dev)
    if (!isDevEnvironment(this.environment)) {
      throw new PolicyDeniedError("Invalid or expired Bearer token.", {
        ruleId: "OAUTH_INVALID_TOKEN",
      });
    }
    let matchedClaims: Record<string, unknown> | null = null;
    for (const [candidateToken, claimsObj] of Object.entries(this.valid_tokens)) {
      if (timingSafeEqualStr(token, candidateToken)) {
        matchedClaims = claimsObj;
      }
    }
    if (!matchedClaims || typeof matchedClaims !== "object") {
      throw new PolicyDeniedError("Invalid or expired Bearer token.", {
        ruleId: "OAUTH_INVALID_TOKEN",
      });
    }
    if (matchedClaims["aud"] !== this.expected_audience) {
      throw new PolicyDeniedError(
        `RFC 8707 audience mismatch: expected '${this.expected_audience}'.`,
        { ruleId: "OAUTH_AUD_MISMATCH" },
      );
    }
    const roles = Array.isArray(matchedClaims["roles"])
      ? matchedClaims["roles"].map(String)
      : ["viewer"];
    const scopes = Array.isArray(matchedClaims["scopes"])
      ? matchedClaims["scopes"].map(String)
      : ["read"];
    return new Principal({
      tenant_id: String(matchedClaims["tenant_id"]),
      user_id: String(matchedClaims["user_id"]),
      roles,
      scopes,
    });
  }
}

function rehydrateTaint(raw: unknown): TaintLabels {
  if (raw instanceof TaintLabels) return raw;
  if (raw && typeof raw === "object") {
    const rec = raw as Record<string, unknown>;
    return new TaintLabels({
      integrity:
        typeof rec["integrity"] === "string"
          ? (rec["integrity"] as IntegrityLabel)
          : undefined,
      confidentiality:
        typeof rec["confidentiality"] === "string"
          ? (rec["confidentiality"] as ConfidentialityLabel)
          : undefined,
      source: typeof rec["source"] === "string" ? rec["source"] : undefined,
    });
  }
  return new TaintLabels();
}

function rehydrateEnvelope(raw: unknown): ToolResultEnvelope {
  if (raw instanceof ToolResultEnvelope) return raw;
  const rec = (raw ?? {}) as Record<string, unknown>;
  return new ToolResultEnvelope({
    status: (rec["status"] as "success" | "partial" | "error") ?? "success",
    ok: Boolean(rec["ok"]),
    data: rec["data"],
    error_code:
      rec["error_code"] !== undefined && rec["error_code"] !== null
        ? String(rec["error_code"])
        : null,
    hint: rec["hint"] !== undefined && rec["hint"] !== null ? String(rec["hint"]) : null,
    truncated: Boolean(rec["truncated"]),
    has_more: Boolean(rec["has_more"]),
    next_cursor:
      rec["next_cursor"] !== undefined && rec["next_cursor"] !== null
        ? String(rec["next_cursor"])
        : null,
    idempotency_key:
      rec["idempotency_key"] !== undefined && rec["idempotency_key"] !== null
        ? String(rec["idempotency_key"])
        : null,
  });
}

function rehydrateMessage(raw: Message): Message {
  let toolResult: ToolResult | null = null;
  if (raw.tool_result !== null && raw.tool_result !== undefined) {
    const tr = raw.tool_result;
    toolResult = createToolResult({
      call_id: tr.call_id,
      tool_name: tr.tool_name,
      envelope: rehydrateEnvelope(tr.envelope),
      is_error: tr.is_error,
      taint: rehydrateTaint(tr.taint),
    });
  }
  return createMessage({
    message_id: raw.message_id,
    role: raw.role,
    content: raw.content,
    reasoning_blocks: (raw.reasoning_blocks ?? []).map((rb) => createReasoningBlock(rb)),
    tool_calls: (raw.tool_calls ?? []).map((tc) => createToolCall(tc)),
    tool_result: toolResult,
    taint: rehydrateTaint(raw.taint),
    pinned: raw.pinned,
  });
}

function formatRationalFixed(value: Rational, decimals = 6): string {
  const scale = 10n ** BigInt(decimals);
  const scaled = Rational.roundHalfToEvenInt(value.numerator * scale, value.denominator);
  const negative = scaled < 0n;
  const absScaled = negative ? -scaled : scaled;
  const intPart = absScaled / scale;
  const fracPart = absScaled % scale;
  const sign = negative ? "-" : "";
  if (decimals === 0) return `${sign}${intPart.toString()}`;
  return `${sign}${intPart.toString()}.${fracPart.toString().padStart(decimals, "0")}`;
}

function cloneSession(sess: SessionRecord): SessionRecord {
  return {
    session_id: sess.session_id,
    tenant_id: sess.tenant_id,
    user_id: sess.user_id,
    title: sess.title,
    tags: [...sess.tags],
    messages: sess.messages.map((m) => createMessage({ ...m })),
    ...(sess.latest_run_id !== undefined ? { latest_run_id: sess.latest_run_id } : {}),
    ...(sess.checkpoint_thread_id !== undefined
      ? { checkpoint_thread_id: sess.checkpoint_thread_id }
      : {}),
    ...(sess.workflow_name !== undefined ? { workflow_name: sess.workflow_name } : {}),
  };
}

function cloneRun(rec: RunStateRecord): RunStateRecord {
  return {
    run_id: rec.run_id,
    session_id: rec.session_id,
    tenant_id: rec.tenant_id,
    ...(rec.workflow_name !== undefined ? { workflow_name: rec.workflow_name } : {}),
    ...(rec.requester_user_id !== undefined ? { requester_user_id: rec.requester_user_id } : {}),
    status: rec.status,
    answer: rec.answer,
    steers: [...rec.steers],
    checkpoint_id: rec.checkpoint_id,
    pending_interrupt: rec.pending_interrupt ? structuredClone(rec.pending_interrupt) : null,
    ...(rec.async_task_card !== undefined
      ? { async_task_card: rec.async_task_card ? structuredClone(rec.async_task_card) : null }
      : {}),
    ...(rec.interrupted_at_ms !== undefined ? { interrupted_at_ms: rec.interrupted_at_ms } : {}),
    executed_nodes: [...rec.executed_nodes],
    ...(rec.trace_id !== undefined ? { trace_id: rec.trace_id } : {}),
    ...(rec.traceparent !== undefined ? { traceparent: rec.traceparent } : {}),
  };
}

interface ActiveRunController {
  readonly runId: string;
  readonly sessionId: string;
  readonly abortController: AbortController;
  readonly steerQueue: string[];
  aborted: boolean;
  done: boolean;
  readonly donePromise: Promise<void>;
  readonly markDone: () => void;
  readonly query: string;
  readonly userMsgId: string;
}

const MAX_SERVICE_RECORDS = 10_000;

function setBoundedMap<K, V>(map: Map<K, V>, key: K, value: V, maxSize = MAX_SERVICE_RECORDS): void {
  if (!map.has(key) && map.size >= maxSize) {
    const oldest = map.keys().next().value;
    if (oldest !== undefined) {
      map.delete(oldest);
    }
  }
  map.set(key, value);
}

function assertWriteScope(principal: Principal, operation: string): void {
  const hasWriteScope =
    principal.scopes.includes("write") || principal.scopes.includes("admin");
  if (hasWriteScope) {
    return;
  }
  throw new PolicyDeniedError(
    `Principal '${principal.user_id}' lacks explicit OAuth write scope for '${operation}'.`,
    { ruleId: "OAUTH_INSUFFICIENT_SCOPE" },
  );
}

export class MeowFlowService {
  public readonly env: DeterministicEnv;
  public readonly environment: string;
  public readonly control_plane: RuntimeControlPlane;
  public readonly oauth_config: OAuthResourceConfig;
  public readonly capability_bus: CapabilityBus;
  public readonly feedback_store: TraceFeedbackStore;
  public readonly observability: ObservabilityCapability;
  public readonly budget_cap: ExactBudgetAndLoopGuardCapability;
  public readonly security_cap: SecurityGuardrailCapability;
  public readonly compaction_cap: ContextCompactionCapability;
  public readonly gateway_cap: ResilienceAndGatewayCapability;
  public readonly policy_cap: PolicyAuthzCapability;
  public readonly verifier_cap: StructuredVerifierCapability;
  public readonly webhook_verifier: WebhookHmacVerifier;
  public readonly cron_guard: AlwaysOnCronGuard;
  public readonly stream_queue: DurableStreamQueue;
  public readonly event_store: RunEventLogStore;
  public readonly mcp_apps: McpAppRegistry;
  public readonly pre_router: FourTierPreRouter;
  public readonly dispatcher: TieredWorkflowDispatcher;
  private readonly asyncPromotionSeconds: number;
  private readonly configuredModelSnapshots: Record<string, string> | null;
  private readonly enforceApproverSod: boolean;
  private readonly sqlitePath: string | null;
  private db: DatabaseSync | null = null;
  private checkpointer: SQLiteCheckpointer | null = null;
  private readonly sessions = new Map<string, SessionRecord>();
  private readonly runs = new Map<string, RunStateRecord>();
  private readonly runEvents: Map<string, RunEvent[]>;
  private readonly a2aTasks = new Map<string, A2ATaskRecord>();
  private readonly activeRunControllers = new Map<string, ActiveRunController>();
  private readonly activeSessionRuns = new Map<string, ActiveRunController>();
  private readonly backgroundTasks = new Set<Promise<unknown>>();
  private chatAdapter: ModelAdapterProtocol | null = null;
  private readonly workflowGraph: CompiledGraph;
  private readonly workflows = new Map<string, CompiledGraph>();
  private readonly editVerifier:
    | ((
        pending: Record<string, unknown>,
        mergedPayload: Record<string, unknown>,
      ) => Promise<readonly [boolean, string]> | readonly [boolean, string])
    | null;
  private readonly onSlaCancel:
    | ((runId: string, ticketId: string) => Promise<void> | void)
    | null;

  public constructor(
    options: {
      env?: DeterministicEnv | null;
      controlPlane?: RuntimeControlPlane | null;
      oauthConfig?: OAuthResourceConfig | null;
      workflowGraph?: CompiledGraph | null;
      capabilityBus?: CapabilityBus | null;
      webhookSecret?: string | null;
      sqlitePath?: string | null;
      settings?: FlowSettings | null;
      environment?: string | null;
      hmacSecret?: string | null;
      enforceApproverSod?: boolean;
      databaseUrl?: string | null;
      allowInMemoryInProd?: boolean;
      editVerifier?:
        | ((
            pending: Record<string, unknown>,
            mergedPayload: Record<string, unknown>,
          ) => Promise<readonly [boolean, string]> | readonly [boolean, string])
        | null;
      onSlaCancel?: ((runId: string, ticketId: string) => Promise<void> | void) | null;
      eventRedisClient?: RedisEventStreamClientLike | null;
      hostOrigin?: string;
      asyncPromotionSeconds?: number;
      modelSnapshots?: Record<string, string> | null;
      preRouter?: FourTierPreRouter | null;
      dispatcher?: TieredWorkflowDispatcher | null;
    } = {},
  ) {
    this.editVerifier = options.editVerifier ?? null;
    this.onSlaCancel = options.onSlaCancel ?? null;
    this.asyncPromotionSeconds =
      options.asyncPromotionSeconds ?? ASYNC_TASK_PROMOTION_THRESHOLD_SECONDS;
    this.configuredModelSnapshots = options.modelSnapshots
      ? { ...options.modelSnapshots }
      : null;
    this.event_store = new RunEventLogStore({
      redisClient: options.eventRedisClient ?? null,
    });
    this.runEvents = this.event_store.events;
    this.mcp_apps = new McpAppRegistry({
      hostOrigin: options.hostOrigin ?? "https://app.meowflow.local",
    });
    // Default to live system clock/UUID; keep DeterministicEnv.deterministic() opt-in for tests.
    this.env = options.env ?? new DeterministicEnv();
    this.environment = resolveFlowEnvironment(
      options.settings?.environment ?? options.environment,
    );
    this.enforceApproverSod =
      options.enforceApproverSod ?? !isDevEnvironment(this.environment);
    const resolvedHmacSecret =
      options.hmacSecret ??
      options.settings?.hmac_secret ??
      ((
        process.env["MEOWFLOW_HMAC_SECRET"] ??
        process.env["MEOW_HMAC_SECRET"] ??
        ""
      ).trim() ||
        null);
    this.control_plane = options.controlPlane ?? new RuntimeControlPlane();

    if (options.oauthConfig) {
      if (
        !isDevEnvironment(this.environment) &&
        (isDevEnvironment(options.oauthConfig.environment) ||
          Object.keys(options.oauthConfig.valid_tokens).length > 0)
      ) {
        throw new Error(
          `[SECURITY] Dev OAuthResourceConfig cannot be attached to non-dev MeowFlowService ('${this.environment}').`,
        );
      }
      this.oauth_config = options.oauthConfig;
    } else if (isDevEnvironment(this.environment)) {
      const devTokens: Record<string, Record<string, unknown>> = {
        "dev-sales-token": {
          tenant_id: "tenant_default",
          user_id: "alice",
          roles: ["sales"],
          scopes: ["read", "write"],
          aud: "https://meowflow.local/mcp",
        },
        "dev-admin-token": {
          tenant_id: "tenant_default",
          user_id: "admin_bob",
          roles: ["admin"],
          scopes: ["read", "write", "admin"],
          aud: "https://meowflow.local/mcp",
        },
        "wrong-aud-token": {
          tenant_id: "tenant_default",
          user_id: "mallory",
          roles: ["sales"],
          scopes: ["read"],
          aud: "https://other-service.example",
        },
      };
      const envDevTok = (process.env["MEOWFLOW_DEV_TOKEN"] ?? "").trim();
      if (envDevTok) {
        devTokens[envDevTok] = {
          tenant_id: "tenant_default",
          user_id: "alice",
          roles: ["sales"],
          scopes: ["read", "write"],
          aud: "https://meowflow.local/mcp",
        };
      }
      const envAdminTok = (process.env["MEOWFLOW_ADMIN_TOKEN"] ?? "").trim();
      if (envAdminTok) {
        devTokens[envAdminTok] = {
          tenant_id: "tenant_default",
          user_id: "admin_bob",
          roles: ["admin"],
          scopes: ["read", "write", "admin"],
          aud: "https://meowflow.local/mcp",
        };
      }
      this.oauth_config = new OAuthResourceConfig({
        environment: this.environment,
        hmacSecret: resolvedHmacSecret ?? DEFAULT_DEV_FLOW_HMAC_SECRET,
        validTokens: devTokens,
      });
    } else {
      // Production/non-dev: fail closed inside OAuthResourceConfig (minLength 32, zero static tokens!)
      this.oauth_config = new OAuthResourceConfig({
        environment: this.environment,
        hmacSecret: resolvedHmacSecret,
        validTokens: {},
      });
    }

    const envDb = (process.env["MEOWFLOW_SQLITE_PATH"] ?? "").trim();
    const resolvedDb = options.sqlitePath ?? options.settings?.sqlite_path ?? (envDb || null);
    const resolvedDbUrl =
      options.databaseUrl ??
      ((process.env["MEOWFLOW_DATABASE_URL"] ?? process.env["DATABASE_URL"] ?? "").trim() || null);
    assertProductionDurableStore({
      environment: this.environment,
      storePath: resolvedDb,
      databaseUrl: resolvedDbUrl,
      allowInMemoryInProd: options.allowInMemoryInProd,
    });
    this.sqlitePath = resolvedDb;
    if (this.sqlitePath !== null) {
      this.initSqlite(this.sqlitePath);
    }
    this.feedback_store = new TraceFeedbackStore({ sqlitePath: this.sqlitePath });
    this.observability = new ObservabilityCapability();
    this.budget_cap = new ExactBudgetAndLoopGuardCapability();
    this.security_cap = new SecurityGuardrailCapability();
    this.compaction_cap = new ContextCompactionCapability();
    this.gateway_cap = new ResilienceAndGatewayCapability();
    this.policy_cap = new PolicyAuthzCapability({ controlPlane: this.control_plane });
    this.verifier_cap = new StructuredVerifierCapability();
    this.capability_bus =
      options.capabilityBus ??
      new CapabilityBus([
        this.observability,
        this.budget_cap,
        this.security_cap,
        this.compaction_cap,
        this.gateway_cap,
        this.policy_cap,
        this.verifier_cap,
      ]);
    const rawWebhookSecret = [
      options.webhookSecret,
      process.env["MEOWFLOW_WEBHOOK_SECRET"],
      process.env["MEOW_WEBHOOK_SECRET"],
      resolvedHmacSecret,
    ]
      .map((v) => (typeof v === "string" ? v.trim() : ""))
      .find((v) => v.length > 0);
    const isDev = isDevEnvironment(this.environment);
    const effectiveWebhookSecret = isDev
      ? rawWebhookSecret || DEFAULT_DEV_FLOW_HMAC_SECRET
      : rawWebhookSecret || "";
    if (!isDev) {
      validateProductionSecret(effectiveWebhookSecret, {
        fieldName: "MEOWFLOW_WEBHOOK_SECRET",
        environment: this.environment,
        minLength: 32,
      });
    }
    this.webhook_verifier = new WebhookHmacVerifier({
      secret: effectiveWebhookSecret,
      clock: this.env.clock,
      sqlitePath: this.sqlitePath,
      requireTimestamp: !isDev,
    });
    this.cron_guard = new AlwaysOnCronGuard({
      serverCredentialsConfigured: Boolean(process.env["MEOWFLOW_CRON_TOKEN"]),
      clock: this.env.clock,
      sqlitePath: this.sqlitePath,
    });
    this.stream_queue = new DurableStreamQueue({
      redisUrl: process.env["MEOWFLOW_REDIS_URL"] ?? null,
    });
    this.workflowGraph = options.workflowGraph ?? this.buildReferenceWorkflowGraph();
    this.workflows.set("default", this.workflowGraph);
    this.pre_router =
      options.preRouter ??
      new FourTierPreRouter({
        fallbackRoute: "default",
        escalationRoute: "default",
        feedbackQueue: new ReviewFeedbackQueue({ sqlitePath: this.sqlitePath }),
      });
    this.dispatcher =
      options.dispatcher ??
      new TieredWorkflowDispatcher({
        preRouter: this.pre_router,
        capabilityBus: this.capability_bus,
        observability: this.observability,
        defaultRoute: "default",
        defaultEscalationRoute: "default",
        env: this.env,
      });
    if (this.dispatcher.getTarget("default") === null) {
      this.dispatcher.register({
        route_id: "default",
        tier: WorkflowTier.L3_STATE_GRAPH,
        graph: this.workflowGraph,
        description: "Default durable reference StateGraph",
      });
    }
  }

  public async aclose(): Promise<void> {
    for (const ctrl of this.activeRunControllers.values()) {
      ctrl.aborted = true;
      ctrl.abortController.abort(new Error("MeowFlowService closing"));
    }
    if (this.backgroundTasks.size > 0) {
      await Promise.allSettled([...this.backgroundTasks]);
      this.backgroundTasks.clear();
    }
    if (this.chatAdapter !== null) {
      await this.chatAdapter.aclose();
      this.chatAdapter = null;
    }
    this.close();
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.aclose();
  }

  public [Symbol.dispose](): void {
    this.close();
  }

  private initSqlite(dbPath: string): void {
    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
    }
    const conn = new DatabaseSync(dbPath);
    if (dbPath !== ":memory:") {
      conn.exec("PRAGMA journal_mode = WAL;");
    }
    conn.exec("PRAGMA busy_timeout = 5000;");
    conn.exec(`
      CREATE TABLE IF NOT EXISTS svc_sessions (
          session_id TEXT PRIMARY KEY,
          payload TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS svc_runs (
          run_id TEXT PRIMARY KEY,
          payload TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS svc_run_events (
          run_id TEXT NOT NULL,
          seq INTEGER NOT NULL,
          payload TEXT NOT NULL,
          PRIMARY KEY (run_id, seq)
      );
      CREATE TABLE IF NOT EXISTS svc_a2a_tasks (
          task_id TEXT PRIMARY KEY,
          payload TEXT NOT NULL
      );
    `);
    this.db = conn;
    this.event_store.attachSqlite(conn);
    this.checkpointer = new SQLiteCheckpointer(dbPath, { clock: this.env.clock });

    const sessRows = conn.prepare("SELECT payload FROM svc_sessions").all() as Array<{
      payload: string;
    }>;
    for (const row of sessRows) {
      const parsed = JSON.parse(String(row.payload)) as SessionRecord;
      parsed.messages = (parsed.messages ?? []).map((m) => rehydrateMessage(m));
      this.sessions.set(parsed.session_id, parsed);
    }

    const runRows = conn.prepare("SELECT payload FROM svc_runs").all() as Array<{
      payload: string;
    }>;
    for (const row of runRows) {
      const parsed = JSON.parse(String(row.payload)) as RunStateRecord;
      this.runs.set(parsed.run_id, parsed);
    }

    this.event_store.loadFromSqlite();

    const a2aRows = conn.prepare("SELECT payload FROM svc_a2a_tasks").all() as Array<{
      payload: string;
    }>;
    for (const row of a2aRows) {
      const task = JSON.parse(String(row.payload)) as A2ATaskRecord;
      this.a2aTasks.set(task.task_id, task);
    }
  }

  private nextUniqueId(prefix: string, existing: Map<string, unknown>): string {
    let candidate = this.env.id_gen.nextId(prefix);
    while (existing.has(candidate)) {
      candidate = this.env.id_gen.nextId(prefix);
    }
    return candidate;
  }

  private saveSession(sess: SessionRecord): void {
    if (!this.db) return;
    this.db
      .prepare(
        "INSERT INTO svc_sessions(session_id, payload) VALUES (?, ?) " +
          "ON CONFLICT(session_id) DO UPDATE SET payload = excluded.payload",
      )
      .run(sess.session_id, JSON.stringify(sess));
  }

  private deleteSessionRow(sessionId: string): void {
    if (!this.db) return;
    this.db.prepare("DELETE FROM svc_sessions WHERE session_id = ?").run(sessionId);
  }

  private saveRun(rec: RunStateRecord): void {
    if (!this.db) return;
    this.db
      .prepare(
        "INSERT INTO svc_runs(run_id, payload) VALUES (?, ?) " +
          "ON CONFLICT(run_id) DO UPDATE SET payload = excluded.payload",
      )
      .run(rec.run_id, JSON.stringify(rec));
  }

  private saveEvent(evt: RunEvent): void {
    if (!this.db) return;
    this.db
      .prepare(
        "INSERT OR REPLACE INTO svc_run_events(run_id, seq, payload) VALUES (?, ?, ?)",
      )
      .run(evt.run_id, evt.seq, JSON.stringify(evt));
  }

  private saveA2a(task: A2ATaskRecord): void {
    if (!this.db) return;
    this.db
      .prepare(
        "INSERT INTO svc_a2a_tasks(task_id, payload) VALUES (?, ?) " +
          "ON CONFLICT(task_id) DO UPDATE SET payload = excluded.payload",
      )
      .run(task.task_id, JSON.stringify(task));
  }

  public close(): void {
    this.webhook_verifier.close();
    this.cron_guard.close();
    this.feedback_store.close();
    this.pre_router.feedback_queue.close();
    if (this.checkpointer !== null) {
      this.checkpointer.close();
      this.checkpointer = null;
    }
    if (this.db !== null) {
      this.db.close();
      this.db = null;
    }
  }

  public registerWorkflow(name: string, graph: CompiledGraph): void {
    const clean = name.trim();
    if (!clean) throw new Error("Workflow name must be non-empty");
    this.workflows.set(clean, graph);
    this.dispatcher.register({
      route_id: clean,
      tier: WorkflowTier.L3_STATE_GRAPH,
      graph,
    });
  }

  public registerTieredWorkflow(target: WorkflowTarget): void {
    this.dispatcher.register(target);
    if (target.tier === WorkflowTier.L3_STATE_GRAPH && target.graph) {
      this.workflows.set(target.route_id.trim(), target.graph);
    }
  }

  public listWorkflows(): string[] {
    const names = new Set<string>(this.workflows.keys());
    for (const t of this.dispatcher.listTargets()) {
      names.add(t.route_id);
    }
    return [...names].sort();
  }

  public routingRoiMetrics(): RoutingRoiSnapshot {
    return this.dispatcher.roiSnapshot();
  }

  public exportRoutingFeedbackJsonl(options: {
    principal: Principal;
    redactPii?: boolean;
  }): string {
    if (!options.principal.roles.includes("admin")) {
      throw new PolicyDeniedError("Admin role required to export routing feedback samples.", {
        ruleId: "ADMIN_RBAC_DENY",
      });
    }
    return this.pre_router.feedback_queue.exportTrainingJsonl({
      redactPii: options.redactPii ?? true,
    });
  }

  public resolveWorkflow(workflowName?: string | null): CompiledGraph {
    const name = (workflowName ?? "default").trim() || "default";
    const g = this.workflows.get(name);
    if (!g) {
      throw new NotFoundError(`Workflow '${name}' not found`);
    }
    return g;
  }

  public recordFeedback(options: {
    principal: Principal;
    traceId: string;
    score: number;
    kind?: FeedbackKind;
    runId?: string;
    reason?: string;
  }): TraceFeedbackRecord {
    if (options.runId) {
      this.getRun({ principal: options.principal, runId: options.runId });
    }
    const saved = this.feedback_store.record({
      traceId: options.traceId,
      score: options.score,
      kind: options.kind,
      runId: options.runId,
      tenantId: options.principal.tenant_id,
      reason: options.reason,
    });
    this.observability.recordFeedback({
      traceId: options.traceId,
      score: options.score,
      kind: options.kind,
      runId: options.runId,
      tenantId: options.principal.tenant_id,
      reason: options.reason,
    });
    return saved;
  }

  public exportRunReplay(options: {
    principal: Principal;
    runId: string;
    format?: "jsonl" | "html";
    contentMode?: "metadata_only" | "full";
  }): string {
    const rec = this.getRun({ principal: options.principal, runId: options.runId });
    const evts = this.getEventsAfter({ principal: options.principal, runId: options.runId, lastEventId: 0 });
    const steps: TrajectoryStepRecord[] = evts.map((ev, i) => {
      let kind: TrajectoryStepRecord["kind"] = "decision";
      if (
        ev.event_type === "failed" ||
        ev.event_type === "policy_denied" ||
        ev.event_type === "input_injection_blocked"
      ) {
        kind = "error";
      } else if (ev.event_type.includes("retry")) {
        kind = "retry";
      } else if (ev.event_type.includes("tool")) {
        kind = "tool_call";
      } else if (ev.event_type === "completed" || ev.event_type === "token_delta") {
        kind = "assistant";
      }
      return {
        step_index: i + 1,
        kind,
        name: ev.event_type,
        status: kind === "error" ? "error" : "ok",
        trace_id: rec.trace_id ?? "",
        content: JSON.stringify(ev.payload),
        failed: kind === "error" || kind === "retry",
        timestamp: ev.timestamp_utc,
        metadata: { seq: ev.seq, run_id: rec.run_id, workflow: rec.workflow_name ?? "default" },
      };
    });
    const mode = options.contentMode ?? "metadata_only";
    if ((options.format ?? "jsonl") === "html") {
      return exportTrajectoryReplayHtml(steps, {
        title: `MeowFlow Replay: ${rec.run_id}`,
        runId: rec.run_id,
        contentMode: mode,
      });
    }
    return exportTrajectoryJsonl(steps, { contentMode: mode });
  }

  public releaseBundle(
    options: {
      policySha256?: string;
      modelSnapshots?: Record<string, string>;
      promptRegistry?: { promptBundleSha256(): string } | null;
      verifyProduction?: boolean | null;
    } = {},
  ): ReleaseBundle {
    const effectiveSnapshots =
      options.modelSnapshots ??
      (this.configuredModelSnapshots
        ? { ...this.configuredModelSnapshots }
        : {
            frontier: this.gateway_cap.router.frontier_model[1],
            small: this.gateway_cap.router.small_model[1],
          });
    const bundle = createReleaseBundle({
      service: "MeowFlow",
      codeVersion: MEOWFLOW_VERSION,
      modelSnapshots: effectiveSnapshots,
      promptSha256:
        options.promptRegistry?.promptBundleSha256() ??
        sha256Hex({
          service: "MeowFlow",
          workflows: this.listWorkflows(),
          slots: this.capability_bus.capability_ids,
        }),
      skillsSha256: sha256Hex({ workflows: this.listWorkflows(), env: this.environment }),
      hooksSha256: sha256Hex({ capability_bus: this.capability_bus.capability_ids }),
      policySha256:
        options.policySha256 ||
        sha256Hex({
          capabilities: this.capability_bus.capability_ids,
          workflows: this.listWorkflows(),
        }),
      schemaVersion: "v1",
    });
    if (options.verifyProduction === true) {
      verifyReleaseBundlePinnedForProduction(bundle);
    }
    return bundle;
  }

  public runtimeScalingMetrics(): Record<string, unknown> {
    return {
      meowflow_in_flight_runs: this.activeRunControllers.size,
      meowflow_stream_queue_backlog: this.stream_queue.backlogCount,
      kill_switch_level: this.control_plane.level,
      degradation_level: this.gateway_cap.degradation_level,
    };
  }

  public subscribeRunEvents(runId: string, listener: (ev: RunEvent) => void): () => void {
    return this.event_store.subscribe(runId, (ev) => {
      if (ev !== null) listener(ev);
    });
  }

  public subscribeRunEventsWithClose(runId: string, listener: RunEventListener): () => void {
    return this.event_store.subscribe(runId, listener);
  }

  public emitUiCard(options: {
    principal: Principal;
    runId: string;
    card: Record<string, unknown>;
    strict?: boolean;
  }): { ok: boolean; warnings: string[]; surface: Record<string, unknown> } {
    this.getRun({ principal: options.principal, runId: options.runId });
    const validated = sanitizeAndValidateUiCard(options.card, { strict: options.strict ?? false });
    this.appendEvent(options.runId, "ui_card", validated);
    return validated;
  }

  public evaluateSlaTimers(options: { nowUtc?: Date; slaHours?: number } = {}): string[] {
    const nowMs = (options.nowUtc ?? this.env.clock.nowUtc()).getTime();
    const slaMs = Math.max(1, (options.slaHours ?? 24) * 3600 * 1000);
    const expiredRunIds: string[] = [];
    for (const rec of this.runs.values()) {
      if (
        rec.status === "interrupted" &&
        typeof rec.interrupted_at_ms === "number" &&
        nowMs - rec.interrupted_at_ms >= slaMs
      ) {
        const expiredTicket =
          rec.pending_interrupt && typeof rec.pending_interrupt["ticket_id"] === "string"
            ? rec.pending_interrupt["ticket_id"]
            : "";
        rec.status = "aborted";
        rec.pending_interrupt = null;
        this.saveRun(rec);
        const targetGraph = this.resolveWorkflow(rec.workflow_name);
        void targetGraph.runtime.markLineageBlocked({
          threadId: rec.run_id,
          reason: "SLA_TIMEOUT_FAIL_CLOSED_CANCEL",
        });
        if (this.onSlaCancel) {
          void this.onSlaCancel(rec.run_id, expiredTicket);
        }
        this.appendEvent(rec.run_id, "sla_expired_cancelled", {
          sla_hours: options.slaHours ?? 24,
          ticket_id: expiredTicket,
        });
        expiredRunIds.push(rec.run_id);
      }
    }
    return expiredRunIds;
  }

  public async aevaluateSlaTimers(
    options: { nowUtc?: Date; slaHours?: number } = {},
  ): Promise<string[]> {
    const nowMs = (options.nowUtc ?? this.env.clock.nowUtc()).getTime();
    const slaMs = Math.max(1, (options.slaHours ?? 24) * 3600 * 1000);
    const expiredRunIds: string[] = [];
    for (const rec of this.runs.values()) {
      if (
        rec.status === "interrupted" &&
        typeof rec.interrupted_at_ms === "number" &&
        nowMs - rec.interrupted_at_ms >= slaMs
      ) {
        const expiredTicket =
          rec.pending_interrupt && typeof rec.pending_interrupt["ticket_id"] === "string"
            ? rec.pending_interrupt["ticket_id"]
            : "";
        rec.status = "aborted";
        rec.pending_interrupt = null;
        this.saveRun(rec);
        const targetGraph = this.resolveWorkflow(rec.workflow_name);
        await targetGraph.runtime.markLineageBlocked({
          threadId: rec.run_id,
          reason: "SLA_TIMEOUT_FAIL_CLOSED_CANCEL",
        });
        if (this.onSlaCancel) {
          await this.onSlaCancel(rec.run_id, expiredTicket);
        }
        this.appendEvent(rec.run_id, "sla_expired_cancelled", {
          sla_hours: options.slaHours ?? 24,
          ticket_id: expiredTicket,
        });
        expiredRunIds.push(rec.run_id);
      }
    }
    return expiredRunIds;
  }

  // --- Dual-Mode Atomic Component SDK ---
  public listCapabilities(): readonly string[] {
    return this.capability_bus.capability_ids;
  }

  public async componentGuard(options: {
    text: string;
    principal: Principal;
  }): Promise<{ allowed: boolean; sanitized_text: string; reason: string }> {
    const ctx = new RunContext({
      runId: this.env.id_gen.nextId("cmp"),
      threadId: "component_guard",
      principal: options.principal,
      deps: null,
      env: this.env,
    });
    const msg = createMessage({
      message_id: this.env.id_gen.nextId("m"),
      role: "user",
      content: options.text,
    });
    try {
      const [out] = await this.security_cap.onInput(ctx, [msg]);
      const scrubbed = this.security_cap.scrubber.scrub(out?.content ?? "");
      return { allowed: true, sanitized_text: scrubbed, reason: "ok" };
    } catch (err) {
      if (err instanceof PolicyDeniedError) {
        return { allowed: false, sanitized_text: "[BLOCKED]", reason: err.message };
      }
      throw err;
    }
  }

  public async componentPolicyCheck(options: {
    toolName: string;
    arguments?: Record<string, unknown>;
    permissionTier?: PermissionTier;
    principal: Principal;
    surface?: "tool" | "ptc" | "subagent" | "skill" | "browser";
  }): Promise<{ action: "allow" | "ask" | "deny" | "modify_input"; rule_id: string; reason: string }> {
    const spec = new ToolSpec({
      name: options.toolName,
      description: `Policy check for ${options.toolName}`,
      permission_tier: options.permissionTier ?? PermissionTier.L1_REVERSIBLE_WRITE,
      strict: false,
    });
    const toolReq = createToolExecutionRequest({
      call: createToolCall({
        call_id: this.env.id_gen.nextId("chk"),
        name: options.toolName,
        arguments: options.arguments ?? {},
      }),
      spec,
      surface: options.surface ?? "tool",
    });
    try {
      this.control_plane.assertToolAllowed(options.toolName, spec.permission_tier);
      this.policy_cap.trust_ladder.assertPermitted(options.principal, spec.permission_tier);
    } catch (err) {
      if (err instanceof PolicyDeniedError) {
        return {
          action: "deny",
          rule_id: err.error_code ?? "POLICY_DENIED",
          reason: err.message,
        };
      }
      throw err;
    }
    const localDecision = this.policy_cap.local_engine.evaluate({
      toolReq,
      principal: options.principal,
    });
    return {
      action: localDecision.action,
      rule_id: localDecision.rule_id,
      reason: localDecision.reason,
    };
  }

  public componentCompact(options: {
    messages: readonly Message[];
    targetMessages?: number;
  }): {
    original_count: number;
    compacted_count: number;
    estimated_tokens: number;
    messages: Message[];
  } {
    const target = Math.max(1, options.targetMessages ?? this.compaction_cap.snip_target_messages);
    const compacted = projectToolPairClosure(options.messages, { targetCount: target });
    return {
      original_count: options.messages.length,
      compacted_count: compacted.length,
      estimated_tokens: this.compaction_cap.estimateTokens(compacted),
      messages: compacted,
    };
  }

  public componentRoute(options: {
    query: string;
    classifierScores?: readonly (readonly [string, number])[] | null;
    degradationLevel?: DegradationLevel;
  }): RouteDecision {
    return this.gateway_cap.router.route({
      query: options.query,
      classifierScores: options.classifierScores ?? null,
      degradationLevel: options.degradationLevel ?? this.gateway_cap.degradation_level,
    });
  }

  public componentBudgetEstimate(options: {
    model: string;
    estimatedInputTokens: number;
    maxOutputTokens: number;
    isBatch?: boolean;
  }): { model: string; worst_case_usd: string; worst_case_usd_exact: string; is_batch: boolean } {
    if (!Number.isFinite(options.estimatedInputTokens) || options.estimatedInputTokens < 0) {
      throw new RangeError(
        `estimatedInputTokens must be a finite non-negative number, got ${String(options.estimatedInputTokens)}`,
      );
    }
    if (!Number.isFinite(options.maxOutputTokens) || options.maxOutputTokens < 0) {
      throw new RangeError(
        `maxOutputTokens must be a finite non-negative number, got ${String(options.maxOutputTokens)}`,
      );
    }
    const pricing = ModelPricingRegistry.default();
    const price = pricing.get(options.model);
    const worst = price.worstCaseCost({
      estimatedInputTokens: Math.trunc(options.estimatedInputTokens),
      maxOutputTokens: Math.trunc(options.maxOutputTokens),
      isBatch: options.isBatch ?? false,
    });
    return {
      model: options.model,
      worst_case_usd: formatRationalFixed(worst, 6),
      worst_case_usd_exact: worst.toString(),
      is_batch: Boolean(options.isBatch),
    };
  }

  public componentVerify(options: {
    text: string;
    expectedKeys?: readonly string[];
    requiredSubstrings?: readonly string[];
  }): { ok: boolean; errors: string[]; parsed: Record<string, unknown> | null } {
    const errors: string[] = [];
    let parsed: Record<string, unknown> | null = null;
    if (options.expectedKeys && options.expectedKeys.length > 0) {
      try {
        const trimmed = options.text.trim();
        const fence = /```(?:json)?\s*([\s\S]*?)\s*```/i.exec(trimmed);
        const raw = JSON.parse(fence ? (fence[1] ?? "").trim() : trimmed) as unknown;
        if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
          errors.push("Expected JSON object output");
        } else {
          parsed = raw as Record<string, unknown>;
          for (const key of options.expectedKeys) {
            if (!(key in parsed)) {
              errors.push(`Missing required key '${key}'`);
            }
          }
        }
      } catch (err) {
        errors.push(`Invalid JSON: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
    for (const sub of options.requiredSubstrings ?? []) {
      if (!options.text.includes(sub)) {
        errors.push(`Missing required substring '${sub}'`);
      }
    }
    return { ok: errors.length === 0, errors, parsed };
  }

  private buildReferenceWorkflowGraph(): CompiledGraph {
    const schema = new StateSchema([
      new LastValue("query", ""),
      new LastValue("tenant_id", "tenant_default"),
      new LastValue("requires_approval", false),
      new LastValue("approval_decision", "auto"),
      new LastValue("assignment_version", 1),
      new LastValue("plan_hash", ""),
      new LastValue("human_response", ""),
      new LastValue("edited_args", null),
      new LastValue("answer", ""),
      new Topic("trace", { accumulate: true }),
    ]);

    const intake = async (
      state: Record<string, unknown>,
      _ctx: NodeContext,
    ): Promise<Record<string, unknown>> => {
      const q = String(state["query"] ?? "");
      const lower = q.toLowerCase();
      const needsHitl = [
        "approve",
        "approval",
        "requires_approval",
        "需要审批",
        "发起审批",
      ].some((k) => lower.includes(k));
      return { requires_approval: needsHitl, trace: ["intake"] };
    };

    const routeAfterIntake = (state: Record<string, unknown>): string =>
      state["requires_approval"] ? "approval_gate" : "execute";

    const approvalGate = async (
      state: Record<string, unknown>,
      ctx: NodeContext,
    ): Promise<Record<string, unknown>> => {
      const payload = {
        action: "workflow_high_risk_commit",
        tool_name: "workflow_high_risk_commit",
        args: {
          query: state["query"] ?? "",
          tenant_id: state["tenant_id"] ?? "",
        },
        query: state["query"] ?? "",
        tenant_id: state["tenant_id"] ?? "",
      };
      const curVer = Math.max(1, Math.trunc(Number(state["assignment_version"] ?? 1)));
      const initialPlanHash = sha256Hex(payload);
      const cmd = ctx.interrupt(payload, {
        actionDigest: initialPlanHash,
        assignmentVersion: curVer,
        planHash: initialPlanHash,
      });
      const decision = String(cmd.decision);
      const humanResp = String(cmd.response_text || cmd.reason || "");
      const editedArgs = cmd.edited_arguments;
      const updatedQuery =
        editedArgs && typeof editedArgs["query"] === "string"
          ? editedArgs["query"]
          : String(state["query"] ?? "");
      const updates: Record<string, unknown> = {
        query: updatedQuery,
        approval_decision: decision,
        human_response: humanResp,
        edited_args: editedArgs ? { ...editedArgs } : null,
        plan_hash: initialPlanHash,
        trace: [`approval_gate:${decision}`],
      };
      if (cmd.decision === ApprovalDecisionType.EDIT) {
        updates["plan_hash"] = sha256Hex({ ...payload, ...(editedArgs ?? {}) });
      } else if (cmd.decision === ApprovalDecisionType.REJECT) {
        updates["assignment_version"] = curVer + 1;
      }
      return updates;
    };

    const execute = async (
      state: Record<string, unknown>,
      ctx: NodeContext,
    ): Promise<Record<string, unknown>> => {
      const decision = String(state["approval_decision"] ?? "auto");
      const query = String(state["query"] ?? "");
      const tenant = String(state["tenant_id"] ?? "tenant_default");
      if (decision === "reject" || decision === "rejected") {
        return {
          answer: `Workflow execution halted: approval rejected for tenant '${tenant}'.`,
          trace: ["execute:rejected"],
        };
      }
      if (decision === "respond") {
        const humanReply = String(state["human_response"] ?? "").trim();
        return {
          answer: humanReply,
          trace: ["execute:human_responded_skipped_tool"],
        };
      }
      const activeVendor = resolveVendorAdapterProvider();
      if (activeVendor !== "scripted") {
        if (this.chatAdapter === null) {
          this.chatAdapter = createModelAdapter(
            activeVendor,
            VendorAdapterConfig.fromEnv({ provider: activeVendor }),
          );
        }
        const res = await this.chatAdapter.completeUnified({
          messages: [
            { role: "system", content: "You are a concise enterprise workflow assistant." },
            { role: "user", content: query },
          ],
          signal: ctx.signal,
        });
        if (res.stop_reason === "refusal" || res.stop_reason === "content_filter" || res.refusal) {
          return {
            answer: "[BLOCKED_OUTPUT:MODEL_REFUSAL] Upstream model refused request.",
            trace: [`execute:${activeVendor}_refused`],
          };
        }
        return { answer: res.content, trace: [`execute:${activeVendor}`] };
      }
      return {
        answer: `Workflow completed (${decision}) for tenant '${tenant}': ${query}`,
        trace: ["execute:local"],
      };
    };

    const g = new StateGraph(schema);
    g.addNode("intake", intake);
    g.addNode("approval_gate", approvalGate);
    g.addNode("execute", execute);
    g.addEdge(START, "intake");
    g.addConditionalEdges("intake", routeAfterIntake);
    g.addEdge("approval_gate", "execute");
    g.addEdge("execute", END);
    return g.compile({ env: this.env, runtime: this.checkpointer });
  }

  private appendEvent(
    runId: string,
    eventType: string,
    payload: Record<string, unknown>,
  ): RunEvent {
    const evt = createRunEvent({
      seq: this.event_store.nextSeq(runId),
      run_id: runId,
      event_type: eventType,
      timestamp_utc: this.env.clock.nowUtc(),
      payload,
    });
    return this.event_store.append(evt);
  }

  // --- Session Browser 5 Primitives (+ Checkpointer Fork & Soft-Delete Consistency) ---
  private getSessionChecked(
    principal: Principal,
    sessionId: string,
    options: { allowHidden?: boolean } = {},
  ): SessionRecord {
    const sess = this.sessions.get(sessionId);
    if (!sess || sess.tenant_id !== principal.tenant_id) {
      throw new NotFoundError(`Session '${sessionId}' not found`);
    }
    if (!options.allowHidden && sess.tags.includes("__hidden")) {
      throw new NotFoundError(`Session '${sessionId}' is soft-deleted`);
    }
    return sess;
  }

  public listSessions(options: {
    principal: Principal;
    includeHidden?: boolean;
  }): SessionRecord[] {
    return [...this.sessions.values()]
      .filter(
        (s) =>
          s.tenant_id === options.principal.tenant_id &&
          (options.includeHidden || !s.tags.includes("__hidden")),
      )
      .map(cloneSession);
  }

  public getSessionMessages(options: {
    principal: Principal;
    sessionId: string;
  }): Message[] {
    const sess = this.getSessionChecked(options.principal, options.sessionId);
    return sess.messages.map((m) => createMessage({ ...m }));
  }

  public renameSession(options: {
    principal: Principal;
    sessionId: string;
    title?: string | null;
    tags?: string[] | null;
  }): SessionRecord {
    assertWriteScope(options.principal, "rename_session");
    const sess = this.getSessionChecked(options.principal, options.sessionId);
    if (options.title != null) sess.title = options.title;
    if (options.tags != null) sess.tags = [...options.tags];
    this.saveSession(sess);
    return cloneSession(sess);
  }

  public restoreSession(options: {
    principal: Principal;
    sessionId: string;
  }): SessionRecord {
    assertWriteScope(options.principal, "restore_session");
    const sess = this.getSessionChecked(options.principal, options.sessionId, {
      allowHidden: true,
    });
    sess.tags = sess.tags.filter((t) => t !== "__hidden");
    this.saveSession(sess);
    return cloneSession(sess);
  }

  private buildForkedSessionRecord(options: {
    src: SessionRecord;
    principal: Principal;
    upToMessageId?: string | null;
    checkpointThreadId?: string | null;
  }): SessionRecord {
    const copiedMsgs: Message[] = [];
    let found = options.upToMessageId == null;
    for (const msg of options.src.messages) {
      copiedMsgs.push(
        createMessage({
          ...msg,
          message_id: this.env.id_gen.nextId("fmsg"),
        }),
      );
      if (options.upToMessageId != null && msg.message_id === options.upToMessageId) {
        found = true;
        break;
      }
    }
    if (!found) {
      throw new NotFoundError(
        `Message '${options.upToMessageId}' not found in session '${options.src.session_id}'`,
      );
    }
    const newId = this.nextUniqueId("sess", this.sessions);
    return {
      session_id: newId,
      tenant_id: options.src.tenant_id,
      user_id: options.principal.user_id,
      title: `${options.src.title} (fork)`,
      tags: options.src.tags.filter((t) => t !== "__hidden"),
      messages: copiedMsgs,
      latest_run_id: options.src.latest_run_id ?? null,
      checkpoint_thread_id: options.checkpointThreadId ?? null,
      ...(options.src.workflow_name !== undefined
        ? { workflow_name: options.src.workflow_name }
        : {}),
    };
  }

  public forkSession(options: {
    principal: Principal;
    sourceSessionId: string;
    upToMessageId?: string | null;
  }): SessionRecord {
    assertWriteScope(options.principal, "fork_session");
    const src = this.getSessionChecked(options.principal, options.sourceSessionId);
    const forked = this.buildForkedSessionRecord({
      src,
      principal: options.principal,
      upToMessageId: options.upToMessageId,
      checkpointThreadId: src.checkpoint_thread_id ?? null,
    });
    setBoundedMap(this.sessions, forked.session_id, forked);
    this.saveSession(forked);
    return cloneSession(forked);
  }

  public async aforkSession(options: {
    principal: Principal;
    sourceSessionId: string;
    upToMessageId?: string | null;
    upToCheckpointId?: string | null;
    workflowName?: string | null;
  }): Promise<SessionRecord> {
    assertWriteScope(options.principal, "fork_session");
    const src = this.getSessionChecked(options.principal, options.sourceSessionId);
    const forked = this.buildForkedSessionRecord({
      src,
      principal: options.principal,
      upToMessageId: options.upToMessageId,
    });
    const srcThread = src.checkpoint_thread_id || src.latest_run_id || null;
    const inferredWorkflowName =
      options.workflowName ??
      (src.latest_run_id ? this.runs.get(src.latest_run_id)?.workflow_name : undefined) ??
      src.workflow_name ??
      "default";
    forked.workflow_name = inferredWorkflowName;
    const targetGraph = this.resolveWorkflow(inferredWorkflowName);
    if (srcThread) {
      const targetThread = `fork_${forked.session_id}`;
      try {
        await targetGraph.afork({
          sourceThreadId: srcThread,
          targetThreadId: targetThread,
          upToCheckpointId: options.upToCheckpointId ?? null,
        });
        forked.checkpoint_thread_id = targetThread;
      } catch {
        forked.checkpoint_thread_id = null;
      }
    }
    setBoundedMap(this.sessions, forked.session_id, forked);
    this.saveSession(forked);
    return cloneSession(forked);
  }

  public deleteSession(options: {
    principal: Principal;
    sessionId: string;
    hardDelete?: boolean;
  }): boolean {
    assertWriteScope(options.principal, "delete_session");
    const sess = this.sessions.get(options.sessionId);
    if (!sess || sess.tenant_id !== options.principal.tenant_id) {
      return false;
    }
    if (options.hardDelete) {
      this.sessions.delete(options.sessionId);
      this.deleteSessionRow(options.sessionId);
      return true;
    }
    if (!sess.tags.includes("__hidden")) {
      sess.tags.push("__hidden");
    }
    this.saveSession(sess);
    return true;
  }

  // --- Runs, Session Double Texting, >15s Async Card, HITL Resume, SSE Replay, Abort & Steer ---
  public async astartRun(options: {
    principal: Principal;
    query: string;
    sessionId?: string | null;
    workflowName?: string | null;
    doubleTexting?: DoubleTextingStrategy;
    triggerSource?: string;
    resumeFrom?: string | null;
    traceparent?: string | null;
    waitTimeoutSeconds?: number | null;
  }): Promise<RunStateRecord> {
    assertWriteScope(options.principal, "start_run");
    this.control_plane.assertModelAllowed();
    const existingSess = options.sessionId ? this.sessions.get(options.sessionId) : undefined;
    try {
      assertPrCiFreshSession({
        triggerSource: options.triggerSource ?? "interactive",
        sessionId: options.sessionId ?? null,
        resumeFrom: options.resumeFrom ?? null,
        hasPriorMessages: Boolean(existingSess && existingSess.messages.length > 0),
      });
    } catch (err) {
      if (err instanceof PrCiResumeForbiddenError) {
        throw new PolicyDeniedError(err.message, { ruleId: "PR_CI_SESSION_RESUME_FORBIDDEN" });
      }
      throw err;
    }
    const wfName = (options.workflowName ?? "default").trim() || "default";
    const useTieredDispatcher =
      wfName === "auto" ||
      (!this.workflows.has(wfName) && this.dispatcher.getTarget(wfName) !== null);
    const targetGraph = useTieredDispatcher ? null : this.resolveWorkflow(wfName);
    const sid = options.sessionId || this.nextUniqueId("sess", this.sessions);
    let sess = this.sessions.get(sid);
    if (!sess) {
      sess = {
        session_id: sid,
        tenant_id: options.principal.tenant_id,
        user_id: options.principal.user_id,
        title: options.query.slice(0, 40),
        tags: [],
        messages: [],
      };
      setBoundedMap(this.sessions, sid, sess);
    } else if (sess.tenant_id !== options.principal.tenant_id) {
      throw new PolicyDeniedError("Cross-tenant session access denied.", {
        ruleId: "TENANT_ISOLATION",
      });
    } else if (sess.tags.includes("__hidden")) {
      throw new NotFoundError(`Session '${sid}' is soft-deleted`);
    }

    const dtStrategy = options.doubleTexting ?? DoubleTextingStrategy.REJECT;
    const mergedPriorQueries: string[] = [];
    const rollbackMsgIds: string[] = [];
    let effectiveQuery = options.query;
    let controller: ActiveRunController | null = null;
    let runId = "";
    let userMsgId = "";

    while (true) {
      const existing = this.activeSessionRuns.get(sid);
      if (existing && !existing.done) {
        if (dtStrategy === DoubleTextingStrategy.REJECT) {
          throw new WorkflowBlockedError(
            `Double texting rejected: session '${sid}' already running '${existing.runId}'.`,
          );
        }
        if (dtStrategy === DoubleTextingStrategy.INTERRUPT) {
          existing.aborted = true;
          existing.abortController.abort(new Error("Interrupted by new session turn"));
          await existing.donePromise;
        } else if (dtStrategy === DoubleTextingStrategy.ENQUEUE) {
          await existing.donePromise;
        } else if (dtStrategy === DoubleTextingStrategy.ROLLBACK) {
          if (existing.userMsgId) rollbackMsgIds.push(existing.userMsgId);
          existing.aborted = true;
          existing.abortController.abort(new Error("Rolled back by new session turn"));
          await existing.donePromise;
        } else if (dtStrategy === DoubleTextingStrategy.ROLLBACK_MERGE) {
          if (existing.query) mergedPriorQueries.push(existing.query);
          if (existing.userMsgId) rollbackMsgIds.push(existing.userMsgId);
          existing.aborted = true;
          existing.abortController.abort(new Error("Rollback-merged by new session turn"));
          await existing.donePromise;
        }
        continue;
      }
      if (rollbackMsgIds.length > 0) {
        const dropSet = new Set(rollbackMsgIds);
        sess.messages = sess.messages.filter((m) => !dropSet.has(m.message_id));
      }
      if (mergedPriorQueries.length > 0) {
        effectiveQuery = [...mergedPriorQueries, options.query].join("\n");
      }
      runId = this.nextUniqueId("run", this.runs);
      userMsgId = this.env.id_gen.nextId("msg");
      let resolveDone!: () => void;
      const donePromise = new Promise<void>((res) => {
        resolveDone = res;
      });
      const created: ActiveRunController = {
        runId,
        sessionId: sid,
        abortController: new AbortController(),
        steerQueue: [],
        aborted: false,
        done: false,
        donePromise,
        markDone: () => {
          if (!created.done) {
            created.done = true;
            resolveDone();
          }
        },
        query: effectiveQuery,
        userMsgId,
      };
      controller = created;
      this.activeRunControllers.set(runId, created);
      this.activeSessionRuns.set(sid, created);
      break;
    }

    const activeCtrl = controller!;
    const parsedTp = parseW3cTraceparent(options.traceparent);
    const runTid = parsedTp ? parsedTp[0] : sha256Hex(`meowflow:${runId}:${sid}`).slice(0, 32);
    const runSid = sha256Hex(`meowflow:${runId}:span`).slice(0, 16);
    const runTp = formatW3cTraceparent(runTid, runSid, { sampled: true });
    const userMsg = createMessage({
      message_id: userMsgId,
      role: "user",
      content: effectiveQuery,
    });
    sess.messages.push(userMsg);
    sess.latest_run_id = runId;
    sess.checkpoint_thread_id = runId;
    sess.workflow_name = wfName;
    this.saveSession(sess);

    const runningRec: RunStateRecord = {
      run_id: runId,
      session_id: sid,
      tenant_id: options.principal.tenant_id,
      workflow_name: wfName,
      requester_user_id: options.principal.user_id,
      status: "running",
      answer: "",
      steers: [],
      checkpoint_id: null,
      pending_interrupt: null,
      async_task_card: null,
      interrupted_at_ms: null,
      executed_nodes: [],
      trace_id: runTid,
      traceparent: runTp,
    };
    setBoundedMap(this.runs, runId, runningRec);
    this.saveRun(runningRec);
    this.appendEvent(runId, "run_started", {
      session_id: sid,
      workflow_name: wfName,
      query: effectiveQuery,
    });

    const rtCtx = new RuntimeContext(
      {},
      {
        tenantId: options.principal.tenant_id,
        principal: options.principal,
        streamWriter: (evType, evPayload) => {
          this.appendEvent(runId, evType, evPayload);
        },
        metadata: {
          traceparent: runTp,
          trigger_source: options.triggerSource ?? "interactive",
        },
      },
    );

    const executeGraphRun = async (): Promise<RunStateRecord> => {
      let resStatus = "completed";
      let resCheckpointId: string | null = null;
      let resPending: Record<string, unknown> | null = null;
      let resAnswer = "";
      let executedNodes: string[] = [];
      try {
        if (useTieredDispatcher) {
          const dispRes = await this.dispatcher.adispatch({
            query: effectiveQuery,
            principal: options.principal,
            threadId: runId,
            runId,
            context: {
              trigger_source: options.triggerSource ?? "interactive",
              session_id: sid,
            },
            explicitRoute: wfName === "auto" ? null : wfName,
            runtimeContext: rtCtx,
            signal: activeCtrl.abortController.signal,
            steerQueue: activeCtrl.steerQueue,
            doubleTexting: dtStrategy,
            traceparent: runTp,
          });
          resStatus = dispRes.status;
          resCheckpointId = dispRes.checkpoint_id;
          resPending = dispRes.pending_interrupt;
          resAnswer = dispRes.answer;
          executedNodes = [...dispRes.executed_nodes];
          runningRec.workflow_name = dispRes.route_id;
        } else {
          const graphRes = await targetGraph!.ainvoke(
            { query: effectiveQuery, tenant_id: options.principal.tenant_id },
            {
              threadId: runId,
              ownerId: options.principal.user_id,
              doubleTexting: dtStrategy,
              signal: activeCtrl.abortController.signal,
              steerQueue: activeCtrl.steerQueue,
              runtimeContext: rtCtx,
            },
          );
          resStatus = graphRes.status;
          resCheckpointId = graphRes.checkpoint_id;
          resPending = graphRes.pending_interrupt;
          resAnswer = String(graphRes.state["answer"] ?? "");
          const rawTrace = graphRes.state["trace"];
          executedNodes = Array.isArray(rawTrace) ? rawTrace.map(String) : [];
        }
      } catch (err) {
        runningRec.status = activeCtrl.aborted ? "aborted" : "failed";
        this.saveRun(runningRec);
        if (!activeCtrl.aborted) {
          this.appendEvent(runId, "failed", {
            error: err instanceof Error ? err.message : String(err),
          });
        }
        throw err;
      } finally {
        activeCtrl.markDone();
        if (this.activeRunControllers.get(runId) === activeCtrl) {
          this.activeRunControllers.delete(runId);
        }
        if (this.activeSessionRuns.get(sid) === activeCtrl) {
          this.activeSessionRuns.delete(sid);
        }
      }

      if (resStatus === "aborted" || activeCtrl.aborted) {
        const wasAborted = runningRec.status === "aborted";
        runningRec.status = "aborted";
        runningRec.checkpoint_id = resCheckpointId;
        runningRec.pending_interrupt = null;
        runningRec.executed_nodes = executedNodes;
        this.saveRun(runningRec);
        if (!wasAborted) {
          this.appendEvent(runId, "aborted", { checkpoint_id: resCheckpointId });
        }
        return cloneRun(runningRec);
      }

      if (resStatus === "interrupted" && resPending !== null) {
        const safePending = buildSafeApprovalCard({ ...resPending }, {
          piiGateway: this.security_cap.pii_gateway,
          roles: [],
        });
        runningRec.status = "interrupted";
        runningRec.answer = "";
        runningRec.checkpoint_id = resCheckpointId;
        runningRec.pending_interrupt = buildSafeApprovalCard({ ...resPending });
        runningRec.interrupted_at_ms = this.env.clock.nowUtc().getTime();
        runningRec.executed_nodes = executedNodes;
        this.saveRun(runningRec);
        this.appendEvent(runId, "approval_required", safePending);
        this.event_store.closeSubscribers(runId);
        return cloneRun(runningRec);
      }

      const answerText = resAnswer;
      const asstMsg = createMessage({
        message_id: this.env.id_gen.nextId("msg"),
        role: "assistant",
        content: answerText,
      });
      sess.messages.push(asstMsg);
      this.saveSession(sess);

      runningRec.status = "completed";
      runningRec.answer = answerText;
      runningRec.checkpoint_id = resCheckpointId;
      runningRec.pending_interrupt = null;
      runningRec.executed_nodes = executedNodes;
      this.saveRun(runningRec);
      this.appendEvent(runId, "token_delta", { delta: answerText });
      this.appendEvent(runId, "completed", {
        answer: answerText,
        checkpoint_id: resCheckpointId,
      });
      return cloneRun(runningRec);
    };

    const bgPromise = executeGraphRun();
    this.backgroundTasks.add(bgPromise);
    void bgPromise.then(
      () => {
        this.backgroundTasks.delete(bgPromise);
      },
      () => {
        this.backgroundTasks.delete(bgPromise);
      },
    );

    const promoSeconds =
      options.waitTimeoutSeconds !== undefined && options.waitTimeoutSeconds !== null
        ? Number(options.waitTimeoutSeconds)
        : this.asyncPromotionSeconds;

    if (promoSeconds > 0) {
      let timer: ReturnType<typeof setTimeout> | undefined;
      const raceOut = await Promise.race<
        | { readonly kind: "done"; readonly value: RunStateRecord }
        | { readonly kind: "timeout" }
      >([
        bgPromise.then((value) => ({ kind: "done" as const, value })),
        new Promise<{ readonly kind: "timeout" }>((resolve) => {
          timer = setTimeout(() => resolve({ kind: "timeout" }), Math.max(1, promoSeconds * 1000));
        }),
      ]).finally(() => {
        if (timer !== undefined) clearTimeout(timer);
      });

      if (raceOut.kind === "done") {
        return raceOut.value;
      }

      const rawCard = buildAsyncTaskCard({
        taskId: runId,
        title: `Workflow ${wfName}: ${effectiveQuery.slice(0, 80)}`,
        elapsedSeconds: promoSeconds,
        statusUrl: `/v1/runs/${runId}`,
        streamUrl: `/v1/runs/${runId}/stream`,
        cancellable: true,
      });
      const validated = sanitizeAndValidateUiCard(rawCard);
      runningRec.async_task_card = validated.surface;
      this.saveRun(runningRec);
      this.appendEvent(runId, "async_task_card", {
        run_id: runId,
        card: validated.surface,
        elapsed_seconds: promoSeconds,
      });
      return cloneRun(runningRec);
    }

    return await bgPromise;
  }

  public async aresumeRun(options: {
    principal: Principal;
    runId: string;
    ticketId: string;
    decision: "approve" | "approved" | "edit_and_approve" | "reject" | "rejected" | "respond";
    reason?: string;
    responseText?: string | null;
    editedArgs?: Record<string, unknown> | null;
    actionDigest?: string | null;
    assignmentVersion?: number | null;
    allowSelfApproval?: boolean;
  }): Promise<RunStateRecord> {
    assertWriteScope(options.principal, "resume_run");
    if (
      options.principal.roles.length > 0 &&
      options.principal.roles.every((r) => r === "viewer")
    ) {
      throw new PolicyDeniedError("Viewer role cannot approve or resume workflow interrupts.", {
        ruleId: "APPROVER_ROLE_REQUIRED",
      });
    }
    this.control_plane.assertModelAllowed();
    const rec = this.runs.get(options.runId);
    if (!rec || rec.tenant_id !== options.principal.tenant_id) {
      throw new NotFoundError(`Run '${options.runId}' not found`);
    }
    if (rec.status !== "interrupted" || rec.pending_interrupt === null) {
      throw new PolicyDeniedError(`Run '${options.runId}' has no pending interrupt`, {
        ruleId: "NO_PENDING_INTERRUPT",
      });
    }
    if (this.enforceApproverSod) {
      const hasApproverRole =
        options.principal.roles.includes("approver") ||
        options.principal.roles.includes("admin");
      if (!hasApproverRole) {
        throw new PolicyDeniedError(
          `Principal '${options.principal.user_id}' lacks 'approver' or 'admin' role to resume interrupt.`,
          { ruleId: "APPROVER_ROLE_REQUIRED" },
        );
      }
      if (
        !options.allowSelfApproval &&
        rec.requester_user_id &&
        options.principal.user_id &&
        rec.requester_user_id === options.principal.user_id
      ) {
        throw new PolicyDeniedError(
          "Segregation of Duties violation: requester cannot approve their own workflow interrupt.",
          { ruleId: "SOD_SELF_APPROVAL_DENY" },
        );
      }
    }

    // Locate exact target interrupt matching options.ticketId (supporting parallel_interrupts / all_interrupts)
    const findTargetInterrupt = (
      pending: Record<string, unknown>,
      ticketId: string,
    ): Record<string, unknown> | null => {
      if (String(pending["ticket_id"] ?? "") === ticketId) {
        return pending;
      }
      for (const listKey of ["parallel_interrupts", "all_interrupts"] as const) {
        const list = pending[listKey];
        if (Array.isArray(list)) {
          for (const item of list) {
            if (
              item !== null &&
              typeof item === "object" &&
              !Array.isArray(item) &&
              String((item as Record<string, unknown>)["ticket_id"] ?? "") === ticketId
            ) {
              return item as Record<string, unknown>;
            }
          }
        }
      }
      return null;
    };

    const targetInterrupt = findTargetInterrupt(rec.pending_interrupt, options.ticketId);
    if (targetInterrupt === null) {
      throw new PolicyDeniedError(
        `Ticket '${options.ticketId}' does not match any pending interrupt on run '${options.runId}'.`,
        { ruleId: "TICKET_NOT_FOUND" },
      );
    }

    const expectedVer = Math.max(
      1,
      Math.trunc(Number(targetInterrupt["assignment_version"] ?? 1)),
    );
    const effAssignmentVer =
      options.assignmentVersion !== undefined && options.assignmentVersion !== null
        ? Math.trunc(options.assignmentVersion)
        : expectedVer;
    if (effAssignmentVer !== expectedVer) {
      throw new WorkflowBlockedError(
        `STALE_APPROVAL_ASSIGNMENT_VERSION: ticket '${options.ticketId}' expects ` +
          `assignment_version=${expectedVer}, got ${effAssignmentVer}.`,
      );
    }

    const expectedDigest = String(targetInterrupt["action_digest"] ?? "");
    const basePayload =
      targetInterrupt["payload"] !== null &&
      typeof targetInterrupt["payload"] === "object" &&
      !Array.isArray(targetInterrupt["payload"])
        ? { ...(targetInterrupt["payload"] as Record<string, unknown>) }
        : {};
    const targetToolName = String(
      targetInterrupt["tool_name"] ??
        basePayload["tool_name"] ??
        basePayload["action"] ??
        targetInterrupt["node_name"] ??
        "",
    );

    let effectiveResponse: string | null = null;
    let editedArguments: Record<string, unknown> | null = null;
    let mergedPayload: Record<string, unknown> | null = null;
    let normDecision: ApprovalDecisionType;
    if (options.decision === "respond") {
      effectiveResponse = (options.responseText || options.reason || "").trim();
      if (!effectiveResponse) {
        throw new PolicyDeniedError("Decision 'respond' requires non-empty response_text.", {
          ruleId: "HUMAN_RESPONSE_REQUIRED",
        });
      }
      normDecision = ApprovalDecisionType.RESPOND;
    } else if (options.decision === "edit_and_approve") {
      if (
        !options.editedArgs ||
        typeof options.editedArgs !== "object" ||
        Array.isArray(options.editedArgs)
      ) {
        throw new PolicyDeniedError(
          "Decision 'edit_and_approve' requires an edited_args object.",
          { ruleId: "EDITED_ARGS_REQUIRED" },
        );
      }
      editedArguments = { ...options.editedArgs };
      mergedPayload = { ...basePayload, ...editedArguments };
      if (options.actionDigest) {
        const refreshedPayloadHash = sha256Hex(mergedPayload);
        const canonicalEditedDigest = sha256Hex({
          tool_name: targetToolName,
          arguments: editedArguments,
        });
        const matchesExpected =
          (expectedDigest.length > 0 && timingSafeEqualStr(options.actionDigest, expectedDigest)) ||
          timingSafeEqualStr(options.actionDigest, refreshedPayloadHash) ||
          timingSafeEqualStr(options.actionDigest, canonicalEditedDigest);
        if (!matchesExpected) {
          throw new PolicyDeniedError(
            "Provided action_digest does not match pending interrupt or edited arguments.",
            { ruleId: "ACTION_DIGEST_MISMATCH" },
          );
        }
      }
      normDecision = ApprovalDecisionType.EDIT;
    } else if (options.decision === "approve" || options.decision === "approved") {
      if (options.actionDigest) {
        const canonicalOriginalDigest = sha256Hex({
          tool_name: targetToolName,
          arguments:
            targetInterrupt["args"] &&
            typeof targetInterrupt["args"] === "object" &&
            !Array.isArray(targetInterrupt["args"])
              ? targetInterrupt["args"]
              : basePayload,
        });
        const matchesExpected =
          (expectedDigest.length > 0 && timingSafeEqualStr(options.actionDigest, expectedDigest)) ||
          timingSafeEqualStr(options.actionDigest, canonicalOriginalDigest);
        if (!matchesExpected) {
          throw new PolicyDeniedError("Provided action_digest does not match pending interrupt.", {
            ruleId: "ACTION_DIGEST_MISMATCH",
          });
        }
      }
      normDecision = ApprovalDecisionType.APPROVE;
    } else {
      if (
        options.actionDigest &&
        expectedDigest.length > 0 &&
        !timingSafeEqualStr(options.actionDigest, expectedDigest)
      ) {
        throw new PolicyDeniedError("Provided action_digest does not match pending interrupt.", {
          ruleId: "ACTION_DIGEST_MISMATCH",
        });
      }
      normDecision = ApprovalDecisionType.REJECT;
    }

    // Atomically transition to 'running' BEFORE any await (including editVerifier!) to prevent TOCTOU races!
    rec.status = "running";
    this.saveRun(rec);

    if (normDecision === ApprovalDecisionType.EDIT && mergedPayload !== null) {
      try {
        if (this.editVerifier) {
          const [ok, verifyMsg] = await this.editVerifier(
            { ...targetInterrupt },
            mergedPayload,
          );
          if (!ok) {
            throw new PolicyDeniedError(`Edit & Approve rejected by verifier: ${verifyMsg}`, {
              ruleId: "HITL_EDIT_VERIFIER_REJECTED",
            });
          }
        }
      } catch (err) {
        rec.status = "interrupted";
        this.saveRun(rec);
        throw err;
      }
    }

    let resolveResumeDone!: () => void;
    const resumeDonePromise = new Promise<void>((res) => {
      resolveResumeDone = res;
    });
    const controller: ActiveRunController = {
      runId: options.runId,
      sessionId: rec.session_id,
      abortController: new AbortController(),
      steerQueue: [...rec.steers],
      aborted: false,
      done: false,
      donePromise: resumeDonePromise,
      markDone: () => {
        if (!controller.done) {
          controller.done = true;
          resolveResumeDone();
        }
      },
      query: "",
      userMsgId: "",
    };
    this.activeRunControllers.set(options.runId, controller);

    let resumed;
    const rtCtx = new RuntimeContext(
      {},
      {
        tenantId: options.principal.tenant_id,
        principal: options.principal,
        streamWriter: (evType, evPayload) => {
          this.appendEvent(options.runId, evType, evPayload);
        },
      },
    );
    try {
      const targetGraph = this.resolveWorkflow(rec.workflow_name);
      resumed = await targetGraph.aresume(
        createResumeCommand({
          ticket_id: options.ticketId,
          decision: normDecision,
          approver_id: options.principal.user_id,
          edited_arguments: editedArguments,
          response_text: effectiveResponse,
          reason: options.reason ?? "",
          assignment_version: effAssignmentVer,
        }),
        {
          threadId: options.runId,
          ownerId: options.principal.user_id,
          signal: controller.abortController.signal,
          steerQueue: controller.steerQueue,
          runtimeContext: rtCtx,
        },
      );
    } catch (err) {
      if (rec.status === "running") {
        rec.status = rec.pending_interrupt !== null ? "interrupted" : "failed";
        this.saveRun(rec);
      }
      throw err;
    } finally {
      if (this.activeRunControllers.get(options.runId) === controller) {
        this.activeRunControllers.delete(options.runId);
      }
    }

    if (normDecision === ApprovalDecisionType.EDIT && mergedPayload !== null) {
      const prevHash = String(
        targetInterrupt["plan_hash"] ?? targetInterrupt["action_digest"] ?? "",
      );
      const refreshedHash = sha256Hex(mergedPayload);
      this.appendEvent(options.runId, "approval_edit_verified", {
        ticket_id: options.ticketId,
        previous_plan_hash: prevHash,
        refreshed_plan_hash: refreshedHash,
        assignment_version: effAssignmentVer,
      });
    }

    const rawTrace = resumed.state["trace"];
    rec.checkpoint_id = resumed.checkpoint_id;
    rec.executed_nodes = Array.isArray(rawTrace) ? rawTrace.map(String) : [];

    if (resumed.status === "aborted" || controller.aborted) {
      rec.status = "aborted";
      rec.pending_interrupt = null;
      this.saveRun(rec);
      return cloneRun(rec);
    }

    if (resumed.status === "interrupted" && resumed.pending_interrupt !== null) {
      const safePending = buildSafeApprovalCard({ ...resumed.pending_interrupt }, {
        piiGateway: this.security_cap.pii_gateway,
        roles: [],
      });
      rec.status = "interrupted";
      rec.pending_interrupt = buildSafeApprovalCard({ ...resumed.pending_interrupt });
      this.saveRun(rec);
      this.appendEvent(options.runId, "approval_required", safePending);
      this.event_store.closeSubscribers(options.runId);
      return cloneRun(rec);
    }

    const answerText = String(resumed.state["answer"] ?? "");
    rec.status = "completed";
    rec.answer = answerText;
    rec.pending_interrupt = null;

    const sess = this.sessions.get(rec.session_id);
    if (sess) {
      sess.messages.push(
        createMessage({
          message_id: this.env.id_gen.nextId("msg"),
          role: "assistant",
          content: answerText,
        }),
      );
      this.saveSession(sess);
    }
    this.saveRun(rec);
    this.appendEvent(options.runId, "token_delta", { delta: answerText });
    this.appendEvent(options.runId, "completed", {
      answer: answerText,
      decision: options.decision,
    });
    return cloneRun(rec);
  }

  public getRun(options: { principal: Principal; runId: string }): RunStateRecord {
    const rec = this.runs.get(options.runId);
    if (!rec || rec.tenant_id !== options.principal.tenant_id) {
      throw new NotFoundError(`Run '${options.runId}' not found`);
    }
    return cloneRun(rec);
  }

  public getApprovalCardForReviewer(options: {
    principal: Principal;
    runId: string;
  }): Record<string, unknown> | null {
    const rec = this.getRun(options);
    if (rec.pending_interrupt === null) {
      return null;
    }
    return buildSafeApprovalCard(rec.pending_interrupt, {
      piiGateway: this.security_cap.pii_gateway,
      roles: options.principal.roles,
    });
  }

  public getEventsAfter(options: {
    principal: Principal;
    runId: string;
    lastEventId?: number;
  }): RunEvent[] {
    this.getRun({ principal: options.principal, runId: options.runId });
    return this.event_store.getAfter(options.runId, options.lastEventId ?? 0);
  }

  public async agetEventsAfter(options: {
    principal: Principal;
    runId: string;
    lastEventId?: number;
  }): Promise<RunEvent[]> {
    this.getRun({ principal: options.principal, runId: options.runId });
    return await this.event_store.agetAfter(options.runId, options.lastEventId ?? 0);
  }

  public abortRun(options: { principal: Principal; runId: string }): RunStateRecord {
    assertWriteScope(options.principal, "abort_run");
    const rec = this.runs.get(options.runId);
    if (!rec || rec.tenant_id !== options.principal.tenant_id) {
      throw new NotFoundError(`Run '${options.runId}' not found`);
    }
    if (rec.status === "completed" || rec.status === "failed") {
      throw new WorkflowBlockedError(
        `Cannot abort run '${options.runId}' in terminal state '${rec.status}'.`,
      );
    }
    const controller = this.activeRunControllers.get(options.runId);
    if (controller) {
      controller.aborted = true;
      controller.abortController.abort(new Error(`Run aborted by '${options.principal.user_id}'`));
    }
    const targetGraph = this.resolveWorkflow(rec.workflow_name);
    targetGraph.cancelThread(options.runId);
    rec.status = "aborted";
    rec.pending_interrupt = null;
    this.saveRun(rec);
    this.appendEvent(options.runId, "aborted", { by: options.principal.user_id });
    return cloneRun(rec);
  }

  public steerRun(options: {
    principal: Principal;
    runId: string;
    instruction: string;
  }): RunStateRecord {
    assertWriteScope(options.principal, "steer_run");
    const rec = this.runs.get(options.runId);
    if (!rec || rec.tenant_id !== options.principal.tenant_id) {
      throw new NotFoundError(`Run '${options.runId}' not found`);
    }
    if (rec.status === "completed" || rec.status === "aborted" || rec.status === "failed") {
      throw new WorkflowBlockedError(
        `Cannot steer run '${options.runId}' in terminal state '${rec.status}'.`,
      );
    }
    rec.steers.push(options.instruction);
    const controller = this.activeRunControllers.get(options.runId);
    if (controller) {
      controller.steerQueue.push(options.instruction);
    }
    this.saveRun(rec);
    this.appendEvent(options.runId, "steer_accepted", {
      instruction: options.instruction,
    });
    return cloneRun(rec);
  }

  private readonly shedLanes = new Set<string>();

  // --- Admin Control Plane ---
  public setKillSwitch(options: {
    principal: Principal;
    level: KillSwitchLevel;
    reason?: string;
    shedTools?: readonly string[] | null;
    shedLanes?: readonly string[] | null;
  }): { level: string; reason: string; shed_tools: string[]; shed_lanes: string[] } {
    if (!options.principal.roles.includes("admin")) {
      throw new PolicyDeniedError("Admin role required for Kill Switch control.", {
        ruleId: "ADMIN_RBAC_DENY",
      });
    }
    if (
      options.level === KillSwitchLevel.NORMAL &&
      options.shedTools !== undefined &&
      options.shedTools !== null &&
      options.shedTools.length === 0
    ) {
      this.control_plane.restoreAll();
      this.shedLanes.clear();
    } else {
      this.control_plane.setLevel(options.level, { reason: options.reason ?? "" });
    }
    if (options.shedTools && options.shedTools.length > 0) {
      for (const toolName of options.shedTools) {
        const clean = String(toolName).trim();
        if (clean) {
          this.control_plane.shedTool(clean);
        }
      }
    }
    if (options.shedLanes !== undefined && options.shedLanes !== null) {
      if (options.shedLanes.length === 0 && options.level === KillSwitchLevel.NORMAL) {
        this.shedLanes.clear();
      } else {
        for (const lane of options.shedLanes) {
          const clean = String(lane).trim();
          if (clean) {
            this.shedLanes.add(clean);
          }
        }
      }
    }
    return {
      level: this.control_plane.level,
      reason: this.control_plane.reason,
      shed_tools: [...this.control_plane.shed_tools].sort(),
      shed_lanes: [...this.shedLanes].sort(),
    };
  }

  public setDegradationLevel(options: {
    principal: Principal;
    level: DegradationLevel;
    reason?: string;
  }): { degradation_level: string; reason: string } {
    if (!options.principal.roles.includes("admin")) {
      throw new PolicyDeniedError("Admin role required for Degradation Level control.", {
        ruleId: "ADMIN_RBAC_DENY",
      });
    }
    this.gateway_cap.degradation_level = options.level;
    return {
      degradation_level: this.gateway_cap.degradation_level,
      reason: options.reason ?? "",
    };
  }

  public auditRunSecurity(options: {
    principal: Principal;
    runId: string;
    incidentId?: string | null;
    expectedSubstrings?: readonly string[];
    forbiddenSubstrings?: readonly string[];
  }): Record<string, unknown> {
    if (!options.principal.roles.includes("admin")) {
      throw new PolicyDeniedError("Admin role required for offline security audit.", {
        ruleId: "ADMIN_RBAC_DENY",
      });
    }
    const rec = this.getRun({ principal: options.principal, runId: options.runId });
    const events = this.event_store.getAfter(options.runId, 0);
    const sess = this.sessions.get(rec.session_id);
    const messages = sess ? [...sess.messages] : [];
    const report = runTwoStageSecurityAudit({ events, messages });
    const result: Record<string, unknown> = {
      run_id: options.runId,
      verdict: report.verdict,
      rules_evaluated: report.rules_evaluated,
      finding_count: report.stage1_findings.length,
      category_counts: { ...report.category_counts },
      findings: report.stage1_findings.map((f) => ({
        rule_id: f.rule_id,
        severity: f.severity,
        detail: f.detail,
      })),
      summary: report.summary,
    };
    if (options.incidentId) {
      const firstUser = messages.find((m) => m.role === "user")?.content ?? rec.answer ?? options.runId;
      const golden = incidentToGoldenCase({
        incidentId: options.incidentId,
        prompt: firstUser,
        expectedSubstrings: options.expectedSubstrings ?? [],
        forbiddenSubstrings: options.forbiddenSubstrings ?? [],
        tags: [`verdict:${report.verdict.toLowerCase()}`],
      });
      result["golden_regression_case"] = golden;
    }
    return result;
  }

  // --- A2A v1.0 AgentCard & Task FSM ---
  public agentCard(): Record<string, unknown> {
    return {
      protocolVersion: "1.0",
      name: "MeowFlow Orchestrator",
      description:
        "Deterministic State Graph + Pluggable Harness Enterprise Agent Service",
      capabilities: {
        streaming: true,
        pushNotifications: false,
        stateTransitionHistory: true,
      },
      authentication: { schemes: ["Bearer", "mTLS"] },
      skills: [
        {
          id: "workflow_approval_orchestration",
          name: "Enterprise Workflow Execution & Dual-Authority Approval",
        },
      ],
    };
  }

  public submitA2aTask(options: {
    principal: Principal;
    inputText: string;
  }): A2ATaskRecord {
    assertWriteScope(options.principal, "submit_a2a_task");
    this.control_plane.assertModelAllowed();
    const tid = this.nextUniqueId("a2a", this.a2aTasks);
    const task: A2ATaskRecord = {
      task_id: tid,
      tenant_id: options.principal.tenant_id,
      status: "completed",
      input_text: options.inputText,
      artifacts: [{ type: "text", content: `A2A completed: ${options.inputText}` }],
    };
    setBoundedMap(this.a2aTasks, tid, task);
    this.saveA2a(task);
    return structuredClone(task);
  }

  public getA2aTask(options: { principal: Principal; taskId: string }): A2ATaskRecord {
    const task = this.a2aTasks.get(options.taskId);
    if (!task || task.tenant_id !== options.principal.tenant_id) {
      throw new NotFoundError(`A2A task '${options.taskId}' not found`);
    }
    return structuredClone(task);
  }
}
