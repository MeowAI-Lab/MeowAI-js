/**
 * Shared MeowFlowService coordinating Sessions, Runs, SSE Replay, A2A Tasks, OAuth & Kill Switch.
 */

import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import {
  BearerAuthError,
  OpenAICompatibleChatAdapter,
  OpenAICompatibleConfig,
  type ReleaseBundle,
  canonicalizeJcs,
  createReleaseBundle,
  isDevEnvironment,
  resolveLlmProviderMode,
  resolveStrictEnvironment,
  timingSafeEqualStr,
  validateProductionSecret,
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
  START,
  StateGraph,
} from "../graph/engine.js";
import { InterruptSignal, createResumeCommand } from "../graph/hitl.js";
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
  type KillSwitchLevel,
  PolicyAuthzCapability,
  RuntimeControlPlane,
} from "../harness/capabilities/policy-and-authz.js";
import { SecurityGuardrailCapability } from "../harness/capabilities/security-guardrails.js";
import { StructuredVerifierCapability } from "../harness/capabilities/verifier-gate.js";
import { RunContext, createToolExecutionRequest } from "../harness/context.js";
import { MEOWFLOW_VERSION } from "../version.js";
import { AlwaysOnCronGuard, DurableStreamQueue, WebhookHmacVerifier } from "./triggers.js";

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
  interrupted_at_ms?: number | null;
  executed_nodes: string[];
}

export function isStickyCanaryTenant(tenantId: string, options: { rolloutPct: number }): boolean {
  const pct = Math.max(0, Math.min(100, options.rolloutPct));
  if (pct === 0) return false;
  if (pct === 100) return true;
  const bucket = Number.parseInt(sha256Hex(tenantId).slice(0, 8), 16) % 100;
  return bucket < pct;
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

function cloneSession(sess: SessionRecord): SessionRecord {
  return {
    session_id: sess.session_id,
    tenant_id: sess.tenant_id,
    user_id: sess.user_id,
    title: sess.title,
    tags: [...sess.tags],
    messages: sess.messages.map((m) => createMessage({ ...m })),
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
    ...(rec.interrupted_at_ms !== undefined ? { interrupted_at_ms: rec.interrupted_at_ms } : {}),
    executed_nodes: [...rec.executed_nodes],
  };
}

interface ActiveRunController {
  readonly abortController: AbortController;
  readonly steerQueue: string[];
  aborted: boolean;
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
  const hasWriteRole = principal.roles.some(
    (r) => r === "admin" || r === "approver" || r === "engineer" || r === "sales" || r === "operator",
  );
  if (hasWriteScope || hasWriteRole) {
    return;
  }
  throw new PolicyDeniedError(
    `Principal '${principal.user_id}' lacks write scope for '${operation}'.`,
    { ruleId: "OAUTH_INSUFFICIENT_SCOPE" },
  );
}

export class MeowFlowService {
  public readonly env: DeterministicEnv;
  public readonly environment: string;
  public readonly control_plane: RuntimeControlPlane;
  public readonly oauth_config: OAuthResourceConfig;
  public readonly capability_bus: CapabilityBus;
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
  private readonly enforceApproverSod: boolean;
  private readonly sqlitePath: string | null;
  private db: DatabaseSync | null = null;
  private checkpointer: SQLiteCheckpointer | null = null;
  private readonly sessions = new Map<string, SessionRecord>();
  private readonly runs = new Map<string, RunStateRecord>();
  private readonly runEvents = new Map<string, RunEvent[]>();
  private readonly eventSubscribers = new Map<string, Set<(ev: RunEvent) => void>>();
  private readonly a2aTasks = new Map<string, A2ATaskRecord>();
  private readonly activeRunControllers = new Map<string, ActiveRunController>();
  private chatAdapter: OpenAICompatibleChatAdapter | null = null;
  private readonly workflowGraph: CompiledGraph;
  private readonly workflows = new Map<string, CompiledGraph>();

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
    } = {},
  ) {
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
    this.sqlitePath = resolvedDb;
    if (this.sqlitePath !== null) {
      this.initSqlite(this.sqlitePath);
    }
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
    this.webhook_verifier = new WebhookHmacVerifier({
      secret:
        options.webhookSecret ??
        process.env["MEOWFLOW_WEBHOOK_SECRET"] ??
        resolvedHmacSecret ??
        DEFAULT_DEV_FLOW_HMAC_SECRET,
      clock: this.env.clock,
      sqlitePath: this.sqlitePath,
    });
    this.cron_guard = new AlwaysOnCronGuard({
      serverCredentialsConfigured: Boolean(process.env["MEOWFLOW_CRON_TOKEN"]),
      clock: this.env.clock,
    });
    this.stream_queue = new DurableStreamQueue({
      redisUrl: process.env["MEOWFLOW_REDIS_URL"] ?? null,
    });
    this.workflowGraph = options.workflowGraph ?? this.buildReferenceWorkflowGraph();
    this.workflows.set("default", this.workflowGraph);
  }

  public async aclose(): Promise<void> {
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

    const evRows = conn
      .prepare("SELECT run_id, payload FROM svc_run_events ORDER BY run_id, seq ASC")
      .all() as Array<{ run_id: string; payload: string }>;
    for (const row of evRows) {
      const ev = createRunEvent(
        JSON.parse(String(row.payload)) as Parameters<typeof createRunEvent>[0],
      );
      const rid = String(row.run_id);
      const bucket = this.runEvents.get(rid) ?? [];
      bucket.push(ev);
      this.runEvents.set(rid, bucket);
    }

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
  }

  public listWorkflows(): string[] {
    return [...this.workflows.keys()].sort();
  }

  public resolveWorkflow(workflowName?: string | null): CompiledGraph {
    const name = (workflowName ?? "default").trim() || "default";
    const g = this.workflows.get(name);
    if (!g) {
      throw new NotFoundError(`Workflow '${name}' not found`);
    }
    return g;
  }

  public releaseBundle(): ReleaseBundle {
    return createReleaseBundle({
      service: "MeowFlow",
      codeVersion: MEOWFLOW_VERSION,
      modelSnapshots: {
        frontier: this.gateway_cap.router.frontier_model[1],
        small: this.gateway_cap.router.small_model[1],
      },
      policySha256: sha256Hex({
        capabilities: this.capability_bus.capability_ids,
        workflows: this.listWorkflows(),
      }).slice(0, 16),
      schemaVersion: "v1",
    });
  }

  public subscribeRunEvents(runId: string, listener: (ev: RunEvent) => void): () => void {
    let subs = this.eventSubscribers.get(runId);
    if (!subs) {
      subs = new Set();
      this.eventSubscribers.set(runId, subs);
    }
    subs.add(listener);
    return () => {
      subs?.delete(listener);
      if (subs && subs.size === 0) {
        this.eventSubscribers.delete(runId);
      }
    };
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
        rec.status = "aborted";
        rec.pending_interrupt = null;
        this.saveRun(rec);
        this.appendEvent(rec.run_id, "sla_expired_cancelled", {
          sla_hours: options.slaHours ?? 24,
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
  }): Promise<{ action: "allow" | "ask" | "deny"; rule_id: string; reason: string }> {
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
    const pricing = ModelPricingRegistry.default();
    const price = pricing.get(options.model);
    const worst = price.worstCaseCost({
      estimatedInputTokens: options.estimatedInputTokens,
      maxOutputTokens: options.maxOutputTokens,
      isBatch: options.isBatch ?? false,
    });
    return {
      model: options.model,
      worst_case_usd: worst.toNumber().toFixed(6),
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
      if (ctx.resume_command === null) {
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
        throw new InterruptSignal({
          ticketId: this.env.id_gen.nextId("tkt"),
          actionDigest: sha256Hex(payload),
          payload,
        });
      }
      const decision = String(ctx.resume_command.decision);
      const humanResp = String(
        ctx.resume_command.response_text || ctx.resume_command.reason || "",
      );
      const editedArgs = ctx.resume_command.edited_arguments;
      const updatedQuery =
        editedArgs && typeof editedArgs["query"] === "string"
          ? editedArgs["query"]
          : String(state["query"] ?? "");
      return {
        query: updatedQuery,
        approval_decision: decision,
        human_response: humanResp,
        edited_args: editedArgs ? { ...editedArgs } : null,
        trace: [`approval_gate:${decision}`],
      };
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
      if (resolveLlmProviderMode() === "openai_compat") {
        if (this.chatAdapter === null) {
          this.chatAdapter = new OpenAICompatibleChatAdapter(
            OpenAICompatibleConfig.fromEnv(),
          );
        }
        const res = await this.chatAdapter.complete(
          [
            { role: "system", content: "You are a concise enterprise workflow assistant." },
            { role: "user", content: query },
          ],
          { signal: ctx.signal },
        );
        return { answer: res.content, trace: ["execute:openai_compat"] };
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
    let bucket = this.runEvents.get(runId);
    if (!bucket) {
      bucket = [];
      setBoundedMap(this.runEvents, runId, bucket);
    }
    const evt = createRunEvent({
      seq: bucket.length + 1,
      run_id: runId,
      event_type: eventType,
      timestamp_utc: this.env.clock.nowUtc(),
      payload,
    });
    bucket.push(evt);
    this.saveEvent(evt);
    const subs = this.eventSubscribers.get(runId);
    if (subs) {
      for (const listener of subs) {
        try {
          listener(evt);
        } catch {
          // isolate subscriber failures
        }
      }
    }
    return evt;
  }

  // --- Session Browser 5 Primitives ---
  public listSessions(options: { principal: Principal }): SessionRecord[] {
    return [...this.sessions.values()]
      .filter(
        (s) => s.tenant_id === options.principal.tenant_id && !s.tags.includes("__hidden"),
      )
      .map(cloneSession);
  }

  public getSessionMessages(options: {
    principal: Principal;
    sessionId: string;
  }): Message[] {
    const sess = this.sessions.get(options.sessionId);
    if (!sess || sess.tenant_id !== options.principal.tenant_id) {
      throw new NotFoundError(`Session '${options.sessionId}' not found`);
    }
    return sess.messages.map((m) => createMessage({ ...m }));
  }

  public renameSession(options: {
    principal: Principal;
    sessionId: string;
    title?: string | null;
    tags?: string[] | null;
  }): SessionRecord {
    assertWriteScope(options.principal, "rename_session");
    const sess = this.sessions.get(options.sessionId);
    if (!sess || sess.tenant_id !== options.principal.tenant_id) {
      throw new NotFoundError(`Session '${options.sessionId}' not found`);
    }
    if (options.title != null) sess.title = options.title;
    if (options.tags != null) sess.tags = [...options.tags];
    this.saveSession(sess);
    return cloneSession(sess);
  }

  public forkSession(options: {
    principal: Principal;
    sourceSessionId: string;
    upToMessageId?: string | null;
  }): SessionRecord {
    assertWriteScope(options.principal, "fork_session");
    const src = this.sessions.get(options.sourceSessionId);
    if (!src || src.tenant_id !== options.principal.tenant_id) {
      throw new NotFoundError(`Session '${options.sourceSessionId}' not found`);
    }
    const copiedMsgs: Message[] = [];
    let found = options.upToMessageId == null;
    for (const msg of src.messages) {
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
        `Message '${options.upToMessageId}' not found in session '${options.sourceSessionId}'`,
      );
    }
    const newId = this.nextUniqueId("sess", this.sessions);
    const forked: SessionRecord = {
      session_id: newId,
      tenant_id: src.tenant_id,
      user_id: options.principal.user_id,
      title: `${src.title} (fork)`,
      tags: [...src.tags],
      messages: copiedMsgs,
    };
    setBoundedMap(this.sessions, newId, forked);
    this.saveSession(forked);
    return cloneSession(forked);
  }

  public deleteSession(options: { principal: Principal; sessionId: string }): boolean {
    assertWriteScope(options.principal, "delete_session");
    const sess = this.sessions.get(options.sessionId);
    if (!sess || sess.tenant_id !== options.principal.tenant_id) {
      return false;
    }
    this.sessions.delete(options.sessionId);
    this.deleteSessionRow(options.sessionId);
    return true;
  }

  // --- Runs, Real StateGraph Execution, HITL Resume, SSE Last-Event-ID Replay, Abort & Steer ---
  public async astartRun(options: {
    principal: Principal;
    query: string;
    sessionId?: string | null;
    workflowName?: string | null;
    doubleTexting?: DoubleTextingStrategy;
  }): Promise<RunStateRecord> {
    assertWriteScope(options.principal, "start_run");
    this.control_plane.assertModelAllowed();
    const wfName = (options.workflowName ?? "default").trim() || "default";
    const targetGraph = this.resolveWorkflow(wfName);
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
    }

    const runId = this.nextUniqueId("run", this.runs);
    const userMsg = createMessage({
      message_id: this.env.id_gen.nextId("msg"),
      role: "user",
      content: options.query,
    });
    sess.messages.push(userMsg);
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
      interrupted_at_ms: null,
      executed_nodes: [],
    };
    setBoundedMap(this.runs, runId, runningRec);
    this.saveRun(runningRec);
    this.appendEvent(runId, "run_started", {
      session_id: sid,
      workflow_name: wfName,
      query: options.query,
    });

    const controller: ActiveRunController = {
      abortController: new AbortController(),
      steerQueue: [],
      aborted: false,
    };
    this.activeRunControllers.set(runId, controller);

    let graphRes;
    try {
      graphRes = await targetGraph.ainvoke(
        { query: options.query, tenant_id: options.principal.tenant_id },
        {
          threadId: runId,
          ownerId: options.principal.user_id,
          doubleTexting: options.doubleTexting ?? DoubleTextingStrategy.REJECT,
          signal: controller.abortController.signal,
          steerQueue: controller.steerQueue,
        },
      );
    } catch (err) {
      runningRec.status = controller.aborted ? "aborted" : "failed";
      this.saveRun(runningRec);
      throw err;
    } finally {
      if (this.activeRunControllers.get(runId) === controller) {
        this.activeRunControllers.delete(runId);
      }
    }

    for (const ev of graphRes.events) {
      this.appendEvent(runId, ev.event_type, ev.payload);
    }

    const rawTrace = graphRes.state["trace"];
    const executedNodes = Array.isArray(rawTrace) ? rawTrace.map(String) : [];

    if (graphRes.status === "aborted" || controller.aborted) {
      runningRec.status = "aborted";
      runningRec.checkpoint_id = graphRes.checkpoint_id;
      runningRec.pending_interrupt = null;
      runningRec.executed_nodes = executedNodes;
      this.saveRun(runningRec);
      return cloneRun(runningRec);
    }

    if (graphRes.status === "interrupted" && graphRes.pending_interrupt !== null) {
      runningRec.status = "interrupted";
      runningRec.answer = "";
      runningRec.checkpoint_id = graphRes.checkpoint_id;
      runningRec.pending_interrupt = { ...graphRes.pending_interrupt };
      runningRec.interrupted_at_ms = this.env.clock.nowUtc().getTime();
      runningRec.executed_nodes = executedNodes;
      this.saveRun(runningRec);
      this.appendEvent(runId, "interrupt_required", { ...graphRes.pending_interrupt });
      return cloneRun(runningRec);
    }

    const answerText = String(graphRes.state["answer"] ?? "");
    const asstMsg = createMessage({
      message_id: this.env.id_gen.nextId("msg"),
      role: "assistant",
      content: answerText,
    });
    sess.messages.push(asstMsg);
    this.saveSession(sess);

    runningRec.status = "completed";
    runningRec.answer = answerText;
    runningRec.checkpoint_id = graphRes.checkpoint_id;
    runningRec.pending_interrupt = null;
    runningRec.executed_nodes = executedNodes;
    this.saveRun(runningRec);
    this.appendEvent(runId, "token_delta", { delta: answerText });
    this.appendEvent(runId, "completed", {
      answer: answerText,
      checkpoint_id: graphRes.checkpoint_id,
    });
    return cloneRun(runningRec);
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

    if (options.actionDigest) {
      const expectedDigest = String(rec.pending_interrupt["action_digest"] ?? "");
      if (options.decision === "edit_and_approve") {
        if (!/^[0-9a-f]{64}$/i.test(options.actionDigest)) {
          throw new PolicyDeniedError("Invalid action_digest format for edit_and_approve.", {
            ruleId: "ACTION_DIGEST_MISMATCH",
          });
        }
      } else if (expectedDigest && options.actionDigest !== expectedDigest) {
        throw new PolicyDeniedError("Provided action_digest does not match pending interrupt.", {
          ruleId: "ACTION_DIGEST_MISMATCH",
        });
      }
    }

    let effectiveResponse: string | null = null;
    let editedArguments: Record<string, unknown> | null = null;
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
      normDecision = ApprovalDecisionType.EDIT;
    } else if (options.decision === "approve" || options.decision === "approved") {
      normDecision = ApprovalDecisionType.APPROVE;
    } else {
      normDecision = ApprovalDecisionType.REJECT;
    }

    // Atomically transition to 'running' before awaiting workflowGraph.aresume to prevent concurrent resume races!
    rec.status = "running";
    this.saveRun(rec);

    const controller: ActiveRunController = {
      abortController: new AbortController(),
      steerQueue: [...rec.steers],
      aborted: false,
    };
    this.activeRunControllers.set(options.runId, controller);

    let resumed;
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
        }),
        {
          threadId: options.runId,
          ownerId: options.principal.user_id,
          signal: controller.abortController.signal,
          steerQueue: controller.steerQueue,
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

    for (const ev of resumed.events) {
      this.appendEvent(options.runId, ev.event_type, ev.payload);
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
      rec.status = "interrupted";
      rec.pending_interrupt = { ...resumed.pending_interrupt };
      this.saveRun(rec);
      this.appendEvent(options.runId, "interrupt_required", { ...resumed.pending_interrupt });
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

  public getEventsAfter(options: {
    principal: Principal;
    runId: string;
    lastEventId?: number;
  }): RunEvent[] {
    this.getRun({ principal: options.principal, runId: options.runId });
    const after = options.lastEventId ?? 0;
    return (this.runEvents.get(options.runId) ?? [])
      .filter((e) => e.seq > after)
      .map((e) => createRunEvent({ ...e, payload: { ...e.payload } }));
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

  // --- Admin Control Plane ---
  public setKillSwitch(options: {
    principal: Principal;
    level: KillSwitchLevel;
    reason?: string;
  }): Record<string, string> {
    if (!options.principal.roles.includes("admin")) {
      throw new PolicyDeniedError("Admin role required for Kill Switch control.", {
        ruleId: "ADMIN_RBAC_DENY",
      });
    }
    this.control_plane.setLevel(options.level, { reason: options.reason ?? "" });
    return {
      level: this.control_plane.level,
      reason: this.control_plane.reason,
    };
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
