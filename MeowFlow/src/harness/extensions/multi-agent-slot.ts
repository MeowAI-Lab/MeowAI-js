/**
 * Extension Slot 3: KV-Preserving Fork Subagent, Task DAG (Cycle Check), Blind Review & Host Mailbox.
 */

import crypto from "node:crypto";
import path from "node:path";

import {
  PersistentTaskDag,
  type PersistentTaskNode,
  type SubagentResult,
  ThinControllerGuard,
  compressSubagentOutput,
  escapeSubagentBriefText,
  timingSafeEqualStr,
} from "@meowai/core";

import { PolicyDeniedError, ToolResultEnvelope } from "../../domain/errors.js";
import {
  type Message,
  PermissionTier,
  type Principal,
  createMessage,
} from "../../domain/models.js";
import { type ClockPort, SystemClock, sha256Hex } from "../../domain/ports.js";
import { type ToolProtocol, ToolSpec } from "../../domain/protocols.js";

export type TaskNode = PersistentTaskNode;

export class TaskDag {
  private readonly dag: PersistentTaskDag;

  public constructor(options: { tasksDir?: string | null } = {}) {
    this.dag = new PersistentTaskDag({ tasksDir: options.tasksDir ?? null });
  }

  public get tasks_dir(): string | null {
    return this.dag.tasks_dir;
  }

  public load(): Record<string, TaskNode> {
    return this.dag.load();
  }

  public createTask(options: {
    taskId: string;
    title: string;
    blockedBy?: readonly string[];
    owner?: string | null;
  }): TaskNode {
    return this.dag.createTask({
      taskId: options.taskId,
      title: options.title,
      blockedBy: options.blockedBy,
      owner: options.owner,
    });
  }

  public createBatch(
    specs: ReadonlyArray<{ task_id: string; title?: string; owner?: string | null }>,
  ): TaskNode[] {
    return this.dag.createBatch(specs);
  }

  public wireDependencies(edges: ReadonlyArray<readonly [string, string]>): void {
    this.dag.wireDependencies(edges);
  }

  public addDependency(options: { taskId: string; blockedById: string }): TaskNode {
    return this.dag.addDependency({
      taskId: options.taskId,
      depId: options.blockedById,
    });
  }

  public claimNextReady(options: { owner: string }): TaskNode | null {
    return this.dag.claimNextReady(options);
  }

  public completeTask(taskId: string): string[] {
    return this.dag.complete(taskId);
  }

  public failTask(taskId: string, options: { reason?: string } = {}): TaskNode {
    return this.dag.fail(taskId, options);
  }

  public readyTasks(): TaskNode[] {
    return this.dag.readyTasks();
  }

  public listTasks(): TaskNode[] {
    return this.dag.listTasks();
  }
}

export interface ForkedSubagentContext {
  readonly child_principal: Principal;
  readonly messages: readonly Message[];
  readonly tools: readonly ToolSpec[];
  readonly forked_recursion_locked: boolean;
}

export class KvPreservingForkSubagent {
  public static fork(options: {
    parentPrincipal: Principal;
    parentMessages: readonly Message[];
    parentTools: readonly ToolSpec[];
    taskInstruction: string;
    allowedRoles?: readonly string[] | null;
    allowedScopes?: readonly string[] | null;
    maxDepth?: number;
  }): ForkedSubagentContext {
    const maxDepth = options.maxDepth ?? 2;
    if (options.parentPrincipal.delegation_depth >= maxDepth) {
      throw new PolicyDeniedError(
        `Subagent fork depth limit (${maxDepth}) reached; recursive fork blocked.`,
        { ruleId: "SUBAGENT_DEPTH_CAP" },
      );
    }
    const childPrincipal = options.parentPrincipal.narrowForSubagent({
      allowedRoles: options.allowedRoles,
      allowedScopes: options.allowedScopes,
      maxDepth,
    });
    const frozenTools = Object.freeze([...options.parentTools]);
    const childMessages = Object.freeze([
      ...options.parentMessages.map((m) => createMessage({ ...m })),
      createMessage({
        message_id: `fork_task_${childPrincipal.delegation_depth}`,
        role: "user",
        content: `<subagent_brief>${escapeSubagentBriefText(options.taskInstruction)}</subagent_brief>`,
      }),
    ]);
    return Object.freeze({
      child_principal: childPrincipal,
      messages: childMessages,
      tools: frozenTools,
      forked_recursion_locked: true,
    });
  }
}

export interface IsolatedSubagentContext {
  readonly child_principal: Principal;
  readonly messages: readonly Message[];
  readonly tools: readonly ToolSpec[];
  readonly recursion_locked: boolean;
}

const SUBAGENT_DISALLOWED_TOOLS = new Set([
  "spawn_subagent",
  "remove_worktree",
  "check_inbox",
  "write_final_report",
  "publish_final_answer",
]);

export class SubagentRunner {
  private readonly executorFn: (ctx: IsolatedSubagentContext) => Promise<string>;
  public readonly max_concurrent_subagents: number;
  public readonly max_output_bytes: number;
  private readonly spillDir: string | null;
  public readonly thin_controller_guard: ThinControllerGuard;
  public readonly forbid_final_write_tools: boolean;
  private activeCount = 0;

  public constructor(options: {
    executorFn: (ctx: IsolatedSubagentContext) => Promise<string>;
    maxConcurrentSubagents?: number;
    maxOutputBytes?: number;
    spillDir?: string | null;
    thinControllerGuard?: ThinControllerGuard | null;
    forbidFinalWriteTools?: boolean;
  }) {
    this.executorFn = options.executorFn;
    this.max_concurrent_subagents = Math.max(
      1,
      Math.min(20, Math.trunc(options.maxConcurrentSubagents ?? 20)),
    );
    this.max_output_bytes = Math.max(128, Math.trunc(options.maxOutputBytes ?? 900));
    this.spillDir = options.spillDir ? path.resolve(options.spillDir) : null;
    this.thin_controller_guard = options.thinControllerGuard ?? new ThinControllerGuard();
    this.forbid_final_write_tools = options.forbidFinalWriteTools ?? true;
  }

  public get active_subagents(): number {
    return this.activeCount;
  }

  public async runAttributed(options: {
    executorId: string;
    parentPrincipal: Principal;
    availableTools: readonly ToolSpec[];
    brief: string;
    allowedScopes?: readonly string[];
    taskId?: string;
    controllerContextTexts?: readonly string[] | null;
  }): Promise<SubagentResult> {
    if (options.controllerContextTexts && options.controllerContextTexts.length > 0) {
      const [withinBudget, estTokens] = this.thin_controller_guard.checkContextBudget(
        options.controllerContextTexts,
      );
      if (!withinBudget) {
        throw new PolicyDeniedError(
          `ThinControllerGuard exceeded: controller context ~${estTokens} tokens > limit ${this.thin_controller_guard.max_controller_tokens}.`,
          { ruleId: "THIN_CONTROLLER_BUDGET_EXCEEDED" },
        );
      }
    }
    if (this.activeCount >= this.max_concurrent_subagents) {
      throw new PolicyDeniedError(
        `Subagent concurrency cap (${this.max_concurrent_subagents}) reached.`,
        { ruleId: "SUBAGENT_CONCURRENCY_CAP" },
      );
    }
    if (options.parentPrincipal.delegation_depth >= 1) {
      throw new PolicyDeniedError(
        "Subagent max_depth=1 reached; recursive delegation blocked.",
        { ruleId: "SUBAGENT_DEPTH_CAP" },
      );
    }
    const child = options.parentPrincipal.narrowForSubagent({
      allowedScopes: options.allowedScopes ?? ["read"],
      maxDepth: 1,
    });
    const filteredTools = options.availableTools.filter((t) => {
      if (SUBAGENT_DISALLOWED_TOOLS.has(t.name)) return false;
      if (this.forbid_final_write_tools) {
        if (t.is_egress) return false;
        if (
          t.permission_tier === PermissionTier.L2_HIGH_RISK_WRITE ||
          t.permission_tier === PermissionTier.L3_FORBIDDEN
        ) {
          return false;
        }
      }
      return true;
    });
    const ctx: IsolatedSubagentContext = Object.freeze({
      child_principal: child,
      messages: Object.freeze([
        createMessage({
          message_id: `sub_brief_${options.executorId}`,
          role: "user",
          content: `<subagent_brief>${escapeSubagentBriefText(options.brief)}</subagent_brief>`,
        }),
      ]),
      tools: Object.freeze(filteredTools),
      recursion_locked: true,
    });
    const tid = options.taskId ?? `task_${options.executorId}`;
    this.activeCount += 1;
    try {
      const rawOut = await this.executorFn(ctx);
      const comp = compressSubagentOutput(rawOut, {
        executorId: options.executorId,
        maxBytes: this.max_output_bytes,
        spillDir: this.spillDir,
      });
      return Object.freeze({
        executor_id: options.executorId,
        task_id: tid,
        status: "ok",
        summary: comp.summary,
        raw_bytes: comp.raw_bytes,
        compressed: comp.compressed,
        artifact_path: comp.artifact_path,
        error: null,
      });
    } catch (err) {
      return Object.freeze({
        executor_id: options.executorId,
        task_id: tid,
        status: "error",
        summary: "",
        raw_bytes: 0,
        compressed: false,
        artifact_path: null,
        error: err instanceof Error ? `${err.name}: ${err.message}` : String(err),
      });
    } finally {
      this.activeCount = Math.max(0, this.activeCount - 1);
    }
  }
}

export class AgentAsToolAdapter implements ToolProtocol {
  public readonly spec: ToolSpec;
  private readonly runner: SubagentRunner;
  private readonly availableTools: readonly ToolSpec[];
  private readonly allowedScopes: readonly string[];
  private seq = 0;

  public constructor(options: {
    runner: SubagentRunner;
    name: string;
    description: string;
    availableTools?: readonly ToolSpec[];
    allowedScopes?: readonly string[];
  }) {
    this.runner = options.runner;
    this.availableTools = Object.freeze([...(options.availableTools ?? [])]);
    this.allowedScopes = Object.freeze([...(options.allowedScopes ?? ["read"])]);
    this.spec = new ToolSpec({
      name: options.name,
      description: options.description,
      input_schema: {
        type: "object",
        properties: {
          brief: { type: "string", description: "Concise task brief for isolated specialist." },
          task_id: { type: "string", description: "Optional tracking task identifier." },
        },
        required: ["brief"],
        additionalProperties: false,
      },
      strict: false,
      permission_tier: PermissionTier.L0_READ,
      mutates_workspace: false,
      allow_in_ptc: false,
    });
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const brief = String(options.arguments["brief"] ?? "").trim();
    if (!brief) {
      return ToolResultEnvelope.failure({
        errorCode: "SUBAGENT_EMPTY_BRIEF",
        hint: "Provide a clear concise brief for the delegated subagent.",
        idempotencyKey: options.idempotencyKey ?? null,
      });
    }
    this.seq += 1;
    const execId = `${this.spec.name}_${this.seq}`;
    const rawTaskId = options.arguments["task_id"];
    const taskId = typeof rawTaskId === "string" && rawTaskId.trim() ? rawTaskId.trim() : undefined;
    const res = await this.runner.runAttributed({
      executorId: execId,
      parentPrincipal: options.principal,
      availableTools: this.availableTools,
      brief,
      allowedScopes: this.allowedScopes,
      taskId,
    });
    if (res.status !== "ok") {
      return ToolResultEnvelope.failure({
        errorCode: "SUBAGENT_EXECUTION_FAILED",
        hint: res.error ?? "Delegated subagent failed.",
        data: { executor_id: res.executor_id, task_id: res.task_id },
        idempotencyKey: options.idempotencyKey ?? null,
      });
    }
    return ToolResultEnvelope.success(
      {
        executor_id: res.executor_id,
        task_id: res.task_id,
        summary: res.summary,
        raw_bytes: res.raw_bytes,
        compressed: res.compressed,
        artifact_path: res.artifact_path,
      },
      { idempotencyKey: options.idempotencyKey ?? null },
    );
  }
}

export const DEFAULT_MEOWONTOLOGY_BASE_URL = "http://127.0.0.1:8050";
export const DEFAULT_MEOWONTOLOGY_AUDIENCE = "https://meowontology.local/api";

export interface OntologyBundle {
  readonly version: string;
  readonly ontology_sha256?: string | null;
  readonly terms?: Readonly<Record<string, string>>;
  readonly allowed_enums?: Readonly<Record<string, readonly string[]>>;
  readonly formulas?: Readonly<Record<string, string>>;
}

export interface OntologyVersionedEnvelope {
  readonly ontology_version?: string | null;
  readonly ontology_sha256?: string | null;
  readonly [key: string]: unknown;
}

export interface OntologyRemoteSyncOptions {
  readonly baseUrl?: string;
  readonly audience?: string;
  readonly jwtSecret?: string | null;
  readonly serviceToken?: string | null;
  readonly principal?: Principal | null;
  readonly scopes?: readonly string[];
  readonly timeoutMs?: number;
  readonly fetchImpl?: typeof fetch;
}

function b64urlEncodeOntology(input: string | Buffer): string {
  const buf = typeof input === "string" ? Buffer.from(input, "utf8") : input;
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function issueOntologyHs256Jwt(params: {
  secret: string;
  sub: string;
  tenantId: string;
  aclRoles: readonly string[];
  scopes: readonly string[];
  audience: string;
  ttlSeconds?: number;
}): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const ttl = Math.max(10, Math.trunc(params.ttlSeconds ?? 60));
  const headerB64 = b64urlEncodeOntology(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payloadB64 = b64urlEncodeOntology(
    JSON.stringify({
      sub: params.sub,
      tenant_id: params.tenantId,
      acl_roles: [...params.aclRoles],
      scopes: [...params.scopes],
      aud: params.audience,
      iat: nowSec,
      exp: nowSec + ttl,
    }),
  );
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = crypto.createHmac("sha256", params.secret).update(signingInput, "utf8").digest();
  return `${signingInput}.${b64urlEncodeOntology(sig)}`;
}

function firstNonEmptyOntology(...values: ReadonlyArray<string | null | undefined>): string | null {
  for (const val of values) {
    if (typeof val === "string" && val.trim().length > 0) {
      return val.trim();
    }
  }
  return null;
}

export class SharedOntologyRegistry {
  public readonly version: string;
  public readonly remote_sha256: string | null;
  public readonly terms = new Map<string, string>();
  public readonly allowed_enums = new Map<string, readonly string[]>();
  public readonly formulas = new Map<string, string>();

  public constructor(options: { version?: string; remoteSha256?: string | null } = {}) {
    this.version = (options.version ?? "1.0").trim() || "1.0";
    this.remote_sha256 =
      typeof options.remoteSha256 === "string" && options.remoteSha256.trim().length > 0
        ? options.remoteSha256.trim()
        : null;
  }

  public static fromOntologyBundle(bundle: OntologyBundle): SharedOntologyRegistry {
    if (!bundle || typeof bundle.version !== "string" || bundle.version.trim().length === 0) {
      throw new Error("OntologyBundle requires a non-empty string 'version'");
    }
    const registry = new SharedOntologyRegistry({
      version: bundle.version.trim(),
      remoteSha256: bundle.ontology_sha256 ?? null,
    });
    if (bundle.terms && typeof bundle.terms === "object") {
      for (const [k, v] of Object.entries(bundle.terms)) {
        if (k.trim().length > 0) {
          registry.registerTerm(k, String(v));
        }
      }
    }
    if (bundle.allowed_enums && typeof bundle.allowed_enums === "object") {
      for (const [k, v] of Object.entries(bundle.allowed_enums)) {
        if (k.trim().length > 0 && Array.isArray(v)) {
          registry.registerEnum(
            k,
            v.map((item) => String(item)),
          );
        }
      }
    }
    if (bundle.formulas && typeof bundle.formulas === "object") {
      for (const [k, v] of Object.entries(bundle.formulas)) {
        if (k.trim().length > 0) {
          registry.registerFormula(k, String(v));
        }
      }
    }
    return registry;
  }

  public static async syncFromRemote(
    options: OntologyRemoteSyncOptions = {},
  ): Promise<SharedOntologyRegistry> {
    const baseUrl = (options.baseUrl ?? DEFAULT_MEOWONTOLOGY_BASE_URL).replace(/\/+$/, "");
    const audience = options.audience ?? DEFAULT_MEOWONTOLOGY_AUDIENCE;
    const timeoutMs =
      options.timeoutMs !== undefined && Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
        ? Math.trunc(options.timeoutMs)
        : 5_000;
    const fetchFn = options.fetchImpl ?? globalThis.fetch;
    const jwtSecret = firstNonEmptyOntology(
      options.jwtSecret,
      process.env["MEOWONTOLOGY_JWT_SECRET"],
      process.env["MEOWONTOLOGY_HMAC_SECRET"],
      process.env["MEOW_HMAC_SECRET"],
    );
    const headers: Record<string, string> = {
      Accept: "application/json",
    };
    if (options.principal) {
      headers["X-Meow-Tenant-Id"] = options.principal.tenant_id;
      headers["X-Meow-Roles"] = options.principal.roles.join(",");
    }
    if (jwtSecret) {
      const token = issueOntologyHs256Jwt({
        secret: jwtSecret,
        sub: options.principal?.user_id ?? "meowflow_ontology_sync",
        tenantId: options.principal?.tenant_id ?? "tenant_default",
        aclRoles: options.principal?.roles ?? ["service"],
        scopes: options.scopes ?? ["read"],
        audience,
      });
      headers["Authorization"] = `Bearer ${token}`;
    } else if (options.serviceToken && options.serviceToken.trim().length > 0) {
      headers["Authorization"] = `Bearer ${options.serviceToken.trim()}`;
    }

    const [versionRes, hintsRes] = await Promise.all([
      fetchFn(`${baseUrl}/v1/ontology/version`, {
        method: "GET",
        headers,
        signal: AbortSignal.timeout(timeoutMs),
      }),
      fetchFn(`${baseUrl}/v1/ontology/schema-hints`, {
        method: "GET",
        headers,
        signal: AbortSignal.timeout(timeoutMs),
      }),
    ]);

    if (!versionRes.ok) {
      throw new Error(
        `MeowOntology /v1/ontology/version failed with HTTP ${versionRes.status}`,
      );
    }
    if (!hintsRes.ok) {
      throw new Error(
        `MeowOntology /v1/ontology/schema-hints failed with HTTP ${hintsRes.status}`,
      );
    }

    const versionPayload = (await versionRes.json()) as Record<string, unknown>;
    const hintsPayload = (await hintsRes.json()) as Record<string, unknown>;

    const hintsContainer =
      hintsPayload["schema_hints"] &&
      typeof hintsPayload["schema_hints"] === "object" &&
      !Array.isArray(hintsPayload["schema_hints"])
        ? (hintsPayload["schema_hints"] as Record<string, unknown>)
        : hintsPayload["bundle"] &&
            typeof hintsPayload["bundle"] === "object" &&
            !Array.isArray(hintsPayload["bundle"])
          ? (hintsPayload["bundle"] as Record<string, unknown>)
          : hintsPayload;

    const resolvedVersion = firstNonEmptyOntology(
      typeof versionPayload["version"] === "string" ? versionPayload["version"] : null,
      typeof versionPayload["ontology_version"] === "string"
        ? versionPayload["ontology_version"]
        : null,
      typeof hintsContainer["version"] === "string" ? hintsContainer["version"] : null,
    );
    if (!resolvedVersion) {
      throw new Error("MeowOntology /v1/ontology/version response missing non-empty 'version'");
    }
    const resolvedSha = firstNonEmptyOntology(
      typeof versionPayload["ontology_sha256"] === "string"
        ? versionPayload["ontology_sha256"]
        : null,
      typeof versionPayload["sha256"] === "string" ? versionPayload["sha256"] : null,
      typeof hintsContainer["ontology_sha256"] === "string"
        ? hintsContainer["ontology_sha256"]
        : null,
    );

    const terms =
      hintsContainer["terms"] &&
      typeof hintsContainer["terms"] === "object" &&
      !Array.isArray(hintsContainer["terms"])
        ? (hintsContainer["terms"] as Record<string, string>)
        : undefined;
    const allowedEnums =
      hintsContainer["allowed_enums"] &&
      typeof hintsContainer["allowed_enums"] === "object" &&
      !Array.isArray(hintsContainer["allowed_enums"])
        ? (hintsContainer["allowed_enums"] as Record<string, readonly string[]>)
        : undefined;
    const formulas =
      hintsContainer["formulas"] &&
      typeof hintsContainer["formulas"] === "object" &&
      !Array.isArray(hintsContainer["formulas"])
        ? (hintsContainer["formulas"] as Record<string, string>)
        : undefined;

    return SharedOntologyRegistry.fromOntologyBundle({
      version: resolvedVersion,
      ontology_sha256: resolvedSha,
      terms,
      allowed_enums: allowedEnums,
      formulas,
    });
  }

  public stampEnvelope<T extends Record<string, unknown>>(
    envelope: T,
  ): T & { ontology_version: string; ontology_sha256: string } {
    return {
      ...envelope,
      ontology_version: this.version,
      ontology_sha256: this.ontologySha256(),
    };
  }

  public assertEnvelopeVersion(envelope: OntologyVersionedEnvelope): void {
    const rawVersion = envelope?.ontology_version;
    if (typeof rawVersion !== "string" || rawVersion.trim().length === 0) {
      throw new PolicyDeniedError(
        `ONTOLOGY_VERSION_MISSING: cross-agent envelope must declare ontology_version='${this.version}'.`,
        { ruleId: "ONTOLOGY_VERSION_LOCK" },
      );
    }
    const envVersion = rawVersion.trim();
    if (envVersion !== this.version) {
      throw new PolicyDeniedError(
        `ONTOLOGY_VERSION_DRIFT: cross-agent envelope version '${envVersion}' does not match locked ontology version '${this.version}'.`,
        { ruleId: "ONTOLOGY_VERSION_LOCK" },
      );
    }
    const rawSha = envelope?.ontology_sha256;
    if (typeof rawSha === "string" && rawSha.trim().length > 0) {
      const candidateSha = rawSha.trim();
      const localSha = this.ontologySha256();
      const matchesLocal = timingSafeEqualStr(candidateSha, localSha);
      const matchesRemote =
        this.remote_sha256 !== null && timingSafeEqualStr(candidateSha, this.remote_sha256);
      if (!matchesLocal && !matchesRemote) {
        throw new PolicyDeniedError(
          `ONTOLOGY_SHA256_DRIFT: cross-agent envelope ontology_sha256 does not match locked ontology digest.`,
          { ruleId: "ONTOLOGY_VERSION_LOCK" },
        );
      }
    }
  }

  public registerTerm(term: string, definition: string): void {
    this.terms.set(term.trim(), definition.trim());
  }

  public registerEnum(fieldName: string, allowedValues: readonly string[]): void {
    const uniq = Array.from(new Set(allowedValues.map((v) => String(v).trim())));
    this.allowed_enums.set(fieldName.trim(), Object.freeze(uniq));
  }

  public registerFormula(metricName: string, formula: string): void {
    this.formulas.set(metricName.trim(), formula.trim());
  }

  public ontologySha256(): string {
    const sortedTerms: Record<string, string> = {};
    for (const k of [...this.terms.keys()].sort()) sortedTerms[k] = this.terms.get(k)!;
    const sortedEnums: Record<string, readonly string[]> = {};
    for (const k of [...this.allowed_enums.keys()].sort()) sortedEnums[k] = [...this.allowed_enums.get(k)!];
    const sortedFormulas: Record<string, string> = {};
    for (const k of [...this.formulas.keys()].sort()) sortedFormulas[k] = this.formulas.get(k)!;
    return sha256Hex({
      version: this.version,
      terms: sortedTerms,
      allowed_enums: sortedEnums,
      formulas: sortedFormulas,
    });
  }

  public renderPromptBlock(): string {
    const lines: string[] = [
      `<shared_ontology version="${this.version}" sha256="${this.ontologySha256().slice(0, 16)}">`,
    ];
    if (this.terms.size > 0) {
      lines.push("Terms:");
      for (const k of [...this.terms.keys()].sort()) {
        lines.push(`- ${k}: ${this.terms.get(k)!}`);
      }
    }
    if (this.allowed_enums.size > 0) {
      lines.push("Allowed Enums:");
      for (const k of [...this.allowed_enums.keys()].sort()) {
        lines.push(`- ${k}: ${this.allowed_enums.get(k)!.join(", ")}`);
      }
    }
    if (this.formulas.size > 0) {
      lines.push("Formulas:");
      for (const k of [...this.formulas.keys()].sort()) {
        lines.push(`- ${k} = ${this.formulas.get(k)!}`);
      }
    }
    lines.push("</shared_ontology>");
    return lines.join("\n");
  }

  public validatePayload(payload: Readonly<Record<string, unknown>>): string[] {
    const violations: string[] = [];
    for (const fieldName of [...this.allowed_enums.keys()].sort()) {
      if (fieldName in payload && payload[fieldName] != null) {
        const val = String(payload[fieldName]).trim();
        const allowed = this.allowed_enums.get(fieldName)!;
        if (!allowed.includes(val)) {
          violations.push(
            `ONTOLOGY_ENUM_VIOLATION: '${fieldName}'='${val}' not in [${allowed.join(", ")}]`,
          );
        }
      }
    }
    return violations;
  }
}

export interface ReviewerPosition {
  readonly reviewer_id: string;
  readonly verdict: "UPHOLD" | "REJECT" | "CONCEDE" | "MISSED";
  readonly rationale: string;
}

export interface BlindPanelOutcome {
  readonly status: "CONSENSUS_UPHOLD" | "CONSENSUS_REJECT" | "CONTESTED";
  readonly dispute_points: readonly string[];
  readonly positions: readonly ReviewerPosition[];
}

export class BlindReviewPanel {
  public static adjudicate(positions: readonly ReviewerPosition[]): BlindPanelOutcome {
    if (positions.length === 0) {
      throw new Error("BlindReviewPanel requires at least one reviewer position");
    }
    const verdicts = new Set(positions.map((p) => p.verdict));
    if (verdicts.size === 1 && verdicts.has("UPHOLD")) {
      return Object.freeze({
        status: "CONSENSUS_UPHOLD",
        dispute_points: Object.freeze([]),
        positions: Object.freeze([...positions]),
      });
    }
    if (verdicts.size === 1 && verdicts.has("REJECT")) {
      return Object.freeze({
        status: "CONSENSUS_REJECT",
        dispute_points: Object.freeze([]),
        positions: Object.freeze([...positions]),
      });
    }
    const disputes = Object.freeze(
      positions.map((p) => `${p.reviewer_id}(${p.verdict}): ${p.rationale}`),
    );
    return Object.freeze({
      status: "CONTESTED",
      dispute_points: disputes,
      positions: Object.freeze([...positions]),
    });
  }
}

export class HostOwnedMailbox {
  private readonly clock: ClockPort;
  public readonly max_inboxes: number;
  public readonly max_messages_per_inbox: number;
  private readonly inboxes = new Map<string, Array<Record<string, unknown>>>();

  public constructor(
    options: { clock?: ClockPort; maxInboxes?: number; maxMessagesPerInbox?: number } = {},
  ) {
    this.clock = options.clock ?? new SystemClock();
    this.max_inboxes = Math.max(1, Math.trunc(options.maxInboxes ?? 1024));
    this.max_messages_per_inbox = Math.max(1, Math.trunc(options.maxMessagesPerInbox ?? 200));
  }

  public post(options: { recipient: string; sender: string; content: string }): void {
    let inbox = this.inboxes.get(options.recipient);
    if (!inbox) {
      if (this.inboxes.size >= this.max_inboxes) {
        const oldest = this.inboxes.keys().next().value;
        if (oldest !== undefined) this.inboxes.delete(oldest);
      }
      inbox = [];
      this.inboxes.set(options.recipient, inbox);
    } else {
      // Refresh LRU insertion order
      this.inboxes.delete(options.recipient);
      this.inboxes.set(options.recipient, inbox);
    }
    if (inbox.length >= this.max_messages_per_inbox) {
      inbox.splice(0, inbox.length - this.max_messages_per_inbox + 1);
    }
    inbox.push({
      sender: options.sender,
      content: options.content,
      sent_at_utc: this.clock.nowUtc().toISOString(),
    });
  }

  public drainForHost(recipient: string): Array<Record<string, unknown>> {
    const items = this.inboxes.get(recipient) ?? [];
    this.inboxes.delete(recipient);
    return items;
  }

  public formatTeamClockTail(options: {
    elapsedSeconds: number;
    deadlineSeconds: number;
  }): string {
    return `[TeamClock elapsed=${options.elapsedSeconds.toFixed(1)}s / deadline=${options.deadlineSeconds.toFixed(1)}s]`;
  }
}
