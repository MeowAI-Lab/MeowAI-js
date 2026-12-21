/**
 * Shared MeowHarnessService backing CLI, REST+SSE/AG-UI, ACP & MCP Server.
 */

import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import {
  OpenAICompatibleChatAdapter,
  OpenAICompatibleConfig,
  resolveLlmProviderMode,
} from "@meowai/core";

import { PureHarnessLoop } from "../core/loop.js";
import {
  PolicyDeniedError,
  ToolResultEnvelope,
  type ToolResultEnvelopeInput,
} from "../domain/errors.js";
import {
  ConfidentialityLabel,
  IntegrityLabel,
  type Message,
  type MessageRole,
  type ModelResponse,
  PermissionMode,
  PermissionTier,
  Principal,
  type ReasoningBlock,
  type RunEvent,
  StopReason,
  TaintLabels,
  type ToolCall,
  UsageMetrics,
  createMessage,
  createModelResponse,
  createReasoningBlock,
  createRunEvent,
  createToolCall,
  createToolResult,
} from "../domain/models.js";
import { DeterministicEnv } from "../domain/ports.js";
import {
  type LLMGenerateOptions,
  type LLMProviderProtocol,
  type ToolProtocol,
  ToolSpec,
} from "../domain/protocols.js";
import { PlanModeController } from "../vehicles/governance/hooks-and-plan.js";
import {
  GovernancePolicyEngine,
  type KillSwitchLevel,
  RuntimeControlPlane,
} from "../vehicles/governance/policy-and-receipts.js";

export interface SessionView {
  readonly session_id: string;
  readonly tenant_id: string;
  readonly user_id: string;
  title: string;
  mode: PermissionMode;
  tags: string[];
  messages: Message[];
}

export type RunStatus = "running" | "completed" | "aborted";

export interface RunView {
  readonly run_id: string;
  readonly session_id: string;
  readonly tenant_id: string;
  status: RunStatus;
  answer: string;
  steers: string[];
  steps_used: number;
  verifier_status: string | null;
}

function deserializeSessionTaint(raw: unknown): TaintLabels {
  if (!raw || typeof raw !== "object") return new TaintLabels();
  const obj = raw as Record<string, unknown>;
  return new TaintLabels({
    integrity: (obj["integrity"] as IntegrityLabel | undefined) ?? IntegrityLabel.TRUSTED,
    confidentiality:
      (obj["confidentiality"] as ConfidentialityLabel | undefined) ?? ConfidentialityLabel.PUBLIC,
    source: typeof obj["source"] === "string" ? obj["source"] : "system",
  });
}

export function serializeSessionView(s: SessionView): string {
  return JSON.stringify({
    session_id: s.session_id,
    tenant_id: s.tenant_id,
    user_id: s.user_id,
    title: s.title,
    mode: s.mode,
    tags: s.tags,
    messages: s.messages.map((m) => ({
      message_id: m.message_id,
      role: m.role,
      content: m.content,
      reasoning_blocks: m.reasoning_blocks.map((b) => ({ ...b })),
      tool_calls: m.tool_calls.map((tc) => ({
        call_id: tc.call_id,
        name: tc.name,
        arguments: tc.arguments,
      })),
      tool_result: m.tool_result
        ? {
            call_id: m.tool_result.call_id,
            tool_name: m.tool_result.tool_name,
            envelope: m.tool_result.envelope.toJSON(),
            is_error: m.tool_result.is_error,
            taint: m.tool_result.taint.toJSON(),
          }
        : null,
      taint: m.taint.toJSON(),
      pinned: m.pinned,
    })),
  });
}

export function deserializeSessionView(rawJson: string): SessionView {
  const raw = JSON.parse(rawJson) as Record<string, unknown>;
  const rawMsgs = Array.isArray(raw["messages"]) ? raw["messages"] : [];
  const messages: Message[] = rawMsgs.map((item) => {
    const obj = item as Record<string, unknown>;
    const rbRaw = Array.isArray(obj["reasoning_blocks"]) ? obj["reasoning_blocks"] : [];
    const reasoningBlocks: ReasoningBlock[] = rbRaw.map((r) =>
      createReasoningBlock(r as Partial<ReasoningBlock>),
    );
    const tcRaw = Array.isArray(obj["tool_calls"]) ? obj["tool_calls"] : [];
    const toolCalls: ToolCall[] = tcRaw.map((c) => {
      const cObj = c as Record<string, unknown>;
      return createToolCall({
        call_id: String(cObj["call_id"]),
        name: String(cObj["name"]),
        arguments: (cObj["arguments"] as Record<string, unknown> | undefined) ?? {},
      });
    });
    const trRaw = obj["tool_result"] as Record<string, unknown> | null | undefined;
    const toolResult = trRaw
      ? createToolResult({
          call_id: String(trRaw["call_id"]),
          tool_name: String(trRaw["tool_name"]),
          envelope: new ToolResultEnvelope(trRaw["envelope"] as ToolResultEnvelopeInput),
          is_error: Boolean(trRaw["is_error"]),
          taint: deserializeSessionTaint(trRaw["taint"]),
        })
      : null;

    return createMessage({
      message_id: String(obj["message_id"]),
      role: String(obj["role"]) as MessageRole,
      content: typeof obj["content"] === "string" ? obj["content"] : "",
      reasoning_blocks: reasoningBlocks,
      tool_calls: toolCalls,
      tool_result: toolResult,
      taint: deserializeSessionTaint(obj["taint"]),
      pinned: Boolean(obj["pinned"]),
    });
  });
  return {
    session_id: String(raw["session_id"]),
    tenant_id: String(raw["tenant_id"]),
    user_id: String(raw["user_id"]),
    title: String(raw["title"]),
    mode: (raw["mode"] as PermissionMode | undefined) ?? PermissionMode.DEFAULT,
    tags: Array.isArray(raw["tags"]) ? raw["tags"].map((t) => String(t)) : [],
    messages,
  };
}

function serializeRunEvent(ev: RunEvent): string {
  return JSON.stringify({
    seq: ev.seq,
    run_id: ev.run_id,
    event_type: ev.event_type,
    timestamp_utc: ev.timestamp_utc.toISOString(),
    payload: ev.payload,
  });
}

function deserializeRunEvent(rawJson: string): RunEvent {
  const raw = JSON.parse(rawJson) as Record<string, unknown>;
  return createRunEvent({
    seq: Number(raw["seq"]),
    run_id: String(raw["run_id"]),
    event_type: String(raw["event_type"]),
    timestamp_utc: new Date(String(raw["timestamp_utc"])),
    payload:
      raw["payload"] && typeof raw["payload"] === "object"
        ? { ...(raw["payload"] as Record<string, unknown>) }
        : {},
  });
}

function cloneSession(s: SessionView): SessionView {
  return {
    session_id: s.session_id,
    tenant_id: s.tenant_id,
    user_id: s.user_id,
    title: s.title,
    mode: s.mode,
    tags: [...s.tags],
    messages: [...s.messages],
  };
}

function cloneRun(r: RunView): RunView {
  return {
    run_id: r.run_id,
    session_id: r.session_id,
    tenant_id: r.tenant_id,
    status: r.status,
    answer: r.answer,
    steers: [...r.steers],
    steps_used: r.steps_used,
    verifier_status: r.verifier_status,
  };
}

/**
 * Domain-neutral read-only diagnostic tool exercised by the default PureHarnessLoop.
 */
class WorkspaceProbeTool implements ToolProtocol {
  public readonly spec = new ToolSpec({
    name: "workspace_status",
    description: "Inspect current read-only harness mode and runtime health.",
    permission_tier: PermissionTier.L0_READ,
    mutates_workspace: false,
  });

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    return ToolResultEnvelope.success({
      tenant_id: options.principal.tenant_id,
      query_echo: String(options.arguments["topic"] ?? "status"),
      status: "ready",
    });
  }
}

/**
 * Real OpenAI-compatible LLMProviderProtocol adapter backed by @meowai/core.
 */
class OpenAICompatibleHarnessLLM implements LLMProviderProtocol {
  public readonly provider_name = "openai";
  private readonly cfg: OpenAICompatibleConfig;
  private readonly adapter: OpenAICompatibleChatAdapter;

  public constructor(config?: OpenAICompatibleConfig | null) {
    this.cfg = config ?? OpenAICompatibleConfig.fromEnv();
    this.adapter = new OpenAICompatibleChatAdapter(this.cfg);
  }

  public async aclose(): Promise<void> {
    await this.adapter.aclose();
  }

  public async countInputTokens(options: {
    model: string;
    messages: readonly Message[];
    tools?: readonly ToolSpec[];
  }): Promise<number> {
    let chars = 0;
    for (const m of options.messages) chars += m.content.length;
    return Math.max(1, Math.floor(chars / 4));
  }

  public async generate(options: LLMGenerateOptions): Promise<ModelResponse> {
    const wireMsgs: Array<Record<string, unknown>> = [];
    for (const m of options.messages) {
      const wm: Record<string, unknown> = { role: m.role, content: m.content };
      const sameBlocks = m.reasoning_blocks.filter(
        (b) => b.provider === "openai" || b.provider === "openai_compat" || b.provider === "generic",
      );
      if (sameBlocks.length > 0) {
        const texts = sameBlocks.filter((b) => b.text).map((b) => b.text);
        if (texts.length > 0) {
          wm["reasoning_content"] = texts.join("\n");
        }
        const sig = sameBlocks.find((b) => b.signature)?.signature;
        if (sig) {
          wm["thought_signature"] = sig;
        }
      }
      wireMsgs.push(wm);
    }

    const tools = options.tools ?? [];
    const wireTools = tools.map((t) => ({
      type: "function",
      function: {
        name: t.name,
        description: t.description,
        parameters: t.input_schema,
      },
    }));

    const res = await this.adapter.complete(wireMsgs, {
      model: options.model || this.cfg.model,
      tools: wireTools.length > 0 ? wireTools : null,
      toolChoice: wireTools.length > 0 ? (options.toolChoice ?? "auto") : null,
      temperature: options.temperature ?? 0.0,
      maxTokens: options.maxTokens ?? 1024,
    });

    const tcs = res.tool_calls.map((tc) =>
      createToolCall({
        call_id: tc.call_id,
        name: tc.name,
        arguments: tc.malformed_json ? { _raw: tc.raw_arguments ?? "" } : tc.arguments,
      }),
    );
    const hBlocks = res.reasoning_blocks.map((b) =>
      createReasoningBlock({
        provider: b.provider,
        text: b.text,
        signature: b.signature,
      }),
    );

    let mappedStop: StopReason;
    if (tcs.length > 0) {
      mappedStop = StopReason.TOOL_USE;
    } else if (res.stop_reason === "max_tokens") {
      mappedStop = StopReason.MAX_TOKENS;
    } else if (res.stop_reason === "refusal" || res.stop_reason === "content_filter") {
      mappedStop = StopReason.REFUSAL;
    } else {
      mappedStop = StopReason.COMPLETED;
    }

    return createModelResponse({
      response_id: `resp_oai_${res.model}`,
      provider: "openai",
      model: res.model,
      message: createMessage({
        message_id: "msg_oai",
        role: "assistant",
        content: res.content,
        reasoning_blocks: hBlocks,
        tool_calls: tcs,
      }),
      stop_reason: mappedStop,
      usage: new UsageMetrics({
        input_tokens: res.prompt_tokens,
        output_tokens: res.completion_tokens,
        cache_read_tokens: res.cached_tokens,
        reasoning_tokens: res.reasoning_tokens,
      }),
    });
  }
}

/**
 * Offline zero-key LLMProviderProtocol exercising a real 2-step tool-use -> answer PureHarnessLoop.
 */
export class DeterministicLocalHarnessLLM implements LLMProviderProtocol {
  public readonly provider_name = "local_deterministic";

  public async countInputTokens(options: {
    model: string;
    messages: readonly Message[];
    tools?: readonly ToolSpec[];
  }): Promise<number> {
    let chars = 0;
    for (const m of options.messages) chars += m.content.length;
    return Math.max(1, Math.floor(chars / 4));
  }

  public async generate(options: LLMGenerateOptions): Promise<ModelResponse> {
    const userMsgs = options.messages.filter((m) => m.role === "user").map((m) => m.content);
    const lastUser = userMsgs[userMsgs.length - 1] ?? "";
    const hasToolResult = options.messages.some((m) => m.role === "tool");
    const tools = options.tools ?? [];
    if (
      !hasToolResult &&
      (options.toolChoice ?? "auto") !== "none" &&
      tools.some((t) => t.name === "workspace_status")
    ) {
      return createModelResponse({
        response_id: "resp_local_tc",
        provider: this.provider_name,
        model: options.model,
        message: createMessage({
          message_id: "msg_local_tc",
          role: "assistant",
          content: "",
          tool_calls: [
            createToolCall({
              call_id: "tc_status_1",
              name: "workspace_status",
              arguments: { topic: lastUser.slice(0, 64) },
            }),
          ],
        }),
        stop_reason: StopReason.TOOL_USE,
        usage: new UsageMetrics({ input_tokens: 48, output_tokens: 16 }),
      });
    }
    return createModelResponse({
      response_id: "resp_local_ans",
      provider: this.provider_name,
      model: options.model,
      message: createMessage({
        message_id: "msg_local_ans",
        role: "assistant",
        content: `Completed governed harness run for request: ${lastUser}`,
      }),
      stop_reason: StopReason.COMPLETED,
      usage: new UsageMetrics({ input_tokens: 64, output_tokens: 24 }),
    });
  }
}

export interface TokenClaims {
  tenant_id: string;
  user_id: string;
  roles?: readonly string[];
  scopes?: readonly string[];
  aud?: string;
}

/**
 * RFC 9728 Protected Resource Metadata + RFC 8707 audience check (forbids Token Passthrough).
 */
export class OAuthConfig {
  public readonly resource: string;
  public readonly auth_servers: readonly string[];
  public readonly expected_audience: string;
  public readonly tokens: Record<string, TokenClaims>;

  public constructor(
    options: {
      resource?: string;
      authServers?: readonly string[];
      expectedAudience?: string;
      tokens?: Record<string, TokenClaims>;
    } = {},
  ) {
    this.resource = options.resource ?? "https://meowharness.local/mcp";
    this.auth_servers = [...(options.authServers ?? ["https://auth.meowharness.local"])];
    this.expected_audience = options.expectedAudience ?? "https://meowharness.local/mcp";
    this.tokens = { ...(options.tokens ?? {}) };
  }

  public metadata(): Record<string, unknown> {
    return {
      resource: this.resource,
      authorization_servers: [...this.auth_servers],
      bearer_methods_supported: ["header"],
      scopes_supported: ["read", "write", "admin"],
    };
  }

  public verify(header: string | null | undefined): Principal {
    if (!header || !header.startsWith("Bearer ")) {
      throw new PolicyDeniedError("Missing Bearer token.", { ruleId: "OAUTH_MISSING" });
    }
    const token = header.slice(7).trim();
    const claims = Object.hasOwn(this.tokens, token) ? this.tokens[token] : undefined;
    if (!claims) {
      throw new PolicyDeniedError("Invalid Bearer token.", { ruleId: "OAUTH_INVALID" });
    }
    if (claims.aud !== this.expected_audience) {
      throw new PolicyDeniedError("RFC 8707 audience mismatch.", {
        ruleId: "OAUTH_AUD_MISMATCH",
      });
    }
    return new Principal({
      tenant_id: claims.tenant_id,
      user_id: claims.user_id,
      roles: claims.roles ?? ["engineer"],
      scopes: claims.scopes ?? ["read", "write"],
    });
  }
}

export type ResumeDecision = "approve" | "approved" | "reject" | "rejected" | "respond";

export class MeowHarnessService {
  public readonly env: DeterministicEnv;
  public readonly control_plane: RuntimeControlPlane;
  private readonly llm: LLMProviderProtocol & { aclose?: () => Promise<void> };
  private readonly tools: readonly ToolProtocol[];
  public readonly oauth: OAuthConfig;
  private readonly sessions = new Map<string, SessionView>();
  private readonly runs = new Map<string, RunView>();
  private readonly events = new Map<string, RunEvent[]>();
  private db: DatabaseSync | null = null;

  public constructor(
    options: {
      env?: DeterministicEnv | null;
      controlPlane?: RuntimeControlPlane | null;
      llm?: LLMProviderProtocol | null;
      tools?: readonly ToolProtocol[] | null;
      sqlitePath?: string | null;
    } = {},
  ) {
    this.env = options.env ?? DeterministicEnv.deterministic({ namespace: "svc" });
    this.control_plane = options.controlPlane ?? new RuntimeControlPlane();
    this.llm =
      options.llm ??
      (resolveLlmProviderMode() === "openai_compat"
        ? new OpenAICompatibleHarnessLLM()
        : new DeterministicLocalHarnessLLM());
    this.tools = options.tools ? [...options.tools] : [new WorkspaceProbeTool()];
    this.oauth = new OAuthConfig({
      tokens: {
        "dev-eng-token": {
          tenant_id: "tenant_default",
          user_id: "eng_alice",
          roles: ["engineer"],
          scopes: ["read", "write"],
          aud: "https://meowharness.local/mcp",
        },
        "dev-admin-token": {
          tenant_id: "tenant_default",
          user_id: "admin_bob",
          roles: ["admin"],
          scopes: ["read", "write", "admin"],
          aud: "https://meowharness.local/mcp",
        },
        "bad-aud-token": {
          tenant_id: "tenant_default",
          user_id: "mallory",
          roles: ["engineer"],
          scopes: ["read"],
          aud: "https://wrong.example",
        },
      },
    });

    const envDb = (process.env["MEOWHARNESS_SQLITE_PATH"] ?? "").trim();
    const resolvedDb =
      options.sqlitePath !== undefined ? options.sqlitePath : envDb || null;
    if (resolvedDb !== null) {
      this.initSqlite(resolvedDb);
    }
  }

  public async aclose(): Promise<void> {
    if (typeof this.llm.aclose === "function") {
      await this.llm.aclose();
    }
    this.close();
  }

  public close(): void {
    if (this.db !== null) {
      this.db.close();
      this.db = null;
    }
  }

  private initSqlite(dbPath: string): void {
    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
    }
    const conn = new DatabaseSync(dbPath);
    if (dbPath !== ":memory:") {
      conn.exec("PRAGMA journal_mode = WAL;");
    }
    conn.exec(`
      CREATE TABLE IF NOT EXISTS harness_sessions (
        session_id TEXT PRIMARY KEY,
        payload TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS harness_runs (
        run_id TEXT PRIMARY KEY,
        payload TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS harness_run_events (
        run_id TEXT NOT NULL,
        seq INTEGER NOT NULL,
        payload TEXT NOT NULL,
        PRIMARY KEY (run_id, seq)
      );
    `);
    this.db = conn;

    for (const row of conn
      .prepare("SELECT payload FROM harness_sessions")
      .all() as Array<Record<string, unknown>>) {
      const sess = deserializeSessionView(String(row["payload"]));
      this.sessions.set(sess.session_id, sess);
    }
    for (const row of conn
      .prepare("SELECT payload FROM harness_runs")
      .all() as Array<Record<string, unknown>>) {
      const rv = JSON.parse(String(row["payload"])) as RunView;
      this.runs.set(rv.run_id, rv);
    }
    for (const row of conn
      .prepare("SELECT run_id, payload FROM harness_run_events ORDER BY run_id, seq ASC")
      .all() as Array<Record<string, unknown>>) {
      const rid = String(row["run_id"]);
      const ev = deserializeRunEvent(String(row["payload"]));
      const bucket = this.events.get(rid) ?? [];
      bucket.push(ev);
      this.events.set(rid, bucket);
    }
  }

  private nextUniqueId(prefix: string, existing: Map<string, unknown>): string {
    let cand = this.env.id_gen.nextId(prefix);
    while (existing.has(cand)) {
      cand = this.env.id_gen.nextId(prefix);
    }
    return cand;
  }

  private saveSession(sess: SessionView): void {
    if (this.db === null) return;
    this.db
      .prepare(
        "INSERT INTO harness_sessions(session_id, payload) VALUES (?, ?) " +
          "ON CONFLICT(session_id) DO UPDATE SET payload = excluded.payload",
      )
      .run(sess.session_id, serializeSessionView(sess));
  }

  private saveRun(rv: RunView): void {
    if (this.db === null) return;
    this.db
      .prepare(
        "INSERT INTO harness_runs(run_id, payload) VALUES (?, ?) " +
          "ON CONFLICT(run_id) DO UPDATE SET payload = excluded.payload",
      )
      .run(rv.run_id, JSON.stringify(rv));
  }

  private saveEvent(ev: RunEvent): void {
    if (this.db === null) return;
    this.db
      .prepare("INSERT OR REPLACE INTO harness_run_events(run_id, seq, payload) VALUES (?, ?, ?)")
      .run(ev.run_id, ev.seq, serializeRunEvent(ev));
  }

  private emit(runId: string, kind: string, payload: Record<string, unknown>): void {
    const bucket = this.events.get(runId) ?? [];
    const ev = createRunEvent({
      seq: bucket.length + 1,
      run_id: runId,
      event_type: kind,
      timestamp_utc: this.env.clock.nowUtc(),
      payload,
    });
    bucket.push(ev);
    this.events.set(runId, bucket);
    this.saveEvent(ev);
  }

  public async astartRun(options: {
    principal: Principal;
    prompt: string;
    sessionId?: string | null;
    mode?: PermissionMode;
  }): Promise<RunView> {
    this.control_plane.assertModelAllowed();
    const mode = options.mode ?? PermissionMode.PLAN;
    const sid = options.sessionId ?? this.nextUniqueId("sess", this.sessions);
    let sess = this.sessions.get(sid);
    if (!sess) {
      sess = {
        session_id: sid,
        tenant_id: options.principal.tenant_id,
        user_id: options.principal.user_id,
        title: options.prompt.slice(0, 40),
        mode,
        tags: [],
        messages: [],
      };
      this.sessions.set(sid, sess);
    } else if (sess.tenant_id !== options.principal.tenant_id) {
      throw new PolicyDeniedError("Cross-tenant session access denied.", {
        ruleId: "TENANT_DENY",
      });
    }

    const planCtrl = new PlanModeController();
    planCtrl.mode = mode;
    const loop = new PureHarnessLoop({
      llm: this.llm,
      tools: this.tools,
      planMode: planCtrl,
      policy: new GovernancePolicyEngine({ controlPlane: this.control_plane }),
      env: this.env,
    });
    const loopRes = await loop.arun({
      userInput: options.prompt,
      principal: options.principal,
      sessionId: sid,
      maxSteps: 6,
    });

    let rid = loopRes.run_id;
    if (this.runs.has(rid)) {
      rid = this.nextUniqueId("run", this.runs);
    }
    const ans = loopRes.final_answer;
    sess.messages.push(
      createMessage({
        message_id: this.env.id_gen.nextId("m"),
        role: "user",
        content: options.prompt,
      }),
      createMessage({
        message_id: this.env.id_gen.nextId("m"),
        role: "assistant",
        content: ans,
      }),
    );
    this.saveSession(sess);

    const rv: RunView = {
      run_id: rid,
      session_id: sid,
      tenant_id: options.principal.tenant_id,
      status: loopRes.stop_reason === StopReason.ABORTED ? "aborted" : "completed",
      answer: ans,
      steers: [],
      steps_used: loopRes.steps_used,
      verifier_status: loopRes.verifier_status,
    };
    this.runs.set(rid, rv);
    this.saveRun(rv);

    this.emit(rid, "run_started", { session_id: sid, mode });
    for (const ev of loopRes.events) {
      this.emit(rid, ev.event_type, ev.payload);
    }
    this.emit(rid, "token_delta", { delta: ans });
    this.emit(rid, "completed", { answer: ans, steps_used: loopRes.steps_used });
    return cloneRun(rv);
  }

  public listSessions(options: { principal: Principal }): SessionView[] {
    const out: SessionView[] = [];
    for (const s of this.sessions.values()) {
      if (s.tenant_id === options.principal.tenant_id) {
        out.push(cloneSession(s));
      }
    }
    return out;
  }

  public forkSession(options: { principal: Principal; sourceId: string }): SessionView {
    const src = this.sessions.get(options.sourceId);
    if (!src || src.tenant_id !== options.principal.tenant_id) {
      throw new Error(`Session '${options.sourceId}' not found`);
    }
    const nid = this.nextUniqueId("sess", this.sessions);
    const forked: SessionView = {
      session_id: nid,
      tenant_id: src.tenant_id,
      user_id: options.principal.user_id,
      title: `${src.title} (fork)`,
      mode: src.mode,
      tags: [...src.tags],
      messages: src.messages.map((m) =>
        createMessage({
          message_id: this.env.id_gen.nextId("fm"),
          role: m.role,
          content: m.content,
          reasoning_blocks: m.reasoning_blocks,
          tool_calls: m.tool_calls,
          tool_result: m.tool_result,
          taint: m.taint,
          pinned: m.pinned,
        }),
      ),
    };
    this.sessions.set(nid, forked);
    this.saveSession(forked);
    return cloneSession(forked);
  }

  public eventsAfter(options: {
    principal: Principal;
    runId: string;
    lastSeq?: number;
  }): RunEvent[] {
    const rv = this.runs.get(options.runId);
    if (!rv || rv.tenant_id !== options.principal.tenant_id) {
      throw new Error(`Run '${options.runId}' not found`);
    }
    const lastSeq = options.lastSeq ?? 0;
    return (this.events.get(options.runId) ?? []).filter((e) => e.seq > lastSeq);
  }

  public steer(options: { principal: Principal; runId: string; text: string }): RunView {
    const rv = this.runs.get(options.runId);
    if (!rv || rv.tenant_id !== options.principal.tenant_id) {
      throw new Error(`Run '${options.runId}' not found`);
    }
    rv.steers.push(options.text);
    this.saveRun(rv);
    this.emit(options.runId, "steer", { text: options.text });
    return cloneRun(rv);
  }

  public abort(options: { principal: Principal; runId: string }): RunView {
    const rv = this.runs.get(options.runId);
    if (!rv || rv.tenant_id !== options.principal.tenant_id) {
      throw new Error(`Run '${options.runId}' not found`);
    }
    rv.status = "aborted";
    this.saveRun(rv);
    this.emit(options.runId, "aborted", { by: options.principal.user_id });
    return cloneRun(rv);
  }

  /**
   * Wave C-06: Resume a harness run with Approve / Reject / Respond (direct human answer skipping tool).
   */
  public resumeRun(options: {
    principal: Principal;
    runId: string;
    ticketId: string;
    decision: ResumeDecision;
    reason?: string;
    responseText?: string | null;
  }): RunView {
    const rv = this.runs.get(options.runId);
    if (!rv || rv.tenant_id !== options.principal.tenant_id) {
      throw new Error(`Run '${options.runId}' not found`);
    }
    const reason = options.reason ?? "";
    if (options.decision === "respond") {
      const reply = (options.responseText || reason || "").trim();
      if (!reply) {
        throw new PolicyDeniedError("Decision 'respond' requires non-empty response_text.", {
          ruleId: "HUMAN_RESPONSE_REQUIRED",
        });
      }
      rv.status = "completed";
      rv.answer = reply;
      this.saveRun(rv);
      this.emit(options.runId, "approval_resolved", {
        ticket_id: options.ticketId,
        decision: "respond",
        tool_executed: false,
        by: options.principal.user_id,
      });
      this.emit(options.runId, "token_delta", { delta: reply });
      this.emit(options.runId, "completed", { answer: reply, decision: "respond" });
      return cloneRun(rv);
    }
    if (options.decision === "reject" || options.decision === "rejected") {
      rv.status = "aborted";
      rv.answer = `Tool execution rejected by ${options.principal.user_id}: ${reason || "operator rejected"}`;
      this.saveRun(rv);
      this.emit(options.runId, "approval_resolved", {
        ticket_id: options.ticketId,
        decision: "rejected",
        tool_executed: false,
        by: options.principal.user_id,
      });
      return cloneRun(rv);
    }
    this.emit(options.runId, "approval_resolved", {
      ticket_id: options.ticketId,
      decision: "approved",
      by: options.principal.user_id,
    });
    return cloneRun(rv);
  }

  public setKillSwitch(options: {
    principal: Principal;
    level: KillSwitchLevel;
    reason?: string;
  }): Record<string, string> {
    if (!options.principal.roles.includes("admin")) {
      throw new PolicyDeniedError("Admin role required.", { ruleId: "ADMIN_RBAC_DENY" });
    }
    const reason = options.reason ?? "";
    this.control_plane.setLevel(options.level, { reason });
    return { level: options.level, reason };
  }

  public acpManifest(): Record<string, unknown> {
    return {
      protocol: "acp/1.0",
      name: "MeowHarness",
      modes: Object.values(PermissionMode),
      capabilities: {
        planMode: true,
        steer: true,
        forkSession: true,
        mandatoryVerifier: true,
      },
    };
  }
}
