/**
 * Unified 8-Backend + External AG-UI Protocol Normalization Adapter Layer.
 *
 * Standardized via `MeowCore`: ALL 8 sibling Node/TypeScript backends expose unified `GET /healthz`
 * and unified `POST /v1/admin/kill-switch` (`{level, reason}`), while preserving legacy aliases!
 */

import {
  composeControlledPromptEnvelope,
  type OutputStyleConfig,
  type PageContext,
  type SelectionAnchor,
} from "@/shared/interaction-modes";
import type {
  BackendKind,
  DoubleTextingStrategy,
  HarnessMode,
  KillSwitchLevel,
} from "@/shared/protocol";
import {
  buildBackendAuthHeaders,
  type SessionPrincipal,
} from "@/server/auth/session";
import {
  mintMeowHubApprovalSignature,
  mintMeowVoiceApprovalChallenge,
} from "@/server/crypto/receipts";
import type { DurableEventLog } from "@/server/streaming/event-log";

export type RealBackendKind = Exclude<BackendKind, "agui_external">;

export interface BackendEndpointConfig {
  readonly kind: RealBackendKind;
  readonly label: string;
  readonly baseUrl: string;
  readonly healthPath: string;
  readonly defaultPort: number;
  readonly supportsStreaming: boolean;
  readonly supportsSteer: boolean;
  readonly supportsKillSwitch: boolean;
  readonly supportsEditAndApprove: boolean;
}

const DEFAULT_EDIT_APPROVE_BACKENDS: readonly string[] = ["meowflow", "meowharness"];

export const ALL_REAL_BACKENDS: readonly RealBackendKind[] = [
  "meowrag",
  "meowwiki",
  "meowflow",
  "meowharness",
  "meowgate",
  "meowvoice",
  "meowhub",
  "meowontology",
];

const ALL_REAL_BACKEND_SET: ReadonlySet<string> = new Set(ALL_REAL_BACKENDS);

/**
 * Returns the subset of enabled backends configured via `MEOWCONSOLE_ENABLED_BACKENDS`
 * (comma-separated, e.g. `meowrag,meowwiki,meowontology`).
 * When unset or blank, defaults to all 8 registered backends (100% backward compatible).
 */
export function getEnabledBackends(): RealBackendKind[] {
  const raw = process.env.MEOWCONSOLE_ENABLED_BACKENDS;
  if (raw === undefined || raw.trim() === "") {
    return [...ALL_REAL_BACKENDS];
  }
  const seen = new Set<RealBackendKind>();
  const result: RealBackendKind[] = [];
  for (const part of raw.split(",")) {
    const normalized = part.trim().toLowerCase();
    if (ALL_REAL_BACKEND_SET.has(normalized) && !seen.has(normalized as RealBackendKind)) {
      const kind = normalized as RealBackendKind;
      seen.add(kind);
      result.push(kind);
    }
  }
  return result;
}

export function isBackendEnabled(kind: string): boolean {
  const normalized = kind.trim().toLowerCase();
  return getEnabledBackends().includes(normalized as RealBackendKind);
}

function getConfiguredEditApproveBackends(): ReadonlySet<string> {
  const envVal = process.env.MEOWCONSOLE_EDIT_APPROVE_BACKENDS;
  if (envVal === undefined) {
    return new Set(DEFAULT_EDIT_APPROVE_BACKENDS);
  }
  const raw = envVal.trim();
  if (!raw) return new Set();
  return new Set(
    raw
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
  );
}

function buildFullBackendRegistry(): Record<RealBackendKind, BackendEndpointConfig> {
  const editEnabled = getConfiguredEditApproveBackends();
  return {
    meowrag: {
      kind: "meowrag",
      label: "MeowRAG (Agentic RAG)",
      baseUrl: (process.env.MEOWRAG_URL ?? "http://127.0.0.1:8000").replace(/\/$/, ""),
      healthPath: "/healthz",
      defaultPort: 8000,
      supportsStreaming: true,
      supportsSteer: true,
      supportsKillSwitch: true,
      supportsEditAndApprove: editEnabled.has("meowrag"),
    },
    meowwiki: {
      kind: "meowwiki",
      label: "MeowWiki (LLM Wiki)",
      baseUrl: (process.env.MEOWWIKI_URL ?? "http://127.0.0.1:8020").replace(/\/$/, ""),
      healthPath: "/healthz",
      defaultPort: 8020,
      supportsStreaming: false,
      supportsSteer: false,
      supportsKillSwitch: true,
      supportsEditAndApprove: editEnabled.has("meowwiki"),
    },
    meowflow: {
      kind: "meowflow",
      label: "MeowFlow (状态图编排)",
      baseUrl: (process.env.MEOWFLOW_URL ?? "http://127.0.0.1:8010").replace(/\/$/, ""),
      healthPath: "/healthz",
      defaultPort: 8010,
      supportsStreaming: true,
      supportsSteer: true,
      supportsKillSwitch: true,
      supportsEditAndApprove: editEnabled.has("meowflow"),
    },
    meowharness: {
      kind: "meowharness",
      label: "MeowHarness (纯 Harness)",
      baseUrl: (process.env.MEOWHARNESS_URL ?? "http://127.0.0.1:8090").replace(/\/$/, ""),
      healthPath: "/healthz",
      defaultPort: 8090,
      supportsStreaming: true,
      supportsSteer: true,
      supportsKillSwitch: true,
      supportsEditAndApprove: editEnabled.has("meowharness"),
    },
    meowgate: {
      kind: "meowgate",
      label: "MeowGate (System-1 路由/批处理)",
      baseUrl: (process.env.MEOWGATE_URL ?? "http://127.0.0.1:8095").replace(/\/$/, ""),
      healthPath: "/healthz",
      defaultPort: 8095,
      supportsStreaming: true,
      supportsSteer: false,
      supportsKillSwitch: true,
      supportsEditAndApprove: editEnabled.has("meowgate"),
    },
    meowvoice: {
      kind: "meowvoice",
      label: "MeowVoice (实时全双工音视频)",
      baseUrl: (process.env.MEOWVOICE_URL ?? "http://127.0.0.1:8030").replace(/\/$/, ""),
      healthPath: "/healthz",
      defaultPort: 8030,
      supportsStreaming: true,
      supportsSteer: true,
      supportsKillSwitch: true,
      // Fail-closed: MeowVoice uses immutable signed approval payloads
      supportsEditAndApprove: false,
    },
    meowhub: {
      kind: "meowhub",
      label: "MeowHub (多 Harness 统一托管网关)",
      baseUrl: (process.env.MEOWHUB_URL ?? "http://127.0.0.1:8040").replace(/\/$/, ""),
      healthPath: "/healthz",
      defaultPort: 8040,
      supportsStreaming: true,
      supportsSteer: true,
      supportsKillSwitch: true,
      // Fail-closed: MeowHub uses immutable signed approval payloads
      supportsEditAndApprove: false,
    },
    meowontology: {
      kind: "meowontology",
      label: "MeowOntology (语义本体治理)",
      baseUrl: (process.env.MEOWONTOLOGY_URL ?? "http://127.0.0.1:8050").replace(/\/$/, ""),
      healthPath: "/healthz",
      defaultPort: 8050,
      supportsStreaming: false,
      supportsSteer: false,
      supportsKillSwitch: true,
      supportsEditAndApprove: false,
    },
  };
}

export function getBackendRegistry(): Record<RealBackendKind, BackendEndpointConfig> {
  const full = buildFullBackendRegistry();
  const raw = process.env.MEOWCONSOLE_ENABLED_BACKENDS;
  if (raw === undefined || raw.trim() === "") {
    return full;
  }
  const enabled = getEnabledBackends();
  const subset: Partial<Record<RealBackendKind, BackendEndpointConfig>> = {};
  for (const kind of enabled) {
    subset[kind] = full[kind];
  }
  return subset as Record<RealBackendKind, BackendEndpointConfig>;
}

export function doesBackendSupportEditAndApprove(backend: string): boolean {
  const reg = getBackendRegistry();
  if (Object.prototype.hasOwnProperty.call(reg, backend)) {
    return reg[backend as RealBackendKind].supportsEditAndApprove;
  }
  return false;
}

export function doesBackendSupportRespond(backend: string): boolean {
  return backend !== "meowvoice" && backend !== "meowhub";
}

function hasUnsafePathSegments(rawPath: string): boolean {
  const pathOnly = rawPath.split(/[?#]/, 1)[0] ?? "";
  for (const segment of pathOnly.split("/")) {
    if (segment === "." || segment === "..") return true;
    try {
      const decoded = decodeURIComponent(segment);
      if (decoded === "." || decoded === ".." || decoded.includes("/") || decoded.includes("\\")) {
        return true;
      }
    } catch {
      return true;
    }
  }
  return false;
}

function assertSafeRemoteRunId(remoteRunId: string): string {
  const trimmed = remoteRunId.trim();
  if (
    !trimmed ||
    /[\u0000-\u001F\u007F/\\?#]/.test(trimmed) ||
    trimmed === "." ||
    trimmed === ".."
  ) {
    throw new Error(`SSRF_BLOCKED: Invalid remoteRunId '${remoteRunId}'.`);
  }
  return encodeURIComponent(trimmed);
}

/** Build exact normalized run-creation HTTP request for any of the 7 sibling backends. */
export function buildNormalizedStartRequest(params: {
  readonly backend: RealBackendKind;
  readonly input: string;
  readonly sessionId: string;
  readonly tenantId?: string;
  readonly mode?: HarnessMode;
  readonly strategy?: DoubleTextingStrategy;
  readonly waitTimeoutSeconds?: number;
  readonly pageContext?: PageContext;
  readonly outputStyle?: OutputStyleConfig;
  readonly selectionAnchor?: SelectionAnchor;
}): { readonly url: string; readonly method: "POST"; readonly body: Record<string, unknown>; readonly twoStepStream: boolean } {
  const reg = getBackendRegistry()[params.backend];
  const effectiveTenantId = params.tenantId?.trim() || "tenant_default";
  const effectiveInput = composeControlledPromptEnvelope({
    input: params.input,
    pageContext: params.pageContext,
    outputStyle: params.outputStyle,
    selectionAnchor: params.selectionAnchor,
  });
  switch (params.backend) {
    case "meowrag":
      return {
        url: `${reg.baseUrl}/v1/query/stream`,
        method: "POST",
        body: { question: effectiveInput, mode: "auto", session_id: params.sessionId },
        twoStepStream: false,
      };
    case "meowwiki":
      return {
        url: `${reg.baseUrl}/v1/wiki/query`,
        method: "POST",
        body: { question: effectiveInput },
        twoStepStream: false,
      };
    case "meowflow":
      return {
        url: `${reg.baseUrl}/v1/runs`,
        method: "POST",
        body: {
          query: effectiveInput,
          session_id: params.sessionId,
          ...(params.strategy ? { double_texting: params.strategy } : {}),
          ...(params.waitTimeoutSeconds !== undefined
            ? { wait_timeout_seconds: params.waitTimeoutSeconds }
            : {}),
        },
        twoStepStream: true,
      };
    case "meowharness":
      return {
        url: `${reg.baseUrl}/v1/runs`,
        method: "POST",
        body: { prompt: effectiveInput, session_id: params.sessionId, mode: params.mode ?? "plan" },
        twoStepStream: true,
      };
    case "meowgate":
      return {
        url: `${reg.baseUrl}/v1/route`,
        method: "POST",
        body: { text: effectiveInput },
        twoStepStream: false,
      };
    case "meowvoice":
      return {
        url: `${reg.baseUrl}/v1/sessions`,
        method: "POST",
        body: { prompt: effectiveInput, direction: "webrtc", tenant_id: effectiveTenantId },
        twoStepStream: true,
      };
    case "meowhub":
      return {
        url: `${reg.baseUrl}/v1/sessions`,
        method: "POST",
        body: { prompt: effectiveInput, harness_kind: "claude-code", org_id: effectiveTenantId },
        twoStepStream: true,
      };
    case "meowontology":
      return {
        url: `${reg.baseUrl}/v1/ontology/query`,
        method: "POST",
        body: { question: effectiveInput, tenant_id: effectiveTenantId },
        twoStepStream: false,
      };
  }
}

/**
 * Build exact Step-2 SSE stream URL for two-step backends (`twoStepStream: true`).
 * Enforces strict SSRF & credential exfiltration protection on upstream-supplied `stream_url`:
 * allows ONLY relative paths starting with `/` (not `//`) OR exact same-origin URLs matching `reg.baseUrl`,
 * with zero userinfo, zero backslashes, and zero dot-segments.
 */
export function buildNormalizedStreamUrl(
  backend: RealBackendKind,
  remoteRunId: string,
  explicitStreamPath?: string,
): string {
  const reg = getBackendRegistry()[backend];
  const baseOriginUrl = new URL(reg.baseUrl);
  let resolvedUrl: URL;

  if (explicitStreamPath !== undefined) {
    const raw = explicitStreamPath.trim();
    if (!raw || /[\u0000-\u001F\u007F\\]/.test(raw)) {
      throw new Error(`SSRF_BLOCKED: Upstream stream_url contains forbidden characters.`);
    }
    if (raw.startsWith("//")) {
      throw new Error(`SSRF_BLOCKED: Protocol-relative upstream stream_url is forbidden.`);
    }
    if (raw.startsWith("/")) {
      if (hasUnsafePathSegments(raw)) {
        throw new Error(`SSRF_BLOCKED: Upstream stream_url contains dot-segments or path traversal.`);
      }
      resolvedUrl = new URL(raw, baseOriginUrl);
    } else if (/^https?:\/\//i.test(raw)) {
      let parsed: URL;
      try {
        parsed = new URL(raw);
      } catch {
        throw new Error(`SSRF_BLOCKED: Malformed absolute upstream stream_url.`);
      }
      if (parsed.username || parsed.password) {
        throw new Error(`SSRF_BLOCKED: Upstream stream_url must not contain userinfo credentials.`);
      }
      const afterOrigin = raw.slice(parsed.origin.length);
      if (hasUnsafePathSegments(afterOrigin)) {
        throw new Error(`SSRF_BLOCKED: Upstream stream_url contains dot-segments or path traversal.`);
      }
      resolvedUrl = parsed;
    } else {
      throw new Error(
        `SSRF_BLOCKED: Upstream stream_url must be a leading-'/' relative path or same-origin HTTP(S) URL.`,
      );
    }

    if (resolvedUrl.origin !== baseOriginUrl.origin) {
      throw new Error(
        `SSRF_BLOCKED: Cross-origin upstream stream_url '${resolvedUrl.origin}' does not match '${baseOriginUrl.origin}'.`,
      );
    }
    if (resolvedUrl.username || resolvedUrl.password) {
      throw new Error(`SSRF_BLOCKED: Upstream stream_url must not contain userinfo credentials.`);
    }
    if (hasUnsafePathSegments(resolvedUrl.pathname)) {
      throw new Error(`SSRF_BLOCKED: Normalized upstream stream_url contains unsafe path segments.`);
    }
  } else {
    const safeRunId = assertSafeRemoteRunId(remoteRunId);
    let pathStr: string;
    if (backend === "meowrag") {
      pathStr = `/v1/runs/${safeRunId}/events`;
    } else if (backend === "meowflow" || backend === "meowharness") {
      pathStr = `/v1/runs/${safeRunId}/stream`;
    } else if (backend === "meowvoice" || backend === "meowhub") {
      pathStr = `/v1/sessions/${safeRunId}/stream`;
    } else {
      pathStr = `/v1/runs/${safeRunId}/stream`;
    }
    resolvedUrl = new URL(pathStr, baseOriginUrl);
  }

  // Single-turn MeowVoice stream must request `?once=true` so it finishes cleanly instead of hanging on keep-alive.
  if (backend === "meowvoice" && !resolvedUrl.search) {
    resolvedUrl.search = "?once=true";
  }
  return resolvedUrl.toString();
}

/** Build exact HITL approval resume/approve request for the originating sibling backend. */
export function buildNormalizedApprovalResumeRequest(params: {
  readonly backend: string;
  readonly remoteRunId: string;
  readonly ticketId: string;
  readonly decision: "approved" | "edit_and_approve" | "rejected" | "respond";
  readonly hmacChallenge: string;
  readonly reason: string;
  readonly responseText?: string;
  readonly editedArgs?: Record<string, unknown>;
  readonly updatedActionDigest?: string;
  readonly expectedPlanHash?: string;
  readonly remoteHmacChallenge?: string;
  readonly remoteHmacSignature?: string;
  readonly tenantId?: string;
  readonly toolName?: string;
  readonly toolCallId?: string;
  readonly args?: Record<string, unknown>;
  readonly inputDigest?: string;
  readonly actionDigest?: string;
  readonly expectedVersion?: number;
  readonly policyVersion?: string;
  readonly assignmentVersion?: number;
  readonly expiresAt?: string;
}): { readonly backend: RealBackendKind; readonly url: string; readonly body: Record<string, unknown> } | null {
  const reg = getBackendRegistry();

  if (params.decision === "edit_and_approve") {
    if (!doesBackendSupportEditAndApprove(params.backend)) {
      throw new Error(
        `EDIT_AND_APPROVE_UNSUPPORTED: Backend '${params.backend}' does not support argument mutation on approval resume.`,
      );
    }
    if (!params.editedArgs || Object.keys(params.editedArgs).length === 0) {
      throw new Error("EDITED_ARGS_VALIDATION_FAILED: edit_and_approve requires editedArgs.");
    }
  }

  const safeRunId = assertSafeRemoteRunId(params.remoteRunId);

  if (params.backend === "meowflow") {
    return {
      backend: "meowflow",
      url: `${reg.meowflow.baseUrl}/v1/runs/${safeRunId}/resume`,
      body: {
        ticket_id: params.ticketId,
        decision: params.decision,
        reason: params.reason,
        ...(params.decision === "respond"
          ? { response_text: (params.responseText ?? params.reason).trim() }
          : {}),
        ...(params.decision === "edit_and_approve"
          ? {
              edited_args: params.editedArgs,
              action_digest: params.updatedActionDigest ?? params.actionDigest,
            }
          : {}),
      },
    };
  }
  if (params.backend === "meowharness") {
    const effectiveDigest =
      params.decision === "edit_and_approve"
        ? (params.updatedActionDigest ?? params.actionDigest)
        : params.actionDigest;
    return {
      backend: "meowharness",
      url: `${reg.meowharness.baseUrl}/v1/runs/${safeRunId}/resume`,
      body: {
        ticket_id: params.ticketId,
        decision: params.decision,
        reason: params.reason,
        ...(effectiveDigest !== undefined ? { action_digest: effectiveDigest } : {}),
        ...(params.decision === "respond"
          ? { response_text: (params.responseText ?? params.reason).trim() }
          : {}),
        ...(params.decision === "edit_and_approve"
          ? {
              edited_args: params.editedArgs,
            }
          : {}),
      },
    };
  }

  // Fail-closed for backends without native `respond`: NEVER coerce `respond` into `approved`!
  const safeBinaryDecision: "approved" | "rejected" =
    params.decision === "approved" || params.decision === "edit_and_approve"
      ? "approved"
      : "rejected";

  if (params.backend === "meowvoice") {
    const voiceHmacChallenge =
      params.remoteHmacChallenge ??
      mintMeowVoiceApprovalChallenge({
        ticketId: params.ticketId,
        tenantId: params.tenantId ?? "tenant_default",
        toolName: params.toolName ?? "high_risk_action",
        args: params.args,
        actionDigest: params.actionDigest,
        expectedVersion: params.expectedVersion ?? 1,
        policyVersion: params.policyVersion ?? "v1",
        expiresAt: params.expiresAt,
      });
    return {
      backend: "meowvoice",
      url: `${reg.meowvoice.baseUrl}/v1/sessions/${safeRunId}/approve`,
      body: {
        ticket_id: params.ticketId,
        decision: safeBinaryDecision,
        hmac_challenge: voiceHmacChallenge,
        ...(params.expectedPlanHash !== undefined
          ? { expected_plan_hash: params.expectedPlanHash }
          : {}),
      },
    };
  }
  if (params.backend === "meowhub") {
    const hubHmacSignature =
      params.remoteHmacSignature ??
      mintMeowHubApprovalSignature({
        ticketId: params.ticketId,
        sessionId: params.remoteRunId,
        toolCallId: params.toolCallId,
        toolName: params.toolName ?? "high_risk_action",
        args: params.args,
        inputDigest: params.inputDigest,
        actionDigest: params.actionDigest,
        planHash: params.expectedPlanHash,
        assignmentVersion: params.assignmentVersion ?? 1,
      });
    return {
      backend: "meowhub",
      url: `${reg.meowhub.baseUrl}/v1/sessions/${safeRunId}/approve`,
      body: {
        ticket_id: params.ticketId,
        decision: safeBinaryDecision,
        hmac_signature: hubHmacSignature,
      },
    };
  }
  return null;
}

export interface RemoteReconciliationResult {
  readonly confirmedStatus: "executed" | "rejected" | "responded" | "pending" | "unknown";
  readonly detail: string;
}

function classifyRemoteStatusString(raw: unknown): RemoteReconciliationResult["confirmedStatus"] | null {
  if (typeof raw !== "string") return null;
  const s = raw.trim().toLowerCase();
  if (s === "executed" || s === "approved" || s === "edit_and_approve" || s === "committed") {
    return "executed";
  }
  if (
    s === "rejected" ||
    s === "reject" ||
    s === "denied" ||
    s === "aborted" ||
    s === "cancelled" ||
    s === "expired"
  ) {
    return "rejected";
  }
  if (s === "responded" || s === "responded_by_human" || s === "respond") {
    return "responded";
  }
  if (
    s === "pending" ||
    s === "interrupted" ||
    s === "requires_action" ||
    s === "awaiting_approval" ||
    s === "running"
  ) {
    return "pending";
  }
  return null;
}

function classifyTicketSettlementRecord(
  inner: Record<string, unknown>,
): RemoteReconciliationResult["confirmedStatus"] | null {
  const decisionCls = classifyRemoteStatusString(inner.decision);
  if (decisionCls && decisionCls !== "pending") {
    return decisionCls;
  }
  if (inner.executed === true) {
    return "executed";
  }
  if (inner.executed === false) {
    return "rejected";
  }
  const statusCls = classifyRemoteStatusString(inner.approval_status ?? inner.ticket_status ?? inner.status);
  if (statusCls && statusCls !== "pending") {
    return statusCls;
  }
  return null;
}

const MAX_RECONCILE_READ_BYTES = 256 * 1024;

function parseSseDataObjects(rawSse: string): Array<{ event: string; data: Record<string, unknown> }> {
  const out: Array<{ event: string; data: Record<string, unknown> }> = [];
  let curEvent = "message";
  for (const line of rawSse.split("\n")) {
    const trimmed = line.trimEnd();
    if (!trimmed) {
      curEvent = "message";
      continue;
    }
    if (trimmed.startsWith("event:")) {
      curEvent = trimmed.slice(6).trim() || "message";
      continue;
    }
    if (trimmed.startsWith("data:")) {
      const jsonStr = trimmed.slice(5).trim();
      if (!jsonStr || jsonStr === "[DONE]") continue;
      try {
        const parsed = JSON.parse(jsonStr) as unknown;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          out.push({ event: curEvent, data: parsed as Record<string, unknown> });
        }
      } catch {
        // Ignore malformed SSE line
      }
    }
  }
  return out;
}

/**
 * Read a bounded chunk of an HTTP/SSE response body without hanging indefinitely on keep-alive streams.
 */
async function readBoundedResponseText(
  res: Response,
  stopPredicate?: (accumulated: string) => boolean,
): Promise<string> {
  if (!res.body) {
    return "";
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let totalBytes = 0;
  let text = "";
  try {
    while (totalBytes < MAX_RECONCILE_READ_BYTES) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value) {
        totalBytes += value.byteLength;
        text += decoder.decode(value, { stream: true });
        if (stopPredicate && stopPredicate(text)) {
          await reader.cancel().catch(() => undefined);
          break;
        }
      }
    }
    text += decoder.decode();
  } finally {
    reader.releaseLock();
  }
  return text;
}

/**
 * Query a dispatchable backend's authoritative run/session ledger before reconciling an
 * EMILIA `INDETERMINATE_RECONCILE_REQUIRED` ticket. Always fails closed to `"unknown"` on
 * unreachable/404/ambiguous responses so Console NEVER fabricates `EXECUTED` Ed25519 receipts!
 */
export async function queryRemoteApprovalReconciliationStatus(params: {
  readonly backend: RealBackendKind;
  readonly remoteRunId: string;
  readonly ticketId: string;
  readonly principal: SessionPrincipal;
  readonly traceparent: string;
}): Promise<RemoteReconciliationResult> {
  const reg = getBackendRegistry()[params.backend];
  const safeRunId = assertSafeRemoteRunId(params.remoteRunId);
  let url: string;
  let acceptHeader = "application/json";

  if (params.backend === "meowflow" || params.backend === "meowharness") {
    url = `${reg.baseUrl}/v1/runs/${safeRunId}/stream`;
    acceptHeader = "text/event-stream, application/json";
  } else if (params.backend === "meowhub") {
    url = `${reg.baseUrl}/v1/sessions/${safeRunId}/history`;
    acceptHeader = "application/json";
  } else if (params.backend === "meowvoice") {
    url = `${reg.baseUrl}/v1/sessions/${safeRunId}/stream?once=true`;
    acceptHeader = "text/event-stream, application/json";
  } else {
    return {
      confirmedStatus: "unknown",
      detail: `Backend '${params.backend}' has no remote reconciliation endpoint.`,
    };
  }

  const abortCtrl = new AbortController();
  const timeoutHandle = setTimeout(() => abortCtrl.abort(), 5000);
  timeoutHandle.unref?.();

  try {
    const res = await fetch(url, {
      method: "GET",
      headers: {
        ...buildBackendAuthHeaders(params.backend, params.principal, params.traceparent),
        Accept: acceptHeader,
      },
      redirect: "error",
      signal: abortCtrl.signal,
    });
    if (!res.ok) {
      await res.body?.cancel().catch(() => undefined);
      return {
        confirmedStatus: "unknown",
        detail: `Remote status probe ${url} returned HTTP ${res.status}; execution unconfirmed.`,
      };
    }

    const contentType = res.headers.get("content-type") ?? "";
    const isSse = contentType.includes("text/event-stream");

    const evaluateSseFrames = (
      rawText: string,
    ): {
      readonly settled: RemoteReconciliationResult | null;
      readonly sawPending: boolean;
    } => {
      const frames = parseSseDataObjects(rawText);
      let sawPending = false;
      for (const f of frames) {
        const evType = String(f.data.event_type ?? f.data.type ?? f.event);
        const payload =
          f.data.payload && typeof f.data.payload === "object" && !Array.isArray(f.data.payload)
            ? (f.data.payload as Record<string, unknown>)
            : f.data;
        const frameTicketId = String(payload.ticket_id ?? payload.ticketId ?? "").trim();
        // Safe non-executing terminal decisions on completed/aborted frames never fabricate EXECUTED receipts
        if (evType === "completed" || evType === "run_completed") {
          const decisionCls = classifyRemoteStatusString(payload.decision);
          if (decisionCls === "rejected" || decisionCls === "responded") {
            return {
              settled: {
                confirmedStatus: decisionCls,
                detail: `Remote ${params.backend} terminal frame explicitly confirmed '${decisionCls}'.`,
              },
              sawPending,
            };
          }
          continue;
        }
        if (evType === "aborted" || evType === "run_aborted") {
          return {
            settled: {
              confirmedStatus: "rejected",
              detail: `Remote ${params.backend} stream aborted without executing approval.`,
            },
            sawPending,
          };
        }
        // Strict ticket correlation: NEVER match approval settlement frames missing a matching ticket_id!
        if (!frameTicketId || frameTicketId !== params.ticketId) {
          continue;
        }
        if (evType === "approval_resolved" || evType === "approval_settled") {
          const cls = classifyTicketSettlementRecord(payload);
          if (cls && cls !== "pending") {
            return {
              settled: {
                confirmedStatus: cls,
                detail: `Remote ${params.backend} stream confirmed ticket ${params.ticketId} as ${cls}.`,
              },
              sawPending,
            };
          }
        }
        if (payload.approval_status !== undefined) {
          const cls = classifyRemoteStatusString(payload.approval_status);
          if (cls && cls !== "pending") {
            return {
              settled: {
                confirmedStatus: cls,
                detail: `Remote ${params.backend} confirmed approval_status='${cls}' for ${params.ticketId}.`,
              },
              sawPending,
            };
          }
        }
        if (
          evType === "interrupt_required" ||
          evType === "approval_required" ||
          evType === "approval_requested"
        ) {
          sawPending = true;
        }
      }
      return { settled: null, sawPending };
    };

    const textBody = await readBoundedResponseText(
      res,
      isSse ? (acc) => evaluateSseFrames(acc).settled !== null : undefined,
    );

    if (!isSse && (contentType.includes("application/json") || textBody.trim().startsWith("{"))) {
      try {
        const data = JSON.parse(textBody) as Record<string, unknown>;
        // MeowHub `/v1/sessions/:id/history` returns `{ frames: [...] }`
        if (Array.isArray(data.frames)) {
          let sawPending = false;
          for (const rawFrame of data.frames) {
            if (!rawFrame || typeof rawFrame !== "object" || Array.isArray(rawFrame)) continue;
            const frame = rawFrame as Record<string, unknown>;
            const inner =
              frame.payload && typeof frame.payload === "object" && !Array.isArray(frame.payload)
                ? (frame.payload as Record<string, unknown>)
                : frame;
            const frameTicketId = String(inner.ticket_id ?? inner.ticketId ?? "").trim();
            const evName = String(inner.event ?? frame.event ?? frame.event_type ?? frame.frame_type ?? "");
            // Strict ticket correlation: skip frames without matching ticket_id!
            if (!frameTicketId || frameTicketId !== params.ticketId) continue;
            if (evName === "approval_settled" || evName === "approval_resolved") {
              const cls = classifyTicketSettlementRecord(inner);
              if (cls && cls !== "pending") {
                return {
                  confirmedStatus: cls,
                  detail: `MeowHub history confirmed ticket ${params.ticketId} settled as ${cls}.`,
                };
              }
            }
            if (
              evName === "approval_required" ||
              evName === "approval_requested" ||
              evName === "tool_approval_request"
            ) {
              sawPending = true;
            }
          }
          if (sawPending) {
            return {
              confirmedStatus: "pending",
              detail: `Remote ledger shows ticket ${params.ticketId} is still pending without settlement.`,
            };
          }
          return {
            confirmedStatus: "unknown",
            detail: `Remote history did not contain a settlement record for ticket ${params.ticketId}.`,
          };
        }
        // Only trust top-level JSON status if it explicitly references our ticket_id!
        const directTicketId = String(data.ticket_id ?? data.ticketId ?? "").trim();
        if (directTicketId === params.ticketId) {
          const directCls = classifyTicketSettlementRecord(data);
          if (directCls) {
            return {
              confirmedStatus: directCls,
              detail: `Remote backend ${params.backend} reported ticket ${params.ticketId} status '${directCls}'.`,
            };
          }
        }
      } catch {
        // Fall through to SSE inspection
      }
    }

    const sseOutcome = evaluateSseFrames(textBody);
    if (sseOutcome.settled) {
      return sseOutcome.settled;
    }
    if (sseOutcome.sawPending) {
      return {
        confirmedStatus: "pending",
        detail: `Remote ${params.backend} still reports pending interrupt for ${params.ticketId}; execution unconfirmed.`,
      };
    }
    return {
      confirmedStatus: "unknown",
      detail: `Remote ${params.backend} did not return a definitive ticket-scoped status for ${params.ticketId}.`,
    };
  } catch (err) {
    return {
      confirmedStatus: "unknown",
      detail: `Failed to query remote ${params.backend} status: ${err instanceof Error ? err.message : "connection failed"}`,
    };
  } finally {
    clearTimeout(timeoutHandle);
  }
}

/** Build exact Abort URL (normalizes MeowRAG `/cancel` vs MeowFlow/MeowHarness `/abort`). */
export function buildNormalizedAbortUrl(
  backend: RealBackendKind,
  remoteRunId: string,
): string | null {
  const reg = getBackendRegistry()[backend];
  const safeRunId = assertSafeRemoteRunId(remoteRunId);
  if (backend === "meowrag") return `${reg.baseUrl}/v1/runs/${safeRunId}/cancel`;
  if (backend === "meowflow" || backend === "meowharness") {
    return `${reg.baseUrl}/v1/runs/${safeRunId}/abort`;
  }
  if (backend === "meowvoice" || backend === "meowhub") {
    return `${reg.baseUrl}/v1/sessions/${safeRunId}/abort`;
  }
  return null;
}

/** Build exact mid-flight Steer request for sibling backends that support steering. */
export function buildNormalizedSteerRequest(
  backend: RealBackendKind,
  remoteRunId: string,
  instruction: string,
): { readonly url: string; readonly body: Record<string, unknown> } | null {
  const reg = getBackendRegistry()[backend];
  const safeRunId = assertSafeRemoteRunId(remoteRunId);
  if (backend === "meowrag" || backend === "meowflow" || backend === "meowharness") {
    return {
      url: `${reg.baseUrl}/v1/runs/${safeRunId}/steer`,
      body: { instruction },
    };
  }
  if (backend === "meowvoice") {
    return {
      url: `${reg.baseUrl}/v1/sessions/${safeRunId}/steer`,
      body: { action: "barge_in", text: instruction },
    };
  }
  if (backend === "meowhub") {
    return {
      url: `${reg.baseUrl}/v1/sessions/${safeRunId}/prompt`,
      body: { prompt: instruction },
    };
  }
  return null;
}

/** Build unified MeowCore Kill Switch request supported across all 7 sibling backends. */
export function buildNormalizedKillSwitchRequest(
  backend: RealBackendKind,
  level: KillSwitchLevel,
  reason: string,
): { readonly url: string; readonly body: Record<string, unknown> } | null {
  const reg = getBackendRegistry()[backend];
  return {
    url: `${reg.baseUrl}/v1/admin/kill-switch`,
    body: { level, reason },
  };
}

/** Build zero-secret BFF signaling request to MeowVoice `/v1/voice/webrtc/offer`. */
export function buildNormalizedWebRtcOfferRequest(params: {
  readonly sessionId: string;
  readonly sdp: string;
  readonly preferredCodec?: "opus_frame" | "pcm16" | "g711_ulaw";
}): { readonly url: string; readonly body: Record<string, unknown> } {
  const reg = getBackendRegistry().meowvoice;
  return {
    url: `${reg.baseUrl}/v1/voice/webrtc/offer`,
    body: {
      session_id: params.sessionId,
      sdp: params.sdp,
      preferred_codec: params.preferredCodec ?? "opus_frame",
    },
  };
}

/** Build zero-secret BFF hangup request to MeowVoice `/v1/voice/webrtc/hangup`. */
export function buildNormalizedWebRtcHangupRequest(params: {
  readonly sessionId: string;
  readonly callId?: string;
}): { readonly url: string; readonly body: Record<string, unknown> } {
  const reg = getBackendRegistry().meowvoice;
  return {
    url: `${reg.baseUrl}/v1/voice/webrtc/hangup`,
    body: {
      session_id: params.sessionId,
      ...(params.callId ? { call_id: params.callId } : {}),
    },
  };
}

/** Extract SEP-1865 MCP App metadata from standard `_meta["ui/resourceUri"]` or explicit `mcpApp` payload. */
function extractMcpAppPointer(
  payload: Record<string, unknown>,
  fallbackTitle: string,
): Record<string, unknown> | undefined {
  if (payload.mcpApp && typeof payload.mcpApp === "object" && !Array.isArray(payload.mcpApp)) {
    return payload.mcpApp as Record<string, unknown>;
  }
  const meta =
    payload._meta && typeof payload._meta === "object" && !Array.isArray(payload._meta)
      ? (payload._meta as Record<string, unknown>)
      : undefined;
  const metaUi =
    meta?.ui && typeof meta.ui === "object" && !Array.isArray(meta.ui)
      ? (meta.ui as Record<string, unknown>)
      : undefined;
  const rawUri =
    meta?.["ui/resourceUri"] ??
    metaUi?.resourceUri ??
    meta?.resourceUri ??
    payload.resourceUri ??
    payload.resource_uri;
  if (typeof rawUri !== "string") return undefined;
  const resourceUri = rawUri.trim();
  if (!resourceUri.startsWith("ui://") && !resourceUri.startsWith("mcp-app://")) {
    return undefined;
  }
  const sha = String(
    meta?.["ui/sha256"] ??
      metaUi?.sha256Fingerprint ??
      metaUi?.sha256 ??
      payload.sha256Fingerprint ??
      payload.expected_sha256 ??
      "",
  ).trim();
  const allowedToolsRaw =
    meta?.["ui/allowedTools"] ?? metaUi?.allowedTools ?? payload.allowedTools ?? [];
  const allowedTools = Array.isArray(allowedToolsRaw)
    ? allowedToolsRaw.filter((t): t is string => typeof t === "string" && t.trim().length > 0)
    : [];
  return {
    resourceUri,
    title: String(meta?.["ui/title"] ?? metaUi?.title ?? payload.title ?? fallbackTitle),
    sha256Fingerprint: sha,
    allowedTools,
  };
}

/** Normalize raw backend SSE frame (`data:` JSON) into canonical MeowConsole event fields. */
export function normalizeBackendSseFrame(params: {
  readonly backend: BackendKind;
  readonly eventName: string;
  readonly rawData: Record<string, unknown>;
}): { readonly type: Parameters<DurableEventLog["append"]>[0]["type"]; readonly payload: Record<string, unknown> } {
  // MeowFlow, MeowHarness, MeowVoice & MeowHub wrap payload inside `{seq, run_id, event_type, payload}`
  const isWrapped =
    (params.backend === "meowflow" ||
      params.backend === "meowharness" ||
      params.backend === "meowvoice" ||
      params.backend === "meowhub") &&
    typeof params.rawData.event_type === "string" &&
    params.rawData.payload !== undefined &&
    params.rawData.payload !== null &&
    typeof params.rawData.payload === "object" &&
    !Array.isArray(params.rawData.payload);

  const evType = isWrapped
    ? String(params.rawData.event_type)
    : params.eventName && params.eventName !== "message"
      ? params.eventName
      : typeof params.rawData.type === "string" && params.rawData.type.trim()
        ? params.rawData.type.trim()
        : params.eventName;
  const payload = isWrapped
    ? (params.rawData.payload as Record<string, unknown>)
    : params.rawData;

  switch (evType) {
    case "run_started":
    case "RUN_STARTED":
      return { type: "run_started", payload };
    case "TEXT_MESSAGE_START":
    case "TEXT_MESSAGE_END":
    case "TOOL_CALL_ARGS":
    case "TOOL_CALL_END":
    case "STATE_DELTA":
    case "CUSTOM":
      return { type: "state_delta", payload: { originalEvent: evType, ...payload } };
    case "plan_updated":
    case "node_started":
    case "node_completed":
      return { type: "plan_updated", payload: { stage: evType, ...payload } };
    case "token_delta":
    case "text_delta":
    case "TEXT_MESSAGE_CONTENT": {
      const explicitPhase =
        payload.phase === "commentary" || payload.phase === "final"
          ? payload.phase
          : undefined;
      return {
        type: "text_delta",
        payload: {
          delta: String(payload.delta ?? payload.content ?? payload.text ?? ""),
          ...(explicitPhase ? { phase: explicitPhase } : {}),
        },
      };
    }
    case "preamble":
    case "commentary":
      return {
        type: "text_delta",
        payload: {
          delta: String(payload.delta ?? payload.text ?? payload.message ?? payload.content ?? ""),
          phase: "commentary",
        },
      };
    case "subagent_delta":
    case "event_deltas":
      return {
        type: "subagent_delta",
        payload: {
          executorId: String(payload.executorId ?? payload.executor_id ?? payload.agent_id ?? "sub_default"),
          role: String(payload.role ?? payload.agent_role ?? "Subagent"),
          taskId: String(payload.taskId ?? payload.task_id ?? "default"),
          status: payload.status ?? "running",
          summary: String(payload.summary ?? payload.delta ?? payload.message ?? ""),
          elapsedMs:
            typeof payload.elapsedMs === "number"
              ? payload.elapsedMs
              : typeof payload.elapsed_ms === "number"
                ? payload.elapsed_ms
                : 0,
        },
      };
    case "report_progress":
    case "mcp_progress":
    case "progress":
      return {
        type: "mcp_progress",
        payload: {
          progressId: String(
            payload.progressId ?? payload.progress_id ?? payload.progressToken ?? payload.tool_call_id ?? "prog_1",
          ),
          toolName:
            typeof payload.toolName === "string"
              ? payload.toolName
              : typeof payload.tool_name === "string"
                ? payload.tool_name
                : undefined,
          progress: Number(payload.progress ?? payload.completed ?? 0) || 0,
          total:
            typeof payload.total === "number" && payload.total > 0
              ? payload.total
              : undefined,
          etaSeconds:
            typeof payload.etaSeconds === "number"
              ? payload.etaSeconds
              : typeof payload.eta_seconds === "number"
                ? payload.eta_seconds
                : undefined,
          message: String(payload.message ?? payload.status ?? ""),
          backgroundable: payload.backgroundable !== false,
        },
      };
    case "elicit":
    case "mcp_elicit":
      return {
        type: "mcp_elicit",
        payload: {
          elicitId: String(payload.elicitId ?? payload.elicit_id ?? "elicit_1"),
          toolName:
            typeof payload.toolName === "string"
              ? payload.toolName
              : typeof payload.tool_name === "string"
                ? payload.tool_name
                : undefined,
          prompt: String(payload.prompt ?? payload.message ?? "请补充继续执行所需信息"),
          fields: Array.isArray(payload.fields) ? payload.fields : [],
          responded: Boolean(payload.responded ?? false),
        },
      };
    case "approval_resolved":
    case "approval_settled":
      return {
        type: "approval_resolved",
        payload: {
          ...payload,
          ticketId: String(payload.ticketId ?? payload.ticket_id ?? ""),
        },
      };
    case "tool_call":
    case "tool_call_start":
    case "TOOL_CALL_START": {
      const toolName = String(
        payload.toolName ?? payload.tool_name ?? payload.name ?? payload.tool ?? "unknown_tool",
      );
      const toolCallId = String(
        payload.toolCallId ?? payload.tool_call_id ?? payload.id ?? `tc_${toolName}`,
      );
      const rawArgs =
        payload.argsRedacted ?? payload.args_redacted ?? payload.args ?? payload.arguments ?? payload.input;
      const argsRedacted =
        rawArgs && typeof rawArgs === "object" && !Array.isArray(rawArgs)
          ? (rawArgs as Record<string, unknown>)
          : {};
      const mcpApp = extractMcpAppPointer(payload, toolName);
      return {
        type: "tool_call_start",
        payload: {
          ...payload,
          toolCallId,
          toolName,
          argsRedacted,
          state: payload.state ?? "call",
          ...(mcpApp ? { mcpApp } : {}),
        },
      };
    }
    case "tool_executed":
    case "tool_result":
    case "tool_call_result":
    case "TOOL_CALL_RESULT": {
      const toolName = String(
        payload.toolName ?? payload.tool_name ?? payload.name ?? payload.tool ?? "unknown_tool",
      );
      const toolCallId = String(
        payload.toolCallId ?? payload.tool_call_id ?? payload.id ?? `tc_${toolName}`,
      );
      const ok =
        payload.ok !== false && payload.error === undefined && payload.error_code === undefined;
      const outputPreview =
        typeof payload.outputPreview === "string"
          ? payload.outputPreview
          : typeof payload.output_preview === "string"
            ? payload.output_preview
            : typeof payload.output === "string"
              ? payload.output
              : typeof payload.result === "string"
                ? payload.result
                : payload.output !== undefined
                  ? JSON.stringify(payload.output)
                  : payload.result !== undefined
                    ? JSON.stringify(payload.result)
                    : undefined;
      const mcpApp = extractMcpAppPointer(payload, toolName);
      return {
        type: "tool_call_result",
        payload: {
          ...payload,
          toolCallId,
          toolName,
          ok,
          state: payload.state ?? (ok ? "output-available" : "output-error"),
          ...(outputPreview !== undefined ? { outputPreview } : {}),
          ...(mcpApp ? { mcpApp } : {}),
          ...(typeof payload.duration_ms === "number" && payload.durationMs === undefined
            ? { durationMs: payload.duration_ms }
            : {}),
          ...(typeof payload.error_code === "string" && payload.errorCode === undefined
            ? { errorCode: payload.error_code }
            : {}),
        },
      };
    }
    case "citation_ready":
      return { type: "citation_ready", payload };
    case "async_task_card": {
      const card =
        payload.card && typeof payload.card === "object"
          ? payload.card
          : payload.surface && typeof payload.surface === "object"
            ? payload.surface
            : payload;
      return {
        type: "async_task_card",
        payload: {
          ...payload,
          surfaceId:
            typeof (card as Record<string, unknown>).surfaceId === "string"
              ? (card as Record<string, unknown>).surfaceId
              : String(payload.surfaceId ?? payload.run_id ?? payload.task_id ?? "async_card"),
          card,
        },
      };
    }
    case "ui_card":
    case "a2ui_surface": {
      const card =
        payload.card && typeof payload.card === "object"
          ? payload.card
          : payload.surface && typeof payload.surface === "object"
            ? payload.surface
            : payload.payload && typeof payload.payload === "object"
              ? payload.payload
              : payload;
      const nodes = Array.isArray((card as Record<string, unknown>).nodes)
        ? ((card as Record<string, unknown>).nodes as Array<Record<string, unknown>>)
        : [];
      const isAsyncCard = nodes.some((n) => n && typeof n === "object" && n.type === "async_task_card");
      return {
        type: isAsyncCard ? "async_task_card" : "a2ui_surface",
        payload: {
          ...payload,
          surfaceId:
            typeof (card as Record<string, unknown>).surfaceId === "string"
              ? (card as Record<string, unknown>).surfaceId
              : String(payload.surfaceId ?? "ui_surface"),
          card,
        },
      };
    }
    case "echo_brief": {
      const extractedFields =
        payload.extracted_fields && typeof payload.extracted_fields === "object" && !Array.isArray(payload.extracted_fields)
          ? (payload.extracted_fields as Record<string, unknown>)
          : undefined;
      const modelInferences = Array.isArray(payload.modelInferences)
        ? (payload.modelInferences as string[])
        : Array.isArray(payload.model_inferences)
          ? (payload.model_inferences as string[])
          : extractedFields
            ? Object.entries(extractedFields).map(([k, v]) => `${k}: ${String(v)}`)
            : [];
      return {
        type: "echo_brief",
        payload: {
          briefId: String(payload.briefId ?? payload.brief_id ?? "brief_live"),
          verbatimQuotes: Array.isArray(payload.verbatimQuotes)
            ? payload.verbatimQuotes
            : Array.isArray(payload.verbatim_quotes)
              ? payload.verbatim_quotes
              : [],
          modelInferences,
          proposedGoal: String(
            payload.proposedGoal ?? payload.proposed_goal ?? payload.proposed_action ?? "",
          ),
          constraints: Array.isArray(payload.constraints) ? payload.constraints : [],
          openQuestions: Array.isArray(payload.openQuestions)
            ? payload.openQuestions
            : Array.isArray(payload.open_questions)
              ? payload.open_questions
              : [],
          revisionsDetected: Array.isArray(payload.revisionsDetected)
            ? payload.revisionsDetected
            : Array.isArray(payload.revisions_detected)
              ? payload.revisions_detected
              : [],
          confirmed: Boolean(payload.confirmed ?? false),
        },
      };
    }
    case "artifact_updated":
      return { type: "artifact_updated", payload };
    case "approval_requested":
    case "approval_required":
    case "interrupt_required":
      return { type: "approval_required", payload };
    case "steer":
    case "steer_accepted":
    case "steer_injected":
      return { type: "steer_accepted", payload };
    case "completed":
    case "run_completed":
    case "RUN_FINISHED":
      return { type: "run_completed", payload };
    case "aborted":
    case "run_aborted":
      return { type: "run_aborted", payload };
    case "human_handoff_ready":
      return {
        type: "state_delta",
        payload: {
          originalEvent: "human_handoff_ready",
          voiceHandoffCard: {
            handoffId: String(payload.handoff_id ?? payload.handoffId ?? ""),
            sessionId: String(payload.session_id ?? payload.sessionId ?? ""),
            entityId: payload.entity_id ?? payload.entityId ?? null,
            currentIntent: String(payload.current_intent ?? payload.currentIntent ?? ""),
            verifiedSlots:
              payload.verified_slots && typeof payload.verified_slots === "object"
                ? payload.verified_slots
                : {},
            consentRecords: Array.isArray(payload.consent_records) ? payload.consent_records : [],
            revision: Number(payload.revision ?? 0),
            evidenceSnapshotCount: Number(payload.evidence_snapshot_count ?? 0),
            summary: String(payload.redacted_recent_summary ?? payload.summary ?? ""),
            reason: String(payload.reason ?? "human_escalation"),
          },
          ...payload,
        },
      };
    case "engine_failover":
      return {
        type: "state_delta",
        payload: {
          originalEvent: "engine_failover",
          voiceEngineFailover: {
            fromMode: String(payload.from_mode ?? payload.fromMode ?? ""),
            toMode: String(payload.to_mode ?? payload.toMode ?? "streaming_cascade"),
            reason: String(payload.reason ?? "s2s_upstream_failover"),
            consecutiveFailures: Number(payload.consecutive_s2s_failures ?? 1),
          },
          ...payload,
        },
      };
    case "error":
    case "failed":
    case "run_failed":
    case "RUN_ERROR":
      return { type: "run_error", payload };
    default:
      return { type: "state_delta", payload: { originalEvent: evType, ...payload } };
  }
}

export interface BackendHealthStatus {
  readonly kind: RealBackendKind;
  readonly label: string;
  readonly baseUrl: string;
  readonly online: boolean;
  readonly latencyMs: number;
  readonly details?: Record<string, unknown>;
}

export interface BackendBroadcastResult {
  readonly kind: RealBackendKind;
  readonly url: string;
  readonly ok: boolean;
  readonly status: number;
  readonly error?: string;
}

/** W1-10: Broadcast 3-level Kill Switch across all enabled sibling backends (up to 8-Backend fleet) and report per-service ack status. */
export async function broadcastKillSwitchToBackends(
  principal: SessionPrincipal,
  traceparent: string,
  level: KillSwitchLevel,
  reason: string,
): Promise<BackendBroadcastResult[]> {
  const registry = Object.values(getBackendRegistry()).filter((c) => c.supportsKillSwitch);
  return Promise.all(
    registry.map(async (cfg): Promise<BackendBroadcastResult> => {
      const req = buildNormalizedKillSwitchRequest(cfg.kind, level, reason);
      if (!req) {
        return { kind: cfg.kind, url: "", ok: false, status: 0, error: "NOT_SUPPORTED" };
      }
      try {
        const res = await fetch(req.url, {
          method: "POST",
          headers: {
            ...buildBackendAuthHeaders(cfg.kind, principal, traceparent),
            "Content-Type": "application/json",
          },
          body: JSON.stringify(req.body),
          redirect: "error",
          signal: AbortSignal.timeout(1500),
        });
        if (!res.ok) {
          return {
            kind: cfg.kind,
            url: req.url,
            ok: false,
            status: res.status,
            error: `HTTP_${res.status}`,
          };
        }
        return { kind: cfg.kind, url: req.url, ok: true, status: res.status };
      } catch (err) {
        return {
          kind: cfg.kind,
          url: req.url,
          ok: false,
          status: 0,
          error: err instanceof Error ? err.message : "CONNECTION_FAILED",
        };
      }
    }),
  );
}

/** Broadcast tool shedding changes to sibling backends (`/v1/admin/shedding` on RAG/Wiki, `/v1/admin/kill-switch` on others). */
export async function broadcastToolSheddingToBackends(
  principal: SessionPrincipal,
  traceparent: string,
  toolName: string,
  shed: boolean,
  shedTools: readonly string[],
): Promise<BackendBroadcastResult[]> {
  const registry = Object.values(getBackendRegistry()).filter((c) => c.supportsKillSwitch);
  return Promise.all(
    registry.map(async (cfg): Promise<BackendBroadcastResult> => {
      const isDedicatedShedEndpoint = cfg.kind === "meowrag" || cfg.kind === "meowwiki";
      const url = isDedicatedShedEndpoint
        ? `${cfg.baseUrl}/v1/admin/shedding`
        : `${cfg.baseUrl}/v1/admin/kill-switch`;
      const body = isDedicatedShedEndpoint
        ? { tool_name: toolName, shed }
        : {
            level: shedTools.length > 0 ? "tool_shedding" : "normal",
            reason: shed ? `Shed tool '${toolName}'` : `Restore tool '${toolName}'`,
            shed_tools: [...shedTools],
          };
      try {
        const res = await fetch(url, {
          method: "POST",
          headers: {
            ...buildBackendAuthHeaders(cfg.kind, principal, traceparent),
            "Content-Type": "application/json",
          },
          body: JSON.stringify(body),
          redirect: "error",
          signal: AbortSignal.timeout(1500),
        });
        if (!res.ok) {
          return {
            kind: cfg.kind,
            url,
            ok: false,
            status: res.status,
            error: `HTTP_${res.status}`,
          };
        }
        return { kind: cfg.kind, url, ok: true, status: res.status };
      } catch (err) {
        return {
          kind: cfg.kind,
          url,
          ok: false,
          status: 0,
          error: err instanceof Error ? err.message : "CONNECTION_FAILED",
        };
      }
    }),
  );
}

/** Probe all registered real backends cleanly with bounded 1.2s timeout and `redirect: "error"` (never hangs Ops UI). */
export async function probeAllBackendsHealth(
  principal: SessionPrincipal,
  traceparent: string,
): Promise<BackendHealthStatus[]> {
  const registry = Object.values(getBackendRegistry());
  return Promise.all(
    registry.map(async (cfg): Promise<BackendHealthStatus> => {
      const start = Date.now();
      try {
        const res = await fetch(`${cfg.baseUrl}${cfg.healthPath}`, {
          method: "GET",
          headers: buildBackendAuthHeaders(cfg.kind, principal, traceparent),
          redirect: "error",
          signal: AbortSignal.timeout(1200),
        });
        const details = (await res.json().catch(() => ({}))) as Record<string, unknown>;
        return {
          kind: cfg.kind,
          label: cfg.label,
          baseUrl: cfg.baseUrl,
          online: res.ok,
          latencyMs: Date.now() - start,
          details,
        };
      } catch {
        return {
          kind: cfg.kind,
          label: cfg.label,
          baseUrl: cfg.baseUrl,
          online: false,
          latencyMs: Date.now() - start,
        };
      }
    }),
  );
}
