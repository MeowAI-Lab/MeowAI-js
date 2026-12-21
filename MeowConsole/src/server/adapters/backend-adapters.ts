/**
 * Unified 7-Backend + External AG-UI Protocol Normalization Adapter Layer.
 *
 * Standardized via `MeowCore`: ALL 7 sibling Node/TypeScript backends expose unified `GET /healthz`
 * and unified `POST /v1/admin/kill-switch` (`{level, reason}`), while preserving legacy aliases!
 */

import type { BackendKind, HarnessMode, KillSwitchLevel } from "@/shared/protocol";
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

function getConfiguredEditApproveBackends(): ReadonlySet<string> {
  const raw = (process.env.MEOWCONSOLE_EDIT_APPROVE_BACKENDS ?? "").trim();
  if (!raw) return new Set();
  return new Set(
    raw
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
  );
}

export function getBackendRegistry(): Record<RealBackendKind, BackendEndpointConfig> {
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
      supportsEditAndApprove: editEnabled.has("meowvoice"),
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
      supportsEditAndApprove: editEnabled.has("meowhub"),
    },
  };
}

export function doesBackendSupportEditAndApprove(backend: string): boolean {
  const reg = getBackendRegistry();
  if (Object.prototype.hasOwnProperty.call(reg, backend)) {
    return reg[backend as RealBackendKind].supportsEditAndApprove;
  }
  return false;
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
  readonly mode?: HarnessMode;
}): { readonly url: string; readonly method: "POST"; readonly body: Record<string, unknown>; readonly twoStepStream: boolean } {
  const reg = getBackendRegistry()[params.backend];
  switch (params.backend) {
    case "meowrag":
      return {
        url: `${reg.baseUrl}/v1/query/stream`,
        method: "POST",
        body: { question: params.input, mode: "auto", session_id: params.sessionId },
        twoStepStream: false,
      };
    case "meowwiki":
      return {
        url: `${reg.baseUrl}/v1/wiki/query`,
        method: "POST",
        body: { question: params.input },
        twoStepStream: false,
      };
    case "meowflow":
      return {
        url: `${reg.baseUrl}/v1/runs`,
        method: "POST",
        body: { query: params.input, session_id: params.sessionId },
        twoStepStream: true,
      };
    case "meowharness":
      return {
        url: `${reg.baseUrl}/v1/runs`,
        method: "POST",
        body: { prompt: params.input, session_id: params.sessionId, mode: params.mode ?? "plan" },
        twoStepStream: true,
      };
    case "meowgate":
      return {
        url: `${reg.baseUrl}/v1/route`,
        method: "POST",
        body: { text: params.input },
        twoStepStream: false,
      };
    case "meowvoice":
      return {
        url: `${reg.baseUrl}/v1/sessions`,
        method: "POST",
        body: { prompt: params.input, direction: "webrtc", tenant_id: "org-default" },
        twoStepStream: true,
      };
    case "meowhub":
      return {
        url: `${reg.baseUrl}/v1/sessions`,
        method: "POST",
        body: { prompt: params.input, harness_kind: "claude-code", org_id: "org-default" },
        twoStepStream: true,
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
    return {
      backend: "meowharness",
      url: `${reg.meowharness.baseUrl}/v1/runs/${safeRunId}/resume`,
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

  // Fail-closed for backends without native `respond`: NEVER coerce `respond` into `approved`!
  const safeBinaryDecision: "approved" | "rejected" =
    params.decision === "approved" || params.decision === "edit_and_approve"
      ? "approved"
      : "rejected";

  if (params.backend === "meowvoice") {
    const isEdited = params.decision === "edit_and_approve";
    const effectiveArgs = isEdited ? params.editedArgs : params.args;
    const effectiveDigest = isEdited
      ? params.updatedActionDigest ?? params.actionDigest
      : params.actionDigest;
    const voiceHmacChallenge =
      (!isEdited ? params.remoteHmacChallenge : undefined) ??
      mintMeowVoiceApprovalChallenge({
        ticketId: params.ticketId,
        tenantId: params.tenantId ?? "org-default",
        toolName: params.toolName ?? "high_risk_action",
        args: effectiveArgs,
        actionDigest: effectiveDigest,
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
        ...(isEdited
          ? {
              edited_args: params.editedArgs,
              action_digest: effectiveDigest,
            }
          : {}),
      },
    };
  }
  if (params.backend === "meowhub") {
    const isEdited = params.decision === "edit_and_approve";
    const effectiveArgs = isEdited ? params.editedArgs : params.args;
    const effectiveDigest = isEdited
      ? params.updatedActionDigest ?? params.actionDigest
      : params.actionDigest;
    const hubHmacSignature =
      (!isEdited ? params.remoteHmacSignature : undefined) ??
      mintMeowHubApprovalSignature({
        ticketId: params.ticketId,
        sessionId: params.remoteRunId,
        toolCallId: params.toolCallId,
        toolName: params.toolName ?? "high_risk_action",
        args: effectiveArgs,
        inputDigest: isEdited ? undefined : params.inputDigest,
        actionDigest: effectiveDigest,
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
        ...(isEdited
          ? {
              edited_args: params.editedArgs,
              presented_args: params.editedArgs,
              action_digest: effectiveDigest,
            }
          : {}),
      },
    };
  }
  return null;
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
      body: { action: "text", text: instruction },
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
    typeof params.rawData.payload === "object";

  const evType = isWrapped ? String(params.rawData.event_type) : params.eventName;
  const payload = isWrapped
    ? (params.rawData.payload as Record<string, unknown>)
    : params.rawData;

  switch (evType) {
    case "run_started":
      return { type: "run_started", payload };
    case "plan_updated":
    case "node_started":
    case "node_completed":
      return { type: "plan_updated", payload: { stage: evType, ...payload } };
    case "token_delta":
    case "text_delta":
    case "TEXT_MESSAGE_CONTENT":
      return {
        type: "text_delta",
        payload: { delta: String(payload.delta ?? payload.content ?? "") },
      };
    case "tool_call":
    case "TOOL_CALL_START":
      return { type: "tool_call_start", payload };
    case "citation_ready":
      return { type: "citation_ready", payload };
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
      return { type: "run_aborted", payload };
    case "error":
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

/** W1-10: Broadcast 3-level Kill Switch across all 7 sibling backends and report per-service ack status. */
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

/** Probe all 7 real backends cleanly with bounded 1.2s timeout and `redirect: "error"` (never hangs Ops UI). */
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
