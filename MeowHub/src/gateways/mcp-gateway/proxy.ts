/**
 * Stage 4 Enterprise MCP Gateway Proxy: `Mcp-Method`/`Mcp-Name` Routing, Per-Tool Resilience & Multi-Pod EventStore.
 */

import {
  AtomicBoundedRateLimiter,
  CircuitOpenError,
  type DualTrackAuditTrail,
  type EightEncodingStreamRedactor,
  FailClosedPiiRedactor,
  InMemoryMcpEventStore,
  type McpEventRecord,
  type McpEventStoreProtocol,
  ThreeStateCircuitBreaker,
} from "@meowai/core";

import type { EnterpriseMcpToolSecurityHub } from "./security.js";
import {
  exchangeRfc8693WithActChain,
  type VaultLifecycleManager,
  verifyRfc8707Audience,
} from "./vault-broker.js";

export interface McpDispatchHeaders {
  readonly mcp_method: string;
  readonly mcp_name: string;
  readonly mcp_session_id: string | null;
  readonly last_event_id: string | null;
}

export function parseMcpRoutingHeaders(headers: Record<string, string | string[] | undefined>): McpDispatchHeaders {
  const lower = new Map<string, string>();
  for (const [k, v] of Object.entries(headers)) {
    const str = Array.isArray(v) ? (v[0] ?? "") : (v ?? "");
    lower.set(k.toLowerCase(), str.trim());
  }
  const method = lower.get("mcp-method") ?? "";
  const name = lower.get("mcp-name") ?? "";
  if (!method) throw new Error("MISSING_MCP_METHOD_HEADER");
  if (method === "tools/call" && !name) {
    throw new Error("MISSING_MCP_NAME_HEADER_FOR_TOOL_CALL");
  }
  return Object.freeze({
    mcp_method: method,
    mcp_name: name,
    mcp_session_id: lower.get("mcp-session-id") || null,
    last_event_id: lower.get("last-event-id") || null,
  });
}

export class McpDistributedSessionBroker {
  public readonly event_store: McpEventStoreProtocol;
  private readonly _maxSessions: number;
  private readonly _sessions = new Map<string, { session_id: string; org_id: string; principal_id: string }>();

  public constructor(options: { event_store?: McpEventStoreProtocol; max_sessions?: number } = {}) {
    this.event_store = options.event_store ?? new InMemoryMcpEventStore();
    this._maxSessions = Math.max(100, options.max_sessions ?? 10_000);
  }

  public registerSession(sessionId: string, meta: { org_id: string; principal_id: string }): void {
    const existing = this._sessions.get(sessionId);
    if (existing) {
      if (existing.org_id !== meta.org_id) {
        throw new Error(`MCP_SESSION_CROSS_ORG_FORBIDDEN:${sessionId}`);
      }
      return;
    }
    while (this._sessions.size >= this._maxSessions) {
      const oldest = this._sessions.keys().next().value;
      if (oldest === undefined) break;
      this._sessions.delete(oldest);
    }
    this._sessions.set(sessionId, { session_id: sessionId, ...meta });
  }

  public getSession(sessionId: string): Record<string, unknown> | null {
    return this._sessions.get(sessionId) ?? null;
  }

  public async publishEvent(
    sessionId: string,
    payload: Record<string, unknown>,
    owner?: { org_id: string; principal_id: string },
  ): Promise<McpEventRecord> {
    if (owner) {
      const existing = this._sessions.get(sessionId);
      if (!existing) {
        this.registerSession(sessionId, owner);
      } else if (existing.org_id !== owner.org_id) {
        throw new Error(`MCP_SESSION_CROSS_ORG_FORBIDDEN:${sessionId}`);
      }
    }
    return this.event_store.appendEvent(sessionId, payload);
  }

  public async replayEvents(
    sessionId: string,
    lastEventId?: string | null,
    owner?: { org_id: string; is_admin?: boolean },
  ): Promise<McpEventRecord[]> {
    if (owner && !owner.is_admin) {
      const existing = this._sessions.get(sessionId);
      if (!existing) {
        throw new Error(`MCP_SESSION_NOT_FOUND:${sessionId}`);
      }
      if (existing.org_id !== owner.org_id) {
        throw new Error(`MCP_SESSION_CROSS_ORG_FORBIDDEN:${sessionId}`);
      }
    }
    return this.event_store.replayAfter(sessionId, lastEventId ?? null);
  }
}

export class EnterpriseMcpGatewayProxy {
  public readonly security_hub: EnterpriseMcpToolSecurityHub;
  public readonly vault_manager: VaultLifecycleManager;
  public readonly dlp: EightEncodingStreamRedactor;
  public readonly pii = new FailClosedPiiRedactor({ requireLuhnForCards: true });
  public readonly audit: DualTrackAuditTrail;
  public readonly session_broker: McpDistributedSessionBroker;
  public readonly resource_uri: string;
  private readonly _perToolRpm: number;
  private readonly _breakerThreshold: number;
  private readonly _limiters = new Map<string, AtomicBoundedRateLimiter>();
  private readonly _breakers = new Map<string, ThreeStateCircuitBreaker>();

  public constructor(options: {
    security_hub: EnterpriseMcpToolSecurityHub;
    vault_manager: VaultLifecycleManager;
    dlp_redactor: EightEncodingStreamRedactor;
    audit_trail: DualTrackAuditTrail;
    session_broker?: McpDistributedSessionBroker;
    resource_uri?: string;
    per_tool_rpm?: number;
    breaker_failure_threshold?: number;
  }) {
    this.security_hub = options.security_hub;
    this.vault_manager = options.vault_manager;
    this.dlp = options.dlp_redactor;
    this.audit = options.audit_trail;
    this.session_broker = options.session_broker ?? new McpDistributedSessionBroker();
    this.resource_uri = options.resource_uri ?? "https://meowhub.internal/mcp";
    this._perToolRpm = Math.max(1, Math.floor(options.per_tool_rpm ?? 60));
    this._breakerThreshold = Math.max(1, Math.floor(options.breaker_failure_threshold ?? 3));
  }

  private _limiterFor(toolName: string): AtomicBoundedRateLimiter {
    let lim = this._limiters.get(toolName);
    if (!lim) {
      lim = new AtomicBoundedRateLimiter({ maxRequestsPerMinute: this._perToolRpm });
      this._limiters.set(toolName, lim);
    }
    return lim;
  }

  public breakerFor(toolName: string): ThreeStateCircuitBreaker {
    let brk = this._breakers.get(toolName);
    if (!brk) {
      brk = new ThreeStateCircuitBreaker({
        failureThreshold: this._breakerThreshold,
        cooldownSeconds: 60.0,
      });
      this._breakers.set(toolName, brk);
    }
    return brk;
  }

  private _redactOutput(val: unknown): unknown {
    const rawJson = JSON.stringify(val);
    const [dlpCleaned] = this.dlp.redactText(rawJson);
    const piiRes = this.pii.redact(dlpCleaned);
    try {
      return JSON.parse(piiRes.redacted_text);
    } catch {
      return { redacted_text: piiRes.redacted_text };
    }
  }

  public async dispatchHttpMcp(input: {
    headers: Record<string, string | string[] | undefined>;
    arguments: Record<string, unknown>;
    org_id: string;
    principal_id: string;
    upstream_bearer_token: string;
    token_audience?: string | readonly string[] | null;
    parent_scopes?: ReadonlySet<string>;
    requested_scopes?: ReadonlySet<string>;
    human_approved?: boolean;
    vault_id?: string | null;
    credential_id?: string | null;
    target_host?: string | null;
    current_description?: string;
    current_input_schema?: Record<string, unknown>;
  }): Promise<Record<string, unknown>> {
    const parsed = parseMcpRoutingHeaders(input.headers);
    // RFC 8707 audience validation is MANDATORY (fail-closed if missing/empty)
    verifyRfc8707Audience({
      token_audience: input.token_audience ?? "",
      expected_resource_uri: this.resource_uri,
    });

    if (parsed.mcp_method === "tools/list") {
      return {
        method: "tools/list",
        tools: this.security_hub.listTools().map((t) => ({
          name: t.namespaced_name,
          server_id: t.server_id,
          description: t.description,
          policy_action: t.policy_action,
          effective_tier: t.default_tier,
        })),
      };
    }

    if (parsed.mcp_method !== "tools/call") {
      throw new Error(`UNSUPPORTED_MCP_METHOD:${parsed.mcp_method}`);
    }

    const toolName = parsed.mcp_name;
    const rl = this._limiterFor(toolName).checkAndConsume(
      `${input.org_id}:${input.principal_id}:${toolName}`,
    );
    if (!rl.allowed) {
      throw new Error(`MCP_TOOL_RATE_LIMITED:${toolName}:${rl.reason}`);
    }
    const brk = this.breakerFor(toolName);
    if (!brk.allowRequest()) {
      throw new CircuitOpenError(`CIRCUIT_OPEN:mcp:${toolName}`);
    }

    const exchanged = exchangeRfc8693WithActChain({
      upstream_caller_token: input.upstream_bearer_token,
      subject: input.principal_id,
      actor_agent: "meowhub-mcp-gateway",
      target_resource_uri: `${this.resource_uri}/${toolName}`,
      parent_scopes: input.parent_scopes ?? new Set(["mcp:read"]),
      requested_scopes: input.requested_scopes ?? new Set(["mcp:read"]),
    });

    let vaultInjected = false;
    let vaultAuthHeaders: Record<string, string> | null = null;
    if (input.vault_id && input.credential_id && input.target_host) {
      vaultAuthHeaders = this.vault_manager.injectEgressAuthHeader({
        vault_id: input.vault_id,
        credential_id: input.credential_id,
        org_id: input.org_id,
        user_id: input.principal_id,
        target_host: input.target_host,
      });
      vaultInjected = Object.keys(vaultAuthHeaders).length > 0;
    }

    let rawResult: unknown;
    try {
      rawResult = await this.security_hub.invokeToolSafely(toolName, input.arguments, {
        current_description: input.current_description,
        current_input_schema: input.current_input_schema,
        upstream_bearer_token: input.upstream_bearer_token,
        principal_context: {
          org_id: input.org_id,
          principal_id: input.principal_id,
          exchanged_jti: exchanged.jti,
          downstream_token: exchanged.token_value,
          act: exchanged.act,
          ...(vaultAuthHeaders ? { vault_auth_headers: vaultAuthHeaders } : {}),
        },
        human_approved: Boolean(input.human_approved),
      });
      brk.recordSuccess();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (
        msg.startsWith("MCP_HOST_POLICY_") ||
        msg.startsWith("MCP_TOOL_QUARANTINED") ||
        msg.includes("RUG_PULL") ||
        msg.includes("PASSTHROUGH")
      ) {
        this.audit.appendAccessDecision({
          orgId: input.org_id,
          principalId: input.principal_id,
          action: `mcp:${toolName}`,
          outcome: "deny",
          detail: `method=${parsed.mcp_method}`,
        });
      } else {
        brk.recordFailure();
      }
      throw err;
    }

    const sanitized = this._redactOutput(rawResult);
    this.audit.appendAccessDecision({
      orgId: input.org_id,
      principalId: input.principal_id,
      action: `mcp:${toolName}`,
      outcome: "allow",
      detail: `jti=${exchanged.jti} vault_injected=${vaultInjected}`,
    });

    let eventId: string | null = null;
    if (parsed.mcp_session_id) {
      const evt = await this.session_broker.publishEvent(
        parsed.mcp_session_id,
        {
          tool_name: toolName,
          result: sanitized,
        },
        { org_id: input.org_id, principal_id: input.principal_id },
      );
      eventId = evt.event_id;
    }

    return {
      ok: true,
      method: parsed.mcp_method,
      tool_name: toolName,
      exchanged_jti: exchanged.jti,
      act_claim: exchanged.act,
      vault_credential_injected: vaultInjected,
      event_id: eventId,
      result: sanitized,
    };
  }
}
