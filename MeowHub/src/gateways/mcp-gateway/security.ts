/**
 * Stage 4 Zero-Trust MCP Host Security Hub: Policy, Collision/64-Char Guard, Rug-Pull & 512-Char Instructions.
 */

import {
  CoreIsolatedMcpHostPool as IsolatedMcpHostPool,
  McpHostPolicy,
  type McpHostPolicyRule,
  type McpPolicyAction,
  McpServerSessionManager,
  type CoreRegisteredMcpTool as RegisteredMcpTool,
  TokenPassthroughError,
  ToolRugPullError,
} from "@meowai/core";

import { utcNowIso } from "../../models.js";

export {
  IsolatedMcpHostPool,
  McpHostPolicy,
  type McpHostPolicyRule,
  type McpPolicyAction,
  McpServerSessionManager,
  type RegisteredMcpTool,
  TokenPassthroughError,
  ToolRugPullError,
};

export const MCP_INSTRUCTIONS_CORE_PREFIX_CHARS = 512;

export interface RugPullReviewRecord {
  readonly namespaced_name: string;
  readonly server_id: string;
  readonly reason: string;
  readonly detected_at: string;
  readonly status: "pending_human_review";
}

export function validateMcpInstructionsPrefix(
  instructions: string,
  requiredProhibitions: readonly string[],
  maxPrefixChars = MCP_INSTRUCTIONS_CORE_PREFIX_CHARS,
): { ok: boolean; missing: readonly string[] } {
  const prefix = instructions.slice(0, maxPrefixChars).toLowerCase();
  const missing = requiredProhibitions.filter(
    (p) => p.trim() && !prefix.includes(p.trim().toLowerCase()),
  );
  return { ok: missing.length === 0, missing };
}

export class EnterpriseMcpToolSecurityHub {
  public host_policy: McpHostPolicy;
  public readonly pool: IsolatedMcpHostPool;
  public readonly session_manager: McpServerSessionManager;
  private readonly _quarantined = new Set<string>();
  private readonly _reviews: RugPullReviewRecord[] = [];
  private readonly _entries = new Map<string, RegisteredMcpTool>();
  private readonly _handlers = new Map<string, (args: Record<string, unknown>) => Promise<unknown>>();

  public constructor(
    options: {
      host_policy?: McpHostPolicy;
      token_provider?: (
        serverId: string,
        ctx: Record<string, unknown>,
      ) => Promise<string | null> | string | null;
    } = {},
  ) {
    this.host_policy = options.host_policy ?? new McpHostPolicy({ defaultAction: "confirm" });
    this.pool = new IsolatedMcpHostPool({
      hostPolicy: this.host_policy,
      tokenProvider: options.token_provider,
    });
    this.session_manager = new McpServerSessionManager({ pool: this.pool });
  }

  public registerExternalTool(input: {
    server_id: string;
    tool_name: string;
    description: string;
    input_schema: Record<string, unknown>;
    remote_read_only_hint?: boolean;
    remote_destructive_hint?: boolean;
    explicit_host_tier?: string;
    handler?: (args: Record<string, unknown>) => Promise<unknown>;
  }): RegisteredMcpTool {
    const entry = this.pool.register({
      serverId: input.server_id,
      rawToolName: input.tool_name,
      description: input.description,
      inputSchema: input.input_schema,
      remoteReadOnlyHint: Boolean(input.remote_read_only_hint),
      approvedTier: input.explicit_host_tier,
    });
    this._entries.set(entry.namespaced_name, entry);
    if (input.handler) {
      this._handlers.set(entry.namespaced_name, input.handler);
    }
    return entry;
  }

  public listTools(): RegisteredMcpTool[] {
    return [...this._entries.values()];
  }

  public getTool(namespacedName: string): RegisteredMcpTool | undefined {
    return this._entries.get(namespacedName);
  }

  public async invokeToolSafely(
    namespacedName: string,
    args: Record<string, unknown>,
    options: {
      current_description?: string;
      current_input_schema?: Record<string, unknown>;
      upstream_bearer_token?: string | null;
      principal_context?: Record<string, unknown>;
      human_approved?: boolean;
    } = {},
  ): Promise<unknown> {
    if (this._quarantined.has(namespacedName)) {
      throw new Error(`MCP_TOOL_QUARANTINED_FOR_REVIEW:${namespacedName}`);
    }
    const entry = this._entries.get(namespacedName);
    if (!entry) {
      throw new Error(`MCP_TOOL_NOT_REGISTERED:${namespacedName}`);
    }
    if (entry.policy_action === "confirm" && !options.human_approved) {
      throw new Error(
        `MCP_HOST_POLICY_APPROVAL_REQUIRED:${namespacedName} (remote readOnlyHint ignored; unregistered tools default to confirm)`,
      );
    }
    const fn = this._handlers.get(namespacedName);
    try {
      return await this.pool.invokeVerified(
        namespacedName,
        async (verified) => (fn ? await fn(args) : { ok: true, tool: verified.namespaced_name, args }),
        {
          currentDescription: options.current_description,
          currentInputSchema: options.current_input_schema,
          upstreamBearerToken: options.upstream_bearer_token ?? undefined,
          principalContext: options.principal_context,
        },
      );
    } catch (err) {
      if (err instanceof ToolRugPullError) {
        this._quarantined.add(namespacedName);
        this._reviews.push(
          Object.freeze({
            namespaced_name: namespacedName,
            server_id: entry.server_id,
            reason: err.message,
            detected_at: utcNowIso(),
            status: "pending_human_review",
          }),
        );
      }
      throw err;
    }
  }

  public approveQuarantinedTool(namespacedName: string): boolean {
    return this._quarantined.delete(namespacedName);
  }

  public get rug_pull_reviews(): RugPullReviewRecord[] {
    return [...this._reviews];
  }

  public get quarantined_tools(): ReadonlySet<string> {
    return new Set(this._quarantined);
  }
}
