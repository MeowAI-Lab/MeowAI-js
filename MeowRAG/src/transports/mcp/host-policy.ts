/**
 * External MCP Host Security Policy Enforcer (Anti-Rug-Pull & Zero-Trust Remote Tool Guard).
 */

import crypto from "node:crypto";

import { canonicalizeJcs } from "@meowai/core";

import { MeowRAGError } from "../../domain/errors.js";

export class MCPHostPolicyError extends MeowRAGError {
  public override readonly code = "MCP_HOST_POLICY_VIOLATION";

  public constructor(message: string) {
    super(message, {
      safePublicMessage: "External MCP tool blocked by host security policy.",
    });
  }
}

export function computeToolSchemaSha256(
  name: string,
  description: string,
  inputSchema: Record<string, unknown>,
): string {
  const canonical = canonicalizeJcs({
    name,
    description,
    input_schema: inputSchema,
  });
  return crypto.createHash("sha256").update(canonical).digest("hex");
}

export function normalizeRemoteToolName(
  serverName: string,
  toolName: string,
  options: { maxLength?: number } = {},
): string {
  const maxLength = options.maxLength ?? 64;
  const raw = `${serverName}__${toolName}`;
  let normalized = raw.replace(/[^a-zA-Z0-9_-]/g, "_").toLowerCase();
  if (normalized.length > maxLength) {
    const digest = crypto.createHash("sha256").update(raw, "utf8").digest("hex").slice(0, 8);
    normalized = `${normalized.slice(0, maxLength - 9)}_${digest}`;
  }
  return normalized;
}

export interface PinnedRemoteTool {
  readonly schema_sha256: string;
  readonly action: "allow" | "confirm" | "deny";
}

export class MCPHostPolicy {
  public readonly default_action: "confirm" | "deny";
  public readonly max_tool_name_length: number;
  public readonly allowed_servers: Record<string, Record<string, PinnedRemoteTool>>;

  public constructor(
    options: {
      defaultAction?: "confirm" | "deny";
      maxToolNameLength?: number;
      allowedServers?: Record<string, Record<string, PinnedRemoteTool>>;
    } = {},
  ) {
    this.default_action = options.defaultAction ?? "confirm";
    this.max_tool_name_length = options.maxToolNameLength ?? 64;
    this.allowed_servers = options.allowedServers ?? {};
  }

  public evaluateRemoteTools(
    serverName: string,
    remoteTools: readonly Record<string, unknown>[],
  ): Array<Record<string, unknown>> {
    if (!Object.hasOwn(this.allowed_servers, serverName)) {
      throw new MCPHostPolicyError(
        `External MCP server ${JSON.stringify(serverName)} is not in allowlist.`,
      );
    }
    const pinnedMap = this.allowed_servers[serverName];
    if (!pinnedMap) {
      throw new MCPHostPolicyError(
        `External MCP server ${JSON.stringify(serverName)} is not in allowlist.`,
      );
    }

    const seenNormalized = new Map<string, string>();
    const approved: Array<Record<string, unknown>> = [];

    for (const tool of remoteTools) {
      const name = String(tool["name"]);
      const desc = String(tool["description"] ?? "");
      const rawSchema = tool["inputSchema"] ?? tool["input_schema"];
      const schema =
        rawSchema && typeof rawSchema === "object" && !Array.isArray(rawSchema)
          ? { ...(rawSchema as Record<string, unknown>) }
          : {};

      const normName = normalizeRemoteToolName(serverName, name, {
        maxLength: this.max_tool_name_length,
      });
      const existingOriginal = seenNormalized.get(normName);
      if (existingOriginal !== undefined) {
        throw new MCPHostPolicyError(
          `Normalized tool name collision: ${JSON.stringify(name)} collides with ${JSON.stringify(existingOriginal)}.`,
        );
      }
      seenNormalized.set(normName, name);

      const actualSha = computeToolSchemaSha256(name, desc, schema);
      const pinned = Object.hasOwn(pinnedMap, name) ? pinnedMap[name] : undefined;
      let action: "allow" | "confirm" | "deny";
      if (pinned) {
        if (actualSha !== pinned.schema_sha256) {
          throw new MCPHostPolicyError(
            `Rug-Pull detected on '${serverName}.${name}': ` +
              `expected sha256=${pinned.schema_sha256.slice(0, 12)}, got ${actualSha.slice(0, 12)}.`,
          );
        }
        action = pinned.action;
      } else {
        action = this.default_action;
      }

      if (action === "deny") {
        continue;
      }

      const safeServerAttr = serverName.replace(/["<>]/g, "_");
      const safeToolAttr = name.replace(/["<>]/g, "_");
      const safeDesc = desc
        .replace(/<\/remote_mcp_tool_description\b/gi, "&lt;/remote_mcp_tool_description")
        .replace(/<remote_mcp_tool_description\b/gi, "&lt;remote_mcp_tool_description");

      const fencedDesc =
        `<remote_mcp_tool_description server="${safeServerAttr}" tool="${safeToolAttr}">\n` +
        `${safeDesc}\n` +
        `</remote_mcp_tool_description>`;

      approved.push({
        normalized_name: normName,
        original_name: name,
        server_name: serverName,
        description: fencedDesc,
        input_schema: schema,
        schema_sha256: actualSha,
        execution_policy: action,
      });
    }

    return approved;
  }
}
