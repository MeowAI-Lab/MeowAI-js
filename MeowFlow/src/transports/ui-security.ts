/**
 * Stage 8 Generative UI Security Gate: A2UI Allowlist Emission, Approval Card Contract & MCP Apps (SEP-1865).
 */

import crypto from "node:crypto";

import { UnsafeUiCardError, validateUiCard } from "@meowai/core";

import { PolicyDeniedError } from "../domain/errors.js";
import { PermissionTier } from "../domain/models.js";

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const HIGH_RISK_TIERS = new Set<PermissionTier>([
  PermissionTier.L2_HIGH_RISK_WRITE,
  PermissionTier.L3_FORBIDDEN,
]);

export function isValidMcpAppUri(rawUri: string): boolean {
  const uri = rawUri.trim();
  if (!uri || uri.length > 256) return false;
  for (let i = 0; i < uri.length; i += 1) {
    const code = uri.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f || uri[i] === "\\") return false;
  }
  if (!uri.startsWith("ui://") && !uri.startsWith("mcp-app://")) return false;
  const rest = uri.slice(uri.indexOf("://") + 3);
  return rest.length > 0 && !rest.includes("..");
}

export function sanitizeAndValidateUiCard(
  card: Record<string, unknown>,
  options: { strict?: boolean } = {},
): { ok: boolean; warnings: string[]; surface: Record<string, unknown> } {
  try {
    return validateUiCard(card, { strict: options.strict ?? false });
  } catch (err) {
    if (err instanceof UnsafeUiCardError) {
      throw new PolicyDeniedError(err.message, { ruleId: "UNSAFE_UI_CARD" });
    }
    throw err;
  }
}

function redactInterruptEntry(
  entry: Record<string, unknown>,
  piiGateway: {
    maskPayloadForHitl(payload: unknown, opts: { roles: readonly string[] }): unknown;
  },
  roles: readonly string[],
): Record<string, unknown> {
  const out: Record<string, unknown> = structuredClone(entry);
  if ("payload" in out && out["payload"] !== undefined) {
    out["payload"] = piiGateway.maskPayloadForHitl(out["payload"], { roles });
  }
  if ("args" in out && out["args"] !== undefined) {
    out["args"] = piiGateway.maskPayloadForHitl(out["args"], { roles });
  }
  return out;
}

export function buildSafeApprovalCard(
  pendingInterrupt: Record<string, unknown>,
  options: {
    piiGateway?: {
      maskPayloadForHitl(payload: unknown, opts: { roles: readonly string[] }): unknown;
    } | null;
    roles?: readonly string[];
    permissionTier?: PermissionTier;
  } = {},
): Record<string, unknown> {
  const roles = options.roles ?? [];
  const card: Record<string, unknown> = structuredClone(pendingInterrupt);
  if (options.piiGateway) {
    if ("payload" in card && card["payload"] !== undefined) {
      card["payload"] = options.piiGateway.maskPayloadForHitl(card["payload"], { roles });
    }
    if ("args" in card && card["args"] !== undefined) {
      card["args"] = options.piiGateway.maskPayloadForHitl(card["args"], { roles });
    }
    for (const listKey of ["parallel_interrupts", "all_interrupts"] as const) {
      const list = card[listKey];
      if (Array.isArray(list)) {
        card[listKey] = list.map((item) =>
          item !== null && typeof item === "object" && !Array.isArray(item)
            ? redactInterruptEntry(item as Record<string, unknown>, options.piiGateway!, roles)
            : item,
        );
      }
    }
  }
  const nested =
    card["payload"] && typeof card["payload"] === "object" && !Array.isArray(card["payload"])
      ? (card["payload"] as Record<string, unknown>)
      : {};
  const toolName =
    (typeof card["tool_name"] === "string" && card["tool_name"].trim()
      ? card["tool_name"]
      : "") ||
    (typeof nested["tool_name"] === "string" && nested["tool_name"].trim()
      ? nested["tool_name"]
      : "") ||
    (typeof nested["action"] === "string" && nested["action"].trim()
      ? nested["action"]
      : "") ||
    (typeof card["node_name"] === "string" ? card["node_name"] : "");
  const args =
    card["args"] && typeof card["args"] === "object" && !Array.isArray(card["args"])
      ? card["args"]
      : nested["args"] && typeof nested["args"] === "object" && !Array.isArray(nested["args"])
        ? nested["args"]
        : nested;
  card["tool_name"] = toolName;
  card["args"] = args;
  card["permission_tier"] = options.permissionTier ?? PermissionTier.L2_HIGH_RISK_WRITE;
  // Hard UI security redline: L2/L3 mutations MUST NEVER use frontend optimistic UI!
  card["optimistic_update_allowed"] = false;
  card["requires_server_confirmation"] = true;
  return card;
}

export interface McpAppManifest {
  readonly resource_uri: string;
  readonly title: string;
  readonly sandbox_origin: string;
  readonly expected_sha256: string;
  readonly allowed_tools?: readonly string[];
  readonly read_only_tools?: readonly string[];
  readonly requires_hitl_for_tools?: boolean;
  readonly csp_directives?: string;
}

function normalizeOrigin(raw: string): string {
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error("bad_proto");
    }
    return parsed.origin.toLowerCase();
  } catch {
    throw new PolicyDeniedError(`Invalid origin '${raw}': must be http(s)://host[:port].`, {
      ruleId: "MCP_APP_INVALID_ORIGIN",
    });
  }
}

export class McpAppRegistry {
  public readonly host_origin: string;
  private readonly manifests = new Map<string, Required<McpAppManifest>>();

  public constructor(options: { hostOrigin?: string } = {}) {
    this.host_origin = normalizeOrigin(options.hostOrigin ?? "https://app.meowflow.local");
  }

  public register(manifest: McpAppManifest): Required<McpAppManifest> {
    const uri = manifest.resource_uri.trim();
    if (!isValidMcpAppUri(uri)) {
      throw new PolicyDeniedError(
        `MCP App resource_uri '${uri}' must use 'ui://' or 'mcp-app://' without traversal.`,
        { ruleId: "MCP_APP_INVALID_URI" },
      );
    }
    const normSandbox = normalizeOrigin(manifest.sandbox_origin);
    if (normSandbox === this.host_origin) {
      throw new PolicyDeniedError(
        `MCP App sandbox origin '${normSandbox}' MUST differ from host origin '${this.host_origin}'.`,
        { ruleId: "MCP_APP_SAME_ORIGIN_FORBIDDEN" },
      );
    }
    const digest = manifest.expected_sha256.trim().toLowerCase();
    if (!SHA256_HEX_RE.test(digest)) {
      throw new PolicyDeniedError(
        "MCP App expected_sha256 must be a 64-char lowercase hex SHA-256 digest.",
        { ruleId: "MCP_APP_INVALID_SHA256" },
      );
    }
    const normAllowed = Array.from(
      new Set((manifest.allowed_tools ?? []).map((t) => t.trim()).filter(Boolean)),
    );
    const normReadOnly = Array.from(
      new Set((manifest.read_only_tools ?? []).map((t) => t.trim()).filter((t) => normAllowed.includes(t))),
    );
    const normalized: Required<McpAppManifest> = Object.freeze({
      resource_uri: uri,
      title: manifest.title.trim().slice(0, 160) || uri,
      sandbox_origin: normSandbox,
      expected_sha256: digest,
      allowed_tools: Object.freeze(normAllowed),
      read_only_tools: Object.freeze(normReadOnly),
      requires_hitl_for_tools: manifest.requires_hitl_for_tools ?? true,
      csp_directives:
        manifest.csp_directives ??
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'",
    });
    this.manifests.set(uri, normalized);
    return normalized;
  }

  public get(resourceUri: string): Required<McpAppManifest> {
    const m = this.manifests.get(resourceUri);
    if (!m) {
      throw new Error(`MCP App '${resourceUri}' is not registered`);
    }
    return m;
  }

  public listManifests(): Array<Record<string, unknown>> {
    return [...this.manifests.keys()].sort().map((k) => {
      const m = this.manifests.get(k)!;
      return {
        resource_uri: m.resource_uri,
        title: m.title,
        sandbox_origin: m.sandbox_origin,
        expected_sha256: m.expected_sha256,
        allowed_tools: [...m.allowed_tools],
        read_only_tools: [...m.read_only_tools],
        requires_hitl_for_tools: m.requires_hitl_for_tools,
        csp_directives: m.csp_directives,
        optimistic_update_allowed: false,
      };
    });
  }

  public verifyHtmlIntegrity(
    resourceUri: string,
    htmlContent: string | Uint8Array,
  ): Required<McpAppManifest> {
    const manifest = this.get(resourceUri);
    const actual = crypto.createHash("sha256").update(htmlContent).digest("hex");
    if (actual !== manifest.expected_sha256) {
      throw new PolicyDeniedError(
        `MCP App '${resourceUri}' SHA-256 mismatch (expected ${manifest.expected_sha256.slice(0, 12)}, got ${actual.slice(0, 12)}).`,
        { ruleId: "MCP_APP_RUG_PULL_DETECTED" },
      );
    }
    return manifest;
  }

  public authorizeReverseToolCall(options: {
    resourceUri: string;
    toolName: string;
    permissionTier?: PermissionTier;
  }): Record<string, unknown> {
    const manifest = this.get(options.resourceUri);
    const tier = options.permissionTier ?? PermissionTier.L2_HIGH_RISK_WRITE;
    if (!manifest.allowed_tools.includes(options.toolName)) {
      throw new PolicyDeniedError(
        `MCP App '${options.resourceUri}' is not allowed to invoke tool '${options.toolName}'.`,
        { ruleId: "MCP_APP_TOOL_NOT_ALLOWED" },
      );
    }
    if (tier === PermissionTier.L3_FORBIDDEN) {
      throw new PolicyDeniedError(
        `Tool '${options.toolName}' is L3_FORBIDDEN from MCP App '${options.resourceUri}'.`,
        { ruleId: "MCP_APP_L3_FORBIDDEN" },
      );
    }
    const isDeclaredReadOnly =
      tier === PermissionTier.L0_READ && manifest.read_only_tools.includes(options.toolName);
    const requiresHitl = isDeclaredReadOnly
      ? false
      : manifest.requires_hitl_for_tools || HIGH_RISK_TIERS.has(tier);
    return {
      allowed: true,
      resource_uri: options.resourceUri,
      tool_name: options.toolName,
      permission_tier: tier,
      requires_approval: requiresHitl,
      optimistic_update_allowed: false,
    };
  }
}
