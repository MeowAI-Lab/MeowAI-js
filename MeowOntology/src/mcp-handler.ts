/**
 * Shared Pure Stateless JSON-RPC 2.0 MCP Handler for MeowOntology.
 * Zero dependency on Fastify or external MCP SDKs; shared by HTTP `POST /mcp` and `mcp-stdio`.
 */

import type { OntologyContext } from "./domain/context.js";
import type { OntologyEngine } from "./engine.js";
import { DefaultOntologyPathPruner } from "./resolution.js";

export const MCP_PROTOCOL_VERSION = "2025-03-26";
export const MCP_SERVER_NAME = "MeowOntology";
export const MCP_SERVER_VERSION = "0.1.0";

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export const ONTOLOGY_MCP_TOOLS: readonly McpToolDefinition[] = [
  {
    name: "ontology_search",
    description: "Search authorized ontology objects with optional LLM PII redaction and bi-temporal as_of filtering.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string" },
        top_k: { type: "integer", minimum: 1, maximum: 50, default: 6 },
        for_llm: { type: "boolean", default: true },
        as_of: { type: "string", nullable: true },
      },
      required: ["query"],
    },
  },
  {
    name: "ontology_get_object",
    description: "Fetch a single authorized ontology object by object_id.",
    inputSchema: {
      type: "object",
      properties: {
        object_id: { type: "string" },
        for_llm: { type: "boolean", default: true },
        as_of: { type: "string", nullable: true },
      },
      required: ["object_id"],
    },
  },
  {
    name: "ontology_traverse",
    description: "Traverse directed ontology graph with ACL pre-filtering, hub-damping path pruning, and as_of.",
    inputSchema: {
      type: "object",
      properties: {
        start_object_id: { type: "string" },
        max_hops: { type: "integer", minimum: 0, maximum: 5, default: 2 },
        link_names: { type: "array", items: { type: "string" } },
        for_llm: { type: "boolean", default: true },
        as_of: { type: "string", nullable: true },
        use_hub_damping: { type: "boolean", default: true },
      },
      required: ["start_object_id"],
    },
  },
  {
    name: "ontology_evaluate_rules",
    description: "Run 0-LLM deterministic causal and compliance rules against an ontology object.",
    inputSchema: {
      type: "object",
      properties: {
        object_id: { type: "string" },
      },
      required: ["object_id"],
    },
  },
  {
    name: "ontology_validate_action",
    description: "Validate whether an ontology action is permitted and whether HITL approval is required.",
    inputSchema: {
      type: "object",
      properties: {
        action_name: { type: "string" },
        target_object_id: { type: "string" },
        params: { type: "object" },
      },
      required: ["action_name", "target_object_id"],
    },
  },
  {
    name: "ontology_schema_hints",
    description: "Export tenant-scoped, LLM-safe Text2SQL schema hints, formulas, glossary aliases, and taxonomy.",
    inputSchema: {
      type: "object",
      properties: {},
    },
  },
  {
    name: "ontology_version",
    description: "Return active ontology pack version and SHA-256 digest for caller tenant.",
    inputSchema: {
      type: "object",
      properties: {},
    },
  },
];

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function toolResult(payload: unknown, isError = false): Record<string, unknown> {
  return {
    content: [
      {
        type: "text",
        text: JSON.stringify(payload),
      },
    ],
    structuredContent: payload,
    isError,
  };
}

export function handleMcpJsonRpc(
  engine: OntologyEngine,
  ctx: OntologyContext,
  rawRequest: unknown,
): JsonRpcResponse | null {
  if (!isPlainObject(rawRequest) || rawRequest["jsonrpc"] !== "2.0" || typeof rawRequest["method"] !== "string") {
    return {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid JSON-RPC 2.0 request." },
    };
  }

  const req = rawRequest as unknown as JsonRpcRequest;
  const id = req.id === undefined ? null : req.id;

  // JSON-RPC notifications (no id) for initialized
  if (req.method === "notifications/initialized") {
    return req.id === undefined ? null : { jsonrpc: "2.0", id, result: {} };
  }

  if (req.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: {
          name: MCP_SERVER_NAME,
          version: MCP_SERVER_VERSION,
        },
      },
    };
  }

  if (req.method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (req.method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        tools: ONTOLOGY_MCP_TOOLS,
      },
    };
  }

  if (req.method === "tools/call") {
    const params = isPlainObject(req.params) ? req.params : {};
    const toolName = typeof params["name"] === "string" ? params["name"] : "";
    const args = isPlainObject(params["arguments"]) ? params["arguments"] : {};

    try {
      if (toolName === "ontology_search") {
        const query = typeof args["query"] === "string" ? args["query"] : "";
        if (!query.trim()) {
          return {
            jsonrpc: "2.0",
            id,
            result: toolResult({ error: "Missing required argument: query" }, true),
          };
        }
        const topK = typeof args["top_k"] === "number" ? args["top_k"] : 6;
        const forLlm = typeof args["for_llm"] === "boolean" ? args["for_llm"] : true;
        const asOf = typeof args["as_of"] === "string" ? args["as_of"] : null;
        const hits = engine.search(ctx, query, { topK, forLlm, asOf });
        return { jsonrpc: "2.0", id, result: toolResult({ hits }) };
      }

      if (toolName === "ontology_get_object") {
        const objectId = typeof args["object_id"] === "string" ? args["object_id"] : "";
        if (!objectId.trim()) {
          return {
            jsonrpc: "2.0",
            id,
            result: toolResult({ error: "Missing required argument: object_id" }, true),
          };
        }
        const forLlm = typeof args["for_llm"] === "boolean" ? args["for_llm"] : true;
        const asOf = typeof args["as_of"] === "string" ? args["as_of"] : null;
        const obj = engine.getObject(ctx, objectId, { forLlm, asOf });
        return { jsonrpc: "2.0", id, result: toolResult({ object: obj }) };
      }

      if (toolName === "ontology_traverse") {
        const startId = typeof args["start_object_id"] === "string" ? args["start_object_id"] : "";
        if (!startId.trim()) {
          return {
            jsonrpc: "2.0",
            id,
            result: toolResult({ error: "Missing required argument: start_object_id" }, true),
          };
        }
        const maxHops = typeof args["max_hops"] === "number" ? args["max_hops"] : 2;
        const linkNames = Array.isArray(args["link_names"])
          ? args["link_names"].filter((x): x is string => typeof x === "string")
          : null;
        const forLlm = typeof args["for_llm"] === "boolean" ? args["for_llm"] : true;
        const asOf = typeof args["as_of"] === "string" ? args["as_of"] : null;
        const usePruner = args["use_hub_damping"] !== false;
        const res = engine.traverse(ctx, startId, {
          maxHops,
          linkNames,
          forLlm,
          asOf,
          pathPruner: usePruner ? new DefaultOntologyPathPruner() : undefined,
        });
        return { jsonrpc: "2.0", id, result: toolResult(res) };
      }

      if (toolName === "ontology_evaluate_rules") {
        const objectId = typeof args["object_id"] === "string" ? args["object_id"] : "";
        if (!objectId.trim()) {
          return {
            jsonrpc: "2.0",
            id,
            result: toolResult({ error: "Missing required argument: object_id" }, true),
          };
        }
        const results = engine.evaluateRules(ctx, objectId);
        return { jsonrpc: "2.0", id, result: toolResult({ object_id: objectId, results }) };
      }

      if (toolName === "ontology_validate_action") {
        const actionName = typeof args["action_name"] === "string" ? args["action_name"] : "";
        const targetObjectId =
          typeof args["target_object_id"] === "string" ? args["target_object_id"] : "";
        if (!actionName.trim() || !targetObjectId.trim()) {
          return {
            jsonrpc: "2.0",
            id,
            result: toolResult(
              { error: "Missing required arguments: action_name, target_object_id" },
              true,
            ),
          };
        }
        const actionParams = isPlainObject(args["params"]) ? args["params"] : {};
        const validation = engine.validateAction(ctx, {
          actionName,
          targetObjectId,
          params: actionParams,
        });
        return { jsonrpc: "2.0", id, result: toolResult(validation) };
      }

      if (toolName === "ontology_schema_hints") {
        const hints = engine.exportSqlSchemaHints(ctx);
        return { jsonrpc: "2.0", id, result: toolResult(hints) };
      }

      if (toolName === "ontology_version") {
        const version = engine.getOntologyVersion(ctx);
        return { jsonrpc: "2.0", id, result: toolResult(version) };
      }

      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Unknown MCP tool: ${toolName}` },
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        result: toolResult(
          { error: err instanceof Error ? err.message : String(err) },
          true,
        ),
      };
    }
  }

  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${req.method}` },
  };
}
