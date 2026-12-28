/**
 * MCP Server Entrypoint for `@meowai/ontology/mcp`.
 */

export {
  handleMcpJsonRpc,
  MCP_PROTOCOL_VERSION,
  MCP_SERVER_NAME,
  MCP_SERVER_VERSION,
  ONTOLOGY_MCP_TOOLS,
  type JsonRpcRequest,
  type JsonRpcResponse,
  type McpToolDefinition,
} from "./mcp-handler.js";
export {
  resolveStdioContext,
  runMcpStdioServer,
  type McpStdioOptions,
} from "./mcp-stdio.js";
