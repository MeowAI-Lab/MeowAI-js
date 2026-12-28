/**
 * @meowai/voice — Enterprise Realtime Full-Duplex Voice & Audio/Video Service Template (:8030).
 *
 * Re-exports pure SDK symbols and provides lazy async loaders for the Fastify server and MCP server
 * so importing `@meowai/voice` never eagerly loads `fastify` or `@modelcontextprotocol/sdk`.
 */

export * from "./sdk.js";

export const loadServer = () => import("./server-entry.js");
export const loadMcpServer = () => import("./mcp-entry.js");
