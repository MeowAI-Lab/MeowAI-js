/**
 * MeowFlow (@meowai/flow): Enterprise Orchestration Framework + Pluggable Harness Universal Service Template.
 *
 * Pure SDK exports are re-exported eagerly; HTTP server (Fastify) and MCP server
 * (@modelcontextprotocol/sdk) entries are lazy-loaded via loadServer() / loadMcpServer()
 * or imported directly via "@meowai/flow/server" and "@meowai/flow/mcp".
 */

export * from "./sdk.js";

export const loadServer = () => import("./server-entry.js");

export const loadMcpServer = () => import("./mcp-entry.js");
