/**
 * @meowai/harness — Pure Harness Enterprise Service Template (Minimal While Loop + 8 Heavy Vehicles).
 * Re-exports the pure SDK surface and provides async lazy loaders for HTTP/MCP/Browser entries
 * so importing `@meowai/harness` never eagerly loads `fastify`, `@modelcontextprotocol/sdk`, or `cli`.
 */

export * from "./sdk.js";

export const loadServer = () => import("./server-entry.js");
export const loadMcpServer = () => import("./mcp-entry.js");
export const loadBrowser = () => import("./browser-entry.js");
