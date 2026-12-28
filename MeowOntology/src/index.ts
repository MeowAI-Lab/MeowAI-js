/**
 * Root Barrel for `@meowai/ontology` (ESM Subpath Lazy-Loading Plan A).
 * Re-exports pure SDK symbols and provides async lazy loaders for HTTP and MCP servers.
 * ZERO static imports of `fastify`, `@modelcontextprotocol/sdk`, `server.ts`, or `cli.ts`.
 */

export * from "./sdk.js";

export const loadServer = () => import("./server-entry.js");
export const loadMcpServer = () => import("./mcp-entry.js");
