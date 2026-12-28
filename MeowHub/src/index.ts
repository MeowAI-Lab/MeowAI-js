/**
 * @meowai/hub — Enterprise Multi-Harness Unified Hosting Gateway (:8040 control + :8041 egress proxy).
 *
 * Pure SDK exports are re-exported eagerly with zero `fastify` / `@modelcontextprotocol/sdk` / `cli.ts`
 * eager imports. Use `loadServer()` / `loadMcpServer()` or subpath imports (`@meowai/hub/server`,
 * `@meowai/hub/mcp`) to load HTTP/MCP server entrypoints on demand.
 */

export * from "./sdk.js";

export const loadServer = () => import("./server-entry.js");
export const loadMcpServer = () => import("./mcp-entry.js");
