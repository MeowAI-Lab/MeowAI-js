/**
 * @meowai/gate — Lightweight Loop-Free System-1 Decision, Extraction, Batch & Sidecar Service Template.
 *
 * Re-exports the pure SDK (`./sdk.js`) with zero eager imports of `fastify`,
 * `@modelcontextprotocol/sdk`, or `cli.ts`, and provides lazy loaders for HTTP & MCP servers.
 */

export * from "./sdk.js";

export const loadServer = () => import("./server-entry.js");

export const loadMcpServer = () => import("./mcp-entry.js");
