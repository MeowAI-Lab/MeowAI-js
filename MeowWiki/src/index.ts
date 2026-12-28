/**
 * @meowai/wiki — Standalone Enterprise LLM Wiki & Knowledge-as-Code Service Template.
 *
 * Exports pure SDK symbols statically and provides async lazy loaders for heavy
 * Fastify HTTP (`./server`) and MCP (`./mcp`) server entrypoints.
 */

export * from "./sdk.js";

export const loadServer = () => import("./server-entry.js");
export const loadMcpServer = () => import("./mcp-entry.js");
