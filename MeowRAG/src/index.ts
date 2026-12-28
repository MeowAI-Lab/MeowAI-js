/**
 * `@meowai/rag` — Enterprise Knowledge Retrieval & Agentic RAG Service Template (TypeScript / Node.js).
 *
 * Re-exports the pure SDK (`./sdk.js`) with zero eager imports of `fastify`,
 * `@modelcontextprotocol/sdk`, or `cli.ts`. Use `loadServer()` / `loadMcpServer()`
 * or subpath exports (`@meowai/rag/server`, `@meowai/rag/mcp`) to load transport servers lazily.
 */

export * from "./sdk.js";

export const loadServer = () => import("./server-entry.js");
export const loadMcpServer = () => import("./mcp-entry.js");
