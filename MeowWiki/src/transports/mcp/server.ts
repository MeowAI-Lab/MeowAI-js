/**
 * Shared MCP annotations & UTF-8 safe byte truncation helper.
 */

import { truncateUtf8Safe } from "@meowai/core";
import type { ToolAnnotations } from "@modelcontextprotocol/sdk/types.js";

export const READONLY_ANNOTATIONS: ToolAnnotations = Object.freeze({
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
});

export function truncateUtf8Bytes(
  text: string,
  options: { maxBytes?: number } = {},
): [string, boolean] {
  const maxBytes = options.maxBytes ?? 32768;
  return truncateUtf8Safe(text, maxBytes);
}
