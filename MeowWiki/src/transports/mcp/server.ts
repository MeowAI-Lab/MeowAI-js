/**
 * Shared MCP annotations & UTF-8 safe byte truncation helper.
 */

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
  if (Buffer.byteLength(text, "utf8") <= maxBytes) {
    return [text, false];
  }
  let lo = 0;
  let hi = text.length;
  while (lo < hi) {
    const mid = Math.floor((lo + hi + 1) / 2);
    if (Buffer.byteLength(text.slice(0, mid), "utf8") <= maxBytes) {
      lo = mid;
    } else {
      hi = mid - 1;
    }
  }
  while (lo > 0) {
    const code = text.charCodeAt(lo - 1);
    if (code >= 0xd800 && code <= 0xdbff) {
      lo -= 1;
    } else {
      break;
    }
  }
  return [text.slice(0, lo), true];
}
