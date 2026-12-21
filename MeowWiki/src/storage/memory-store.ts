/**
 * UTF-8 safe line truncation helper (binary-search exact byte ceiling, zero multi-byte CJK splitting).
 */

import { truncateUtf8Safe } from "@meowai/core";

export function utf8TruncateLines(
  lines: readonly string[],
  options: { startLineNo: number; maxBytes: number },
): [string, number | null] {
  const { startLineNo, maxBytes } = options;
  const out: string[] = [];
  let usedBytes = 0;

  for (let offset = 0; offset < lines.length; offset += 1) {
    const lineNo = startLineNo + offset;
    const formatted = `${lineNo}: ${lines[offset] ?? ""}`;
    const encodedLen = Buffer.byteLength(`${formatted}\n`, "utf8");
    if (out.length > 0 && usedBytes + encodedLen > maxBytes) {
      return [out.join("\n"), lineNo];
    }
    if (out.length === 0 && encodedLen > maxBytes) {
      const [truncated] = truncateUtf8Safe(formatted, maxBytes);
      out.push(truncated);
      return [out.join("\n"), offset + 1 < lines.length ? lineNo + 1 : null];
    }
    out.push(formatted);
    usedBytes += encodedLen;
  }

  return [out.join("\n"), null];
}
