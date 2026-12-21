/**
 * UTF-8 safe line truncation helper (binary-search exact byte ceiling, zero multi-byte CJK splitting).
 */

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
      let lo = 0;
      let hi = formatted.length;
      while (lo < hi) {
        const mid = Math.floor((lo + hi + 1) / 2);
        if (Buffer.byteLength(formatted.slice(0, mid), "utf8") <= maxBytes) {
          lo = mid;
        } else {
          hi = mid - 1;
        }
      }
      while (lo > 0) {
        const code = formatted.charCodeAt(lo - 1);
        if (code >= 0xd800 && code <= 0xdbff) {
          lo -= 1;
        } else {
          break;
        }
      }
      out.push(formatted.slice(0, lo));
      return [out.join("\n"), offset + 1 < lines.length ? lineNo + 1 : null];
    }
    out.push(formatted);
    usedBytes += encodedLen;
  }

  return [out.join("\n"), null];
}
