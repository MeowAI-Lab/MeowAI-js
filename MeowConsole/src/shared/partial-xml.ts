/**
 * O(N) Streaming Partial-XML Parser for Code/Quote-Heavy Structured Cards (Ch18 §18.2).
 *
 * When model output contains heavy code snippets or nested double quotes, JSON escaping breaks
 * frequently; XML tag boundaries isolate code cleanly without double-quote escaping.
 *
 * CRITICAL INVARIANTS (identical to `partial-json.ts`):
 * - `parsePartialXmlObject()` is STRICTLY for read-only live UI previews!
 * - `parseStrictExecutableXmlPayload()` MUST be used before any L1/L2 write tool or approval action
 *   and rejects truncated (`finishReason === "length"`), unclosed, or mismatched tags fail-closed!
 */

export interface PartialXmlResult {
  readonly fields: Record<string, string> | null;
  readonly rootTag: string | null;
  readonly complete: boolean;
  readonly unclosedTags: string[];
}

const VALID_TAG_NAME_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/;

function unescapeXmlEntities(text: string): string {
  return text
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, "&");
}

/**
 * O(N) single-pass streaming XML tag extractor:
 * - Supports a single root wrapper (e.g. `<card><title>...</title><code>...</code></card>`)
 *   OR top-level sibling field tags (`<sql>SELECT "a"</sql><notes>...</notes>`).
 * - Tolerates unclosed trailing tags and incomplete tag tails (`</co`) cleanly for live UI preview.
 * - Preserves CDATA `<![CDATA[...]]>` blocks verbatim without escaping issues.
 */
export function parsePartialXmlObject(raw: string): PartialXmlResult {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("<")) {
    return { fields: null, rootTag: null, complete: false, unclosedTags: [] };
  }

  const stack: string[] = [];
  const fields: Record<string, string> = {};
  let rootTag: string | null = null;
  let sawAnyTag = false;
  let malformed = false;
  let i = 0;

  while (i < trimmed.length) {
    // Handle CDATA sections verbatim
    if (trimmed.startsWith("<![CDATA[", i)) {
      const endCdata = trimmed.indexOf("]]>", i + 9);
      const chunk =
        endCdata === -1 ? trimmed.slice(i + 9) : trimmed.slice(i + 9, endCdata);
      const activeKey = stack[stack.length - 1];
      if (activeKey && (stack.length > 1 || activeKey !== rootTag)) {
        fields[activeKey] = (fields[activeKey] ?? "") + chunk;
      }
      if (endCdata === -1) {
        malformed = true;
        break;
      }
      i = endCdata + 3;
      continue;
    }

    if (trimmed[i] === "<") {
      const closeBracket = trimmed.indexOf(">", i + 1);
      if (closeBracket === -1) {
        // Partial tag at tail of streaming chunk (e.g. `<sql` or `</co`) -> stop cleanly for preview
        malformed = true;
        break;
      }
      const inside = trimmed.slice(i + 1, closeBracket).trim();
      i = closeBracket + 1;

      if (!inside || inside.startsWith("?") || inside.startsWith("!")) {
        continue;
      }

      if (inside.startsWith("/")) {
        const closeName = inside.slice(1).trim();
        if (!VALID_TAG_NAME_RE.test(closeName)) {
          malformed = true;
          continue;
        }
        const top = stack[stack.length - 1];
        if (top === closeName) {
          stack.pop();
        } else {
          malformed = true;
        }
        continue;
      }

      const selfClosing = inside.endsWith("/");
      const namePart = (selfClosing ? inside.slice(0, -1) : inside).trim().split(/\s+/, 1)[0] ?? "";
      if (!VALID_TAG_NAME_RE.test(namePart)) {
        malformed = true;
        continue;
      }
      sawAnyTag = true;

      if (selfClosing) {
        fields[namePart] = fields[namePart] ?? "";
        continue;
      }

      if (stack.length === 0 && rootTag === null) {
        // Decide if first tag acts as a container root or direct field once children appear
        rootTag = namePart;
      }
      stack.push(namePart);
      continue;
    }

    const nextLt = trimmed.indexOf("<", i);
    const textSlice = nextLt === -1 ? trimmed.slice(i) : trimmed.slice(i, nextLt);
    i = nextLt === -1 ? trimmed.length : nextLt;

    if (stack.length > 0) {
      const currentTag = stack[stack.length - 1]!;
      const decoded = unescapeXmlEntities(textSlice);
      if (stack.length >= 2) {
        fields[currentTag] = (fields[currentTag] ?? "") + decoded;
      } else if (decoded.trim().length > 0 || fields[currentTag] !== undefined) {
        // Direct leaf tag without wrapper (e.g. `<sql>SELECT 1</sql>`)
        fields[currentTag] = (fields[currentTag] ?? "") + decoded;
      }
    }
  }

  if (!sawAnyTag) {
    return { fields: null, rootTag: null, complete: false, unclosedTags: [] };
  }

  // If rootTag only wrapped child tags and holds pure whitespace, omit container key from leaf fields
  if (rootTag && Object.keys(fields).length > 1 && (fields[rootTag]?.trim() ?? "") === "") {
    delete fields[rootTag];
  }

  const trimmedFields: Record<string, string> = {};
  for (const [k, v] of Object.entries(fields)) {
    trimmedFields[k] = v.trim();
  }

  return {
    fields: trimmedFields,
    rootTag,
    complete: !malformed && stack.length === 0 && Object.keys(trimmedFields).length > 0,
    unclosedTags: [...stack],
  };
}

/**
 * Strict executable XML validator for L1/L2 tools & approval actions:
 * Fails closed on `finishReason === "length"`, unclosed tags, or tag mismatches!
 */
export function parseStrictExecutableXmlPayload(
  raw: string,
  finishReason?: string,
): { readonly ok: true; readonly fields: Record<string, string> } | { readonly ok: false; readonly errorCode: string } {
  if (finishReason === "length") {
    return { ok: false, errorCode: "XML_PAYLOAD_TRUNCATED_BY_LENGTH" };
  }
  const parsed = parsePartialXmlObject(raw);
  if (!parsed.fields) {
    return { ok: false, errorCode: "XML_PAYLOAD_INVALID" };
  }
  if (parsed.unclosedTags.length > 0 || !parsed.complete) {
    return { ok: false, errorCode: "XML_PAYLOAD_INCOMPLETE_OR_MISMATCHED" };
  }
  return { ok: true, fields: parsed.fields };
}
