/**
 * Enterprise Wiki Write Quality Guards (WeKnora Row/Degeneration/Bloat + OpenDeepWiki Mermaid + LLMWiki Sanitizer).
 */

import { MeowWikiError } from "../domain/errors.js";

const ZERO_WIDTH_CTRL_RE = /<\|(?:im_start|im_end|eot_id|endoftext|system)\|>/g;
const OUTER_FENCE_RE = /^\s*```(?:markdown|md|yaml)?\s*\n([\s\S]*?)\n```\s*$/i;
const MERMAID_BLOCK_RE = /```mermaid\s*\n([\s\S]*?)```/g;
const UNQUOTED_NODE_RE = /(\b[A-Za-z0-9_]+)\[([^\]"\n]*[():][^\]"\n]*)\]/g;

export class WikiWriteDroppedTableRowsError extends MeowWikiError {
  public override readonly code = "WIKI_DROPPED_TABLE_ROWS";
  public readonly dropped_keys: string[];
  public readonly loss_ratio: number;

  public constructor(droppedKeys: string[], lossRatio: number) {
    super(
      `Wiki write refused: dropped ${droppedKeys.length} table rows (${(lossRatio * 100).toFixed(1)}%): ${JSON.stringify(droppedKeys.slice(0, 5))}`,
    );
    this.dropped_keys = droppedKeys;
    this.loss_ratio = lossRatio;
  }
}

export class WikiRewriteQualityError extends MeowWikiError {
  public override readonly code = "WIKI_REWRITE_QUALITY_FAIL";

  public constructor(reason: string) {
    super(`Wiki write refused by quality guard: ${reason}`);
  }
}

function normalizeRowKey(cell: string): string {
  return cell
    .trim()
    .replaceAll("\u3000", " ")
    .replace(/[*_`~]/g, "")
    .replace(/\s+/g, " ")
    .trim()
    .toLowerCase();
}

export function extractMarkdownTableRowKeys(markdown: string): string[] {
  const keys: string[] = [];
  const lines = markdown.split(/\r?\n/);
  let inFence = false;
  let i = 0;
  while (i < lines.length) {
    const stripped = lines[i]!.trim();
    if (stripped.startsWith("```")) {
      inFence = !inFence;
      i += 1;
      continue;
    }
    if (
      !inFence &&
      stripped.startsWith("|") &&
      stripped.endsWith("|") &&
      i + 1 < lines.length
    ) {
      const sep = lines[i + 1]!.trim();
      if (sep.startsWith("|") && /^[|\s:-]+$/.test(sep)) {
        let j = i + 2;
        while (j < lines.length) {
          const row = lines[j]!.trim();
          if (!(row.startsWith("|") && row.endsWith("|"))) {
            break;
          }
          const cells = row
            .replace(/^\||\|$/g, "")
            .split("|")
            .map((c) => c.trim());
          if (cells.length > 0) {
            const nk = normalizeRowKey(cells[0]!);
            if (nk) keys.push(nk);
          }
          j += 1;
        }
        i = j;
        continue;
      }
    }
    i += 1;
  }
  return keys;
}

export function verifyTableRowPreservation(options: {
  existingMarkdown: string;
  candidateMarkdown: string;
  maxLossRatio?: number;
}): [boolean, string[], number] {
  const maxLossRatio = options.maxLossRatio ?? 0.0;
  const oldKeys = extractMarkdownTableRowKeys(options.existingMarkdown);
  if (oldKeys.length === 0) {
    return [true, [], 0.0];
  }
  const newKeySet = new Set(extractMarkdownTableRowKeys(options.candidateMarkdown));
  const dropped = oldKeys.filter((k) => !newKeySet.has(k));
  const lossRatio = dropped.length / oldKeys.length;
  if (lossRatio > maxLossRatio) {
    throw new WikiWriteDroppedTableRowsError(dropped, lossRatio);
  }
  return [true, dropped, lossRatio];
}

export function verifyRewriteQuality(options: {
  candidateText: string;
  sourceInputChars: number;
  maxBloatChars?: number;
  maxBloatMultiplier?: number;
}): void {
  const maxBloatChars = options.maxBloatChars ?? 16_000;
  const maxBloatMultiplier = options.maxBloatMultiplier ?? 4.0;
  const text = options.candidateText;

  if (!text.trim()) {
    throw new WikiRewriteQualityError("empty_output");
  }

  if (
    options.sourceInputChars > 0 &&
    text.length > maxBloatChars &&
    text.length > options.sourceInputChars * maxBloatMultiplier
  ) {
    throw new WikiRewriteQualityError(
      `abnormal_bloat: output=${text.length} chars > ${maxBloatMultiplier}x input=${options.sourceInputChars}`,
    );
  }

  for (const line of text.split(/\r?\n/)) {
    if (line.length >= 512) {
      const block = line.slice(0, 64);
      let occurrences = 0;
      let pos = 0;
      while ((pos = line.indexOf(block, pos)) !== -1) {
        occurrences += 1;
        pos += block.length;
      }
      if (occurrences * 64 > line.length * 0.5) {
        throw new WikiRewriteQualityError(`repeating_64char_block: repeated ${occurrences}x`);
      }
    }
  }

  const nonEmpty = text
    .split(/\r?\n/)
    .map((ln) => ln.trim())
    .filter((ln) => ln.length >= 12);
  if (text.length >= 200 && nonEmpty.length >= 8) {
    const uniqueRatio = new Set(nonEmpty).size / nonEmpty.length;
    if (uniqueRatio < 0.5) {
      throw new WikiRewriteQualityError(`looping_lines: unique_ratio=${uniqueRatio.toFixed(2)}`);
    }
  }
}

export function trimWikiContinuationOverlap(
  prefix: string,
  continuation: string,
  options: { window?: number } = {},
): string {
  const window = options.window ?? 40;
  if (!prefix || !continuation) {
    return prefix + continuation;
  }
  const maxK = Math.min(window, prefix.length, continuation.length);
  for (let k = maxK; k >= 8; k -= 1) {
    if (prefix.endsWith(continuation.slice(0, k))) {
      return prefix + continuation.slice(k);
    }
  }
  return prefix + continuation;
}

export function normalizeMermaidSyntax(markdown: string): string {
  return markdown.replace(MERMAID_BLOCK_RE, (_full, body: string) => {
    const fixedBody = body.replace(
      UNQUOTED_NODE_RE,
      (_m, nodeId: string, label: string) => `${nodeId}["${label}"]`,
    );
    return `\`\`\`mermaid\n${fixedBody}\`\`\``;
  });
}

export interface SanitizedPageResult {
  readonly content: string;
  readonly stripped_wrapper_fence: boolean;
  readonly neutralized_control_tokens: number;
}

export function sanitizeCompiledWikiPage(rawMarkdown: string): SanitizedPageResult {
  let working = rawMarkdown.trim();
  let strippedFence = false;
  const m = OUTER_FENCE_RE.exec(working);
  if (m) {
    working = (m[1] ?? "").trim();
    strippedFence = true;
  }
  if (working.startsWith("frontmatter:\n")) {
    working = `---\n${working.slice("frontmatter:\n".length)}`;
  }
  let ctrlCount = 0;
  working = working.replace(ZERO_WIDTH_CTRL_RE, (tok) => {
    ctrlCount += 1;
    return `${tok.slice(0, 2)}\u200b${tok.slice(2)}`;
  });
  working = normalizeMermaidSyntax(working);
  return Object.freeze({
    content: working,
    stripped_wrapper_fence: strippedFence,
    neutralized_control_tokens: ctrlCount,
  });
}
