/**
 * CJK-safe transcript truncation for partial barge-in.
 */

const CLAUSE_PUNCT = new Set([",", "，", "、", ";", "；", ":", "："]);
const SENTENCE_PUNCT = new Set([".", "。", "!", "！", "?", "？", "\n"]);
const COMBINING_MARK_RE = /^\p{M}$/u;

function isCjkChar(ch: string): boolean {
  const code = ch.codePointAt(0) ?? 0;
  return (
    (code >= 0x4e00 && code <= 0x9fff) ||
    (code >= 0x3400 && code <= 0x4dbf) ||
    (code >= 0x3040 && code <= 0x30ff) ||
    (code >= 0xac00 && code <= 0xd7af) ||
    (code >= 0x0e00 && code <= 0x0e7f)
  );
}

function charDurationWeightMs(ch: string): number {
  if (/^\s$/u.test(ch)) return 35.0;
  if (SENTENCE_PUNCT.has(ch)) return 260.0;
  if (CLAUSE_PUNCT.has(ch)) return 140.0;
  if (isCjkChar(ch)) return 200.0;
  if (COMBINING_MARK_RE.test(ch)) return 0.0;
  return 70.0;
}

function isAsciiAlnum(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122)
  );
}

export interface WordTimestamp {
  readonly text: string;
  readonly start_ms: number;
  readonly end_ms: number;
}

/**
 * Return `[heard_text, truncated_tail]` accurately across CJK, Thai, English, and mixed text.
 */
export function truncateTranscriptCjkSafe(
  fullText: string,
  options: {
    audioEndMs: number;
    totalAudioMs: number;
    wordTimestamps?: readonly WordTimestamp[] | null;
  },
): readonly [string, string] {
  if (!fullText) return ["", ""];
  if (options.audioEndMs <= 0.0) return ["", fullText];
  if (options.totalAudioMs > 0.0 && options.audioEndMs >= options.totalAudioMs) {
    return [fullText, ""];
  }

  if (options.wordTimestamps && options.wordTimestamps.length > 0) {
    const heardParts: string[] = [];
    const tailParts: string[] = [];
    for (const wt of options.wordTimestamps) {
      if (wt.start_ms < options.audioEndMs) {
        heardParts.push(wt.text);
      } else {
        tailParts.push(wt.text);
      }
    }
    return [heardParts.join("").trim(), tailParts.join("").trim()];
  }

  const chars = Array.from(fullText);
  const weights = chars.map(charDurationWeightMs);
  const totalWeight = weights.reduce((a, b) => a + b, 0);
  if (totalWeight <= 0.0) return [fullText, ""];

  const targetWeight =
    options.totalAudioMs > 0.0
      ? totalWeight * Math.max(0.0, Math.min(1.0, options.audioEndMs / options.totalAudioMs))
      : options.audioEndMs;

  let acc = 0.0;
  let splitIdx = 0;
  for (let idx = 0; idx < weights.length; idx += 1) {
    const w = weights[idx]!;
    if (acc + w > targetWeight && splitIdx > 0) {
      break;
    }
    acc += w;
    splitIdx = idx + 1;
    while (splitIdx < chars.length && COMBINING_MARK_RE.test(chars[splitIdx]!)) {
      splitIdx += 1;
    }
  }

  if (splitIdx > 0 && splitIdx < chars.length) {
    const prevCh = chars[splitIdx - 1]!;
    const nextCh = chars[splitIdx]!;
    if (isAsciiAlnum(prevCh) && isAsciiAlnum(nextCh)) {
      let wordStart = splitIdx;
      while (wordStart > 0 && isAsciiAlnum(chars[wordStart - 1]!)) {
        wordStart -= 1;
      }
      if (wordStart > 0) {
        splitIdx = wordStart;
      }
    }
  }

  return [chars.slice(0, splitIdx).join(""), chars.slice(splitIdx).join("")];
}
