/**
 * CLI Terminal Concurrency Tear-Free ConsoleBroker (Stage 5).
 *
 * Prevents background async agent output from tearing active user `stdin` input lines:
 * - Clears the active input line with `\r\x1b[K` before printing background log lines,
 *   then redraws `{prompt}{lineBuffer}` cleanly without corrupting partial user input.
 * - Wraps ANSI CSI escape sequences in readline ignore markers (`\x01...\x02`) via
 *   `wrapAnsiNonPrinting()` / `formatAnsiPrompt()` without using control-char regex literals.
 */

const ESC = String.fromCharCode(0x1b);
const RL_START = String.fromCharCode(0x01);
const RL_END = String.fromCharCode(0x02);
const CLEAR_LINE_SEQ = `\r${ESC}[K`;

export interface WritableTerminalStream {
  write(chunk: string): unknown;
}

export function wrapAnsiNonPrinting(ansiSeq: string): string {
  if (!ansiSeq) return "";
  if (ansiSeq.startsWith(RL_START) && ansiSeq.endsWith(RL_END)) {
    return ansiSeq;
  }
  return `${RL_START}${ansiSeq}${RL_END}`;
}

/**
 * Idempotently wraps every ANSI CSI escape sequence (`ESC [ ... <final>`) in `\x01...\x02`
 * using a charCode scanner (no control-char regexes) so readline cursor width never drifts.
 */
export function formatAnsiPrompt(prompt: string): string {
  let out = "";
  let i = 0;
  while (i < prompt.length) {
    if (prompt.charCodeAt(i) === 0x1b && i + 1 < prompt.length && prompt[i + 1] === "[") {
      const alreadyWrapped = i > 0 && prompt.charCodeAt(i - 1) === 0x01;
      let j = i + 2;
      while (j < prompt.length) {
        const code = prompt.charCodeAt(j);
        if (code >= 0x40 && code <= 0x7e) {
          j += 1;
          break;
        }
        j += 1;
      }
      const seq = prompt.slice(i, j);
      const hasClosingMarker = j < prompt.length && prompt.charCodeAt(j) === 0x02;
      if (alreadyWrapped && hasClosingMarker) {
        out += seq;
      } else {
        out += `${RL_START}${seq}${RL_END}`;
      }
      i = j;
      continue;
    }
    out += prompt[i]!;
    i += 1;
  }
  return out;
}

function stripReadlineMarkers(text: string): string {
  let out = "";
  for (let i = 0; i < text.length; i += 1) {
    const c = text.charCodeAt(i);
    if (c === 0x01 || c === 0x02) continue;
    out += text[i]!;
  }
  return out;
}

export class ConsoleBroker {
  private readonly stream: WritableTerminalStream;
  private readonly getLineBuffer: () => string;
  private activePrompt: string | null = null;
  private isPromptActive = false;

  constructor(options?: {
    readonly stream?: WritableTerminalStream;
    readonly getLineBuffer?: () => string;
  }) {
    this.stream = options?.stream ?? process.stdout;
    this.getLineBuffer = options?.getLineBuffer ?? (() => "");
  }

  setPromptActive(prompt: string, active = true): string {
    const safePrompt = formatAnsiPrompt(prompt);
    this.activePrompt = active ? safePrompt : null;
    this.isPromptActive = active;
    return safePrompt;
  }

  printBackground(message: string, end = "\n"): void {
    if (this.isPromptActive && this.activePrompt !== null) {
      const currentBuf = this.getLineBuffer();
      const visiblePrompt = stripReadlineMarkers(this.activePrompt);
      this.stream.write(`${CLEAR_LINE_SEQ}${message}${end}${visiblePrompt}${currentBuf}`);
    } else {
      this.stream.write(`${message}${end}`);
    }
  }

  writeStatus(statusText: string): void {
    this.stream.write(`${CLEAR_LINE_SEQ}${statusText}`);
  }
}
