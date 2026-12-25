/**
 * M4 Shared Foundation: Deterministic Shell Command Analyzer & Space-Bounded Prefix Guard.
 */

export enum ShellDecision {
  ALLOW = "ALLOW",
  DENY = "DENY",
  REQUIRE_APPROVAL = "REQUIRE_APPROVAL",
}

export interface ShellGuardResult {
  readonly decision: ShellDecision;
  readonly reason: string;
  readonly subcommands: readonly string[];
}

const WRAPPER_BINS = new Set(["env", "exec", "command", "nohup", "time", "nice"]);
const SHELL_INTERPRETERS = new Set(["sh", "bash", "zsh", "dash", "ksh", "fish"]);
const FORBIDDEN_SUBSHELL_RE = /\$\(|`|<\(|>\(/;
const DEFAULT_DENY_PATTERNS: ReadonlyArray<readonly [string, RegExp]> = [
  ["DESTRUCTIVE_RM_RF", /(?:^|\s)rm\s+-[a-zA-Z]*[rf][a-zA-Z]*\b/],
  ["DESTRUCTIVE_GIT_RESET_HARD", /\bgit\s+reset\s+--hard\b/],
  ["DESTRUCTIVE_GIT_CHECKOUT_DISCARD", /\bgit\s+checkout\s+--(?:\s|$)/],
  ["DESTRUCTIVE_GIT_CLEAN_FD", /\bgit\s+clean\s+-[a-zA-Z]*f/],
  ["PRIVILEGE_ESCALATION", /\b(?:sudo|su|doas|chmod\s+777)\b/],
  ["RG_PREPROCESSOR_EXEC", /\brg\b.*--pre(?:=|\s)/],
  ["SED_INPLACE_WRITE", /\bsed\b.*\s-i(?:\b|$)/],
];

export function splitCompoundShell(command: string): string[] {
  const parts: string[] = [];
  let buf = "";
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < command.length; i += 1) {
    const ch = command[i]!;
    if (escaped) {
      buf += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && !inSingle) {
      buf += ch;
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      buf += ch;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      buf += ch;
      continue;
    }
    if (!inSingle && !inDouble) {
      const two = command.slice(i, i + 2);
      if (two === "&&" || two === "||") {
        if (buf.trim()) parts.push(buf.trim());
        buf = "";
        i += 1;
        continue;
      }
      if (ch === ";" || ch === "|" || ch === "\n") {
        if (buf.trim()) parts.push(buf.trim());
        buf = "";
        continue;
      }
    }
    buf += ch;
  }
  if (buf.trim()) parts.push(buf.trim());
  return parts;
}

function tokenizeShell(seg: string): string[] | null {
  const tokens: string[] = [];
  let cur = "";
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  let hadToken = false;
  for (let i = 0; i < seg.length; i += 1) {
    const ch = seg[i]!;
    if (escaped) {
      cur += ch;
      escaped = false;
      hadToken = true;
      continue;
    }
    if (ch === "\\" && !inSingle) {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      hadToken = true;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      hadToken = true;
      continue;
    }
    if (!inSingle && !inDouble && /\s/.test(ch)) {
      if (hadToken) {
        tokens.push(cur);
        cur = "";
        hadToken = false;
      }
      continue;
    }
    cur += ch;
    hadToken = true;
  }
  if (inSingle || inDouble || escaped) return null;
  if (hadToken) tokens.push(cur);
  return tokens;
}

function unwrapTokens(tokens: readonly string[]): string[] {
  let idx = 0;
  while (idx < tokens.length) {
    const tok = tokens[idx]!;
    if (tok.includes("=") && !tok.startsWith("-")) {
      idx += 1;
      continue;
    }
    const base = tok.split("/").pop() ?? tok;
    if (WRAPPER_BINS.has(base)) {
      idx += 1;
      continue;
    }
    if (base === "timeout") {
      idx += 2;
      continue;
    }
    break;
  }
  return tokens.slice(idx);
}

export function matchesSpaceBoundedPrefix(command: string, allowedPrefix: string): boolean {
  const cmd = command.trim();
  const pref = allowedPrefix.trim();
  if (!pref) return false;
  return cmd === pref || cmd.startsWith(`${pref} `);
}

export class CoreShellAstGuard {
  private readonly allowed: readonly string[];
  private readonly denyNetworkTools: boolean;

  public constructor(options: {
    allowedReadPrefixes?: readonly string[];
    denyNetworkTools?: boolean;
  } = {}) {
    this.allowed = (
      options.allowedReadPrefixes ?? [
        "ls",
        "pwd",
        "cat",
        "head",
        "tail",
        "wc",
        "rg",
        "grep",
        "find",
        "git status",
        "git diff",
        "git log",
        "pytest",
        "vitest",
      ]
    )
      .map((p) => p.trim())
      .filter(Boolean);
    this.denyNetworkTools = options.denyNetworkTools ?? true;
  }

  public evaluate(command: string): ShellGuardResult {
    const raw = command.trim();
    if (!raw) return { decision: ShellDecision.DENY, reason: "EMPTY_SHELL_COMMAND", subcommands: [] };
    if (FORBIDDEN_SUBSHELL_RE.test(raw)) {
      return { decision: ShellDecision.DENY, reason: "SUBSHELL_SUBSTITUTION_FORBIDDEN", subcommands: [] };
    }
    const subcommands = splitCompoundShell(raw);
    if (subcommands.length === 0) {
      return { decision: ShellDecision.DENY, reason: "EMPTY_SUBCOMMANDS", subcommands: [] };
    }

    let needsApproval = false;
    for (const sub of subcommands) {
      for (const [code, pat] of DEFAULT_DENY_PATTERNS) {
        if (pat.test(sub)) {
          return { decision: ShellDecision.DENY, reason: code, subcommands };
        }
      }
      const tokens = tokenizeShell(sub);
      if (tokens === null) {
        return { decision: ShellDecision.DENY, reason: "UNBALANCED_SHELL_QUOTES", subcommands };
      }
      const unwrapped = unwrapTokens(tokens);
      if (unwrapped.length === 0) {
        return { decision: ShellDecision.DENY, reason: "EMPTY_UNWRAPPED_COMMAND", subcommands };
      }
      const exe = unwrapped[0]!.split("/").pop() ?? unwrapped[0]!;
      if (SHELL_INTERPRETERS.has(exe) && unwrapped.slice(1).some((f) => f === "-c" || f === "-lc")) {
        return {
          decision: ShellDecision.DENY,
          reason: `NESTED_SHELL_EXEC_FORBIDDEN:${exe}`,
          subcommands,
        };
      }
      if (this.denyNetworkTools && ["curl", "wget", "nc", "ncat", "ssh", "scp"].includes(exe)) {
        return {
          decision: ShellDecision.DENY,
          reason: `NETWORK_EXFIL_BINARY_FORBIDDEN:${exe}`,
          subcommands,
        };
      }
      const normalized = unwrapped.join(" ");
      if (!this.allowed.some((p) => matchesSpaceBoundedPrefix(normalized, p))) {
        needsApproval = true;
      }
    }

    if (needsApproval) {
      return {
        decision: ShellDecision.REQUIRE_APPROVAL,
        reason: "COMMAND_OUTSIDE_READONLY_ALLOWLIST",
        subcommands,
      };
    }
    return { decision: ShellDecision.ALLOW, reason: "ALLOWED_READONLY_PREFIX", subcommands };
  }
}
