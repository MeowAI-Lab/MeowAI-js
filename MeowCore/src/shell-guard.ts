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
const INTERACTIVE_TTY_COMMANDS = new Set([
  "vim",
  "vi",
  "nvim",
  "nano",
  "emacs",
  "pico",
  "less",
  "more",
  "most",
  "top",
  "htop",
  "btop",
  "man",
  "tmux",
  "screen",
  "watch",
  "ed",
  "ex",
]);
const REPL_INTERPRETERS = new Set([
  "python",
  "python3",
  "ipython",
  "node",
  "irb",
  "pry",
  "lua",
  "sqlite3",
  "psql",
  "mysql",
  "redis-cli",
]);
const NON_INTERACTIVE_REPL_FLAGS = new Set([
  "-c",
  "-m",
  "-e",
  "-f",
  "-p",
  "--eval",
  "--print",
  "--version",
  "-V",
  "--help",
  "-h",
]);
const READONLY_BYPASS_HINTS: Record<string, string> = {
  cat: "read_file",
  head: "read_file",
  tail: "read_file",
  ls: "ls_dir",
  dir: "ls_dir",
  find: "glob_files",
  grep: "grep_search",
  egrep: "grep_search",
  fgrep: "grep_search",
  rg: "grep_search",
};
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

const NETWORK_EXFIL_BINARIES = new Set([
  "curl",
  "wget",
  "nc",
  "ncat",
  "netcat",
  "ssh",
  "scp",
  "sftp",
  "dig",
  "nslookup",
  "host",
]);

function hasForbiddenShellSyntax(command: string): string | null {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < command.length; i += 1) {
    const ch = command[i]!;
    if (ch === "\\" && !inSingle) {
      i += 1;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (!inSingle) {
      const two = command.slice(i, i + 2);
      if (two === "$(" || ch === "`") return "SUBSHELL_SUBSTITUTION_FORBIDDEN";
      if (two === "$'") return "SHELL_ANSIC_QUOTE_FORBIDDEN";
      const next = command[i + 1];
      if (ch === "$" && next !== undefined && /[A-Za-z0-9_@{*#?!]/.test(next)) {
        return "SHELL_VARIABLE_EXPANSION_FORBIDDEN";
      }
    }
    if (!inSingle && !inDouble) {
      const two = command.slice(i, i + 2);
      if (two === "<(" || two === ">(") return "PROCESS_SUBSTITUTION_FORBIDDEN";
      if (ch === ">" || ch === "<") return "SHELL_REDIRECTION_FORBIDDEN";
      if (ch === "(" || ch === ")") return "SHELL_SUBSHELL_GROUP_FORBIDDEN";
      if (ch === "{" || ch === "}") return "SHELL_BRACE_EXPANSION_FORBIDDEN";
    }
  }
  return null;
}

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
      if (ch === ";" || ch === "|" || ch === "&" || ch === "\n") {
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

const DANGEROUS_ENV_VARS = new Set([
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
  "LD_AUDIT",
  "DYLD_INSERT_LIBRARIES",
  "DYLD_LIBRARY_PATH",
  "DYLD_FRAMEWORK_PATH",
  "PATH",
  "BASH_ENV",
  "ENV",
  "IFS",
  "GIT_EXTERNAL_DIFF",
  "GIT_SSH_COMMAND",
  "GIT_EXEC_PATH",
  "NODE_OPTIONS",
  "PYTHONPATH",
  "PYTHONSTARTUP",
  "PERL5OPT",
  "RUBYOPT",
]);

function unwrapTokens(tokens: readonly string[]): {
  tokens: string[];
  denyReason: string | null;
} {
  let idx = 0;
  while (idx < tokens.length) {
    const tok = tokens[idx]!;
    if (tok.includes("=") && !tok.startsWith("-")) {
      const eqIdx = tok.indexOf("=");
      const varName = tok.slice(0, eqIdx).trim().toUpperCase();
      if (
        DANGEROUS_ENV_VARS.has(varName) ||
        varName.startsWith("LD_") ||
        varName.startsWith("DYLD_") ||
        varName.startsWith("BASH_FUNC_")
      ) {
        return { tokens: [], denyReason: `DANGEROUS_ENV_OVERRIDE_FORBIDDEN:${varName}` };
      }
      idx += 1;
      continue;
    }
    const base = (tok.split("/").pop() ?? tok).toLowerCase();
    if (base === "env") {
      idx += 1;
      while (idx < tokens.length) {
        const opt = tokens[idx]!;
        if (opt === "--") {
          idx += 1;
          break;
        }
        if (opt === "-S" || opt.startsWith("-S") || opt.startsWith("--split-string")) {
          return { tokens: [], denyReason: "ENV_SPLIT_STRING_FORBIDDEN" };
        }
        if (opt === "-C" || opt.startsWith("-C") || opt.startsWith("--chdir")) {
          return { tokens: [], denyReason: "ENV_CHDIR_FORBIDDEN" };
        }
        if (opt === "-u" || opt === "--unset") {
          idx += 2;
          continue;
        }
        if (opt.startsWith("-")) {
          idx += 1;
          continue;
        }
        break;
      }
      continue;
    }
    if (WRAPPER_BINS.has(base)) {
      idx += 1;
      while (idx < tokens.length && tokens[idx]!.startsWith("-")) {
        const opt = tokens[idx]!;
        if (opt === "--") {
          idx += 1;
          break;
        }
        idx += 1;
      }
      continue;
    }
    if (base === "timeout") {
      idx += 1;
      while (idx < tokens.length && tokens[idx]!.startsWith("-")) {
        const opt = tokens[idx]!;
        idx += opt === "-s" || opt === "-k" || opt === "--signal" || opt === "--kill-after" ? 2 : 1;
      }
      if (idx < tokens.length) idx += 1; // duration arg
      continue;
    }
    break;
  }
  return { tokens: tokens.slice(idx), denyReason: null };
}

function checkDangerousWhitelistedFlags(exe: string, args: readonly string[]): string | null {
  if (exe === "find") {
    for (const a of args) {
      if (
        a === "-delete" ||
        a === "-exec" ||
        a === "-execdir" ||
        a === "-ok" ||
        a === "-okdir" ||
        a === "-fprint" ||
        a === "-fprint0" ||
        a === "-fprintf" ||
        a === "-fls"
      ) {
        return `DESTRUCTIVE_FIND_FLAG_FORBIDDEN:${a}`;
      }
    }
  }
  if (exe === "git") {
    for (let i = 0; i < args.length; i += 1) {
      const a = args[i]!;
      if (
        a === "-c" ||
        a.startsWith("-c") ||
        a === "--config-env" ||
        a.startsWith("--config-env=") ||
        a === "--output" ||
        a.startsWith("--output=") ||
        a === "--ext-diff" ||
        a === "--exec-path" ||
        a.startsWith("--exec-path=")
      ) {
        return `DANGEROUS_GIT_FLAG_FORBIDDEN:${a}`;
      }
    }
  }
  if (exe === "rg") {
    for (const a of args) {
      if (a === "--pre" || a.startsWith("--pre=")) {
        return "RG_PREPROCESSOR_EXEC";
      }
    }
  }
  if (exe === "sed") {
    for (const a of args) {
      if (a === "-i" || a.startsWith("-i") || a === "--in-place" || a.startsWith("--in-place=")) {
        return "SED_INPLACE_WRITE";
      }
    }
  }
  return null;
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
  private readonly blockInteractiveCommands: boolean;
  private readonly blockReadonlyToolBypass: boolean;

  public constructor(options: {
    allowedReadPrefixes?: readonly string[];
    denyNetworkTools?: boolean;
    blockInteractiveCommands?: boolean;
    blockReadonlyToolBypass?: boolean;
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
    this.blockInteractiveCommands = options.blockInteractiveCommands ?? true;
    this.blockReadonlyToolBypass = options.blockReadonlyToolBypass ?? false;
  }

  public static strictAci(options: { allowedReadPrefixes?: readonly string[] } = {}): CoreShellAstGuard {
    return new CoreShellAstGuard({
      allowedReadPrefixes: options.allowedReadPrefixes ?? [
        "pwd",
        "wc",
        "git status",
        "git diff",
        "git log",
        "pytest",
        "vitest",
      ],
      denyNetworkTools: true,
      blockInteractiveCommands: true,
      blockReadonlyToolBypass: true,
    });
  }

  private static isInteractiveReplInvocation(exe: string, args: readonly string[]): boolean {
    if (!REPL_INTERPRETERS.has(exe)) return false;
    if (args.length === 0) return true;
    if (
      args.some(
        (a) =>
          NON_INTERACTIVE_REPL_FLAGS.has(a) || a.startsWith("--eval=") || a.startsWith("--file="),
      )
    ) {
      return false;
    }
    const hasScriptArg = args.some((a) => !a.startsWith("-"));
    return !hasScriptArg;
  }

  public evaluate(command: string): ShellGuardResult {
    const raw = command.trim();
    if (!raw) return { decision: ShellDecision.DENY, reason: "EMPTY_SHELL_COMMAND", subcommands: [] };
    if (FORBIDDEN_SUBSHELL_RE.test(raw)) {
      return { decision: ShellDecision.DENY, reason: "SUBSHELL_SUBSTITUTION_FORBIDDEN", subcommands: [] };
    }
    const syntaxDeny = hasForbiddenShellSyntax(raw);
    if (syntaxDeny !== null) {
      return { decision: ShellDecision.DENY, reason: syntaxDeny, subcommands: [] };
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
      const { tokens: unwrapped, denyReason } = unwrapTokens(tokens);
      if (denyReason !== null) {
        return { decision: ShellDecision.DENY, reason: denyReason, subcommands };
      }
      if (unwrapped.length === 0) {
        return { decision: ShellDecision.DENY, reason: "EMPTY_UNWRAPPED_COMMAND", subcommands };
      }
      const normalized = unwrapped.join(" ");
      for (const [code, pat] of DEFAULT_DENY_PATTERNS) {
        if (pat.test(normalized)) {
          return { decision: ShellDecision.DENY, reason: code, subcommands };
        }
      }
      const exe = (unwrapped[0]!.split("/").pop() ?? unwrapped[0]!).toLowerCase();
      const exeArgs = unwrapped.slice(1);
      const dangerousFlag = checkDangerousWhitelistedFlags(exe, exeArgs);
      if (dangerousFlag !== null) {
        return { decision: ShellDecision.DENY, reason: dangerousFlag, subcommands };
      }
      if (
        this.blockInteractiveCommands &&
        (INTERACTIVE_TTY_COMMANDS.has(exe) || CoreShellAstGuard.isInteractiveReplInvocation(exe, exeArgs))
      ) {
        return {
          decision: ShellDecision.DENY,
          reason: `INTERACTIVE_COMMAND_FORBIDDEN:${exe}`,
          subcommands,
        };
      }
      if (this.blockReadonlyToolBypass && exe in READONLY_BYPASS_HINTS) {
        const suggested = READONLY_BYPASS_HINTS[exe]!;
        return {
          decision: ShellDecision.DENY,
          reason: `READONLY_TOOL_BYPASS_FORBIDDEN:${exe}:use_${suggested}`,
          subcommands,
        };
      }
      if (SHELL_INTERPRETERS.has(exe) && exeArgs.some((f) => f === "-c" || f === "-lc")) {
        return {
          decision: ShellDecision.DENY,
          reason: `NESTED_SHELL_EXEC_FORBIDDEN:${exe}`,
          subcommands,
        };
      }
      if (this.denyNetworkTools && NETWORK_EXFIL_BINARIES.has(exe)) {
        return {
          decision: ShellDecision.DENY,
          reason: `NETWORK_EXFIL_BINARY_FORBIDDEN:${exe}`,
          subcommands,
        };
      }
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
