/**
 * Slot 4: OPA (Local + HTTP/Shadow), Shell AST, 0-1000 Trust Ladder, JCS+Ed25519 Receipts & Kill Switch.
 */

import fs from "node:fs";
import path from "node:path";

import {
  ActionRiskLevel,
  type BlindToolApprovalClassifier,
  CoreShellAstGuard,
  PrincipalSpoofingError,
  ShellDecision,
  StandardKillSwitchController,
  StandardKillSwitchLevel,
  assertNoPrincipalSpoofing,
  classifyActionRisk,
  createBlindApprovalRequest,
  fnmatch,
  intersectOnBehalfOfScopes,
  resolveWithExistingRealpath,
} from "@meowai/core";
import YAML from "yaml";

import {
  ApprovalRequiredError,
  PolicyDeniedError,
} from "../../domain/errors.js";
import { PermissionTier, type Principal, createToolCall } from "../../domain/models.js";
import { sha256Hex } from "../../domain/ports.js";
import { BaseCapability } from "../bus.js";
import {
  type ModelRequest,
  type RunContext,
  type ToolExecutionRequest,
  createToolExecutionRequest,
} from "../context.js";
import {
  ApprovalPlugin,
  DualAuthorityReceiptVerifier,
  PinnedKeyRegistry,
  SignedReceipt,
  generateEd25519KeyPair,
  signReceipt,
} from "./approval-receipts.js";
import { SecretScrubber } from "./security-guardrails.js";

export {
  ApprovalPlugin,
  DualAuthorityReceiptVerifier,
  PinnedKeyRegistry,
  SignedReceipt,
  generateEd25519KeyPair,
  signReceipt,
};

export enum KillSwitchLevel {
  NORMAL = "normal",
  TOOL_SHEDDING = "tool_shedding",
  HUMAN_FALLBACK = "human_fallback",
  GLOBAL_KILL = "global_kill",
}

export class RuntimeControlPlane {
  public readonly controller = new StandardKillSwitchController();
  public level: KillSwitchLevel = KillSwitchLevel.NORMAL;
  public readonly shed_tools = new Set<string>();
  public reason = "";

  public setLevel(level: KillSwitchLevel, options: { reason?: string } = {}): void {
    this.level = level;
    this.reason = options.reason ?? "";
    const stdLevel =
      level === KillSwitchLevel.HUMAN_FALLBACK
        ? StandardKillSwitchLevel.DEGRADED_READ_ONLY
        : (level as unknown as StandardKillSwitchLevel);
    this.controller.update({ level: stdLevel, reason: this.reason });
  }

  public applyStandard(params: {
    level?: string | StandardKillSwitchLevel | null;
    active?: boolean | null;
    reason?: string;
    updatedBy?: string;
  }): KillSwitchLevel {
    const st = this.controller.update(params);
    const mapped =
      st.level === StandardKillSwitchLevel.DEGRADED_READ_ONLY
        ? KillSwitchLevel.HUMAN_FALLBACK
        : (st.level as unknown as KillSwitchLevel);
    this.level = mapped;
    this.reason = st.reason;
    return mapped;
  }

  public shedTool(toolName: string): void {
    this.shed_tools.add(toolName);
  }

  public restoreAll(): void {
    this.level = KillSwitchLevel.NORMAL;
    this.shed_tools.clear();
    this.reason = "";
  }

  public assertModelAllowed(): void {
    if (this.level === KillSwitchLevel.GLOBAL_KILL) {
      throw new PolicyDeniedError(
        `Global Kill Switch active: ${this.reason || "emergency halt"}`,
        { ruleId: "GLOBAL_KILL_SWITCH" },
      );
    }
    if (this.level === KillSwitchLevel.HUMAN_FALLBACK) {
      throw new PolicyDeniedError(
        `Human fallback mode active: ${this.reason || "routed to human operator"}`,
        { ruleId: "HUMAN_FALLBACK_ACTIVE" },
      );
    }
  }

  public assertToolAllowed(toolName: string, tier: PermissionTier): void {
    this.assertModelAllowed();
    if (this.shed_tools.has(toolName)) {
      throw new PolicyDeniedError(
        `Tool '${toolName}' is currently shed by RuntimeControlPlane`,
        { ruleId: "TOOL_SHED" },
      );
    }
    if (this.level === KillSwitchLevel.TOOL_SHEDDING && tier !== PermissionTier.L0_READ) {
      throw new PolicyDeniedError(
        `Tool Capability Shedding active: write tool '${toolName}' (${tier}) disabled; L0 reads remain available.`,
        { ruleId: "TOOL_CAPABILITY_SHEDDING" },
      );
    }
  }
}

export enum TrustBand {
  TRUSTED = "trusted",
  STANDARD = "standard",
  PROBATION = "probation",
  RESTRICTED = "restricted",
  SUSPENDED = "suspended",
}

const MAX_TRUST_SCORES = 10_000;

export class TrustLadder {
  private readonly scores: Map<string, number>;

  public constructor(initialScores?: Record<string, number> | null) {
    this.scores = new Map(Object.entries(initialScores ?? {}));
  }

  private setBoundedScore(key: string, value: number): void {
    if (!this.scores.has(key) && this.scores.size >= MAX_TRUST_SCORES) {
      const oldest = this.scores.keys().next().value;
      if (oldest !== undefined) {
        this.scores.delete(oldest);
      }
    }
    this.scores.set(key, value);
  }

  private static principalKey(principal: Principal): string {
    return `${principal.tenant_id}:${principal.user_id}`;
  }

  public scoreOf(principal: Principal): number {
    const scoped = this.scores.get(TrustLadder.principalKey(principal));
    if (scoped !== undefined) return scoped;
    const legacy = this.scores.get(principal.user_id);
    if (legacy !== undefined) return legacy;
    return principal.trust_score;
  }

  public bandOf(principal: Principal): TrustBand {
    const score = this.scoreOf(principal);
    if (score >= 900) return TrustBand.TRUSTED;
    if (score >= 700) return TrustBand.STANDARD;
    if (score >= 500) return TrustBand.PROBATION;
    if (score >= 300) return TrustBand.RESTRICTED;
    return TrustBand.SUSPENDED;
  }

  public penalize(principal: Principal, delta = 100): number {
    const nextScore = Math.max(0, this.scoreOf(principal) - Math.abs(delta));
    this.setBoundedScore(TrustLadder.principalKey(principal), nextScore);
    return nextScore;
  }

  public reward(principal: Principal, delta = 20): number {
    const nextScore = Math.min(1000, this.scoreOf(principal) + Math.abs(delta));
    this.setBoundedScore(TrustLadder.principalKey(principal), nextScore);
    return nextScore;
  }

  public assertPermitted(principal: Principal, tier: PermissionTier): void {
    const band = this.bandOf(principal);
    if (band === TrustBand.SUSPENDED) {
      throw new PolicyDeniedError(
        `Principal '${principal.user_id}' trust score < 300 (SUSPENDED)`,
        { ruleId: "TRUST_SUSPENDED" },
      );
    }
    if (band === TrustBand.RESTRICTED && tier !== PermissionTier.L0_READ) {
      throw new PolicyDeniedError(
        `Principal '${principal.user_id}' is RESTRICTED (score=${this.scoreOf(principal)}); write tools blocked.`,
        { ruleId: "TRUST_RESTRICTED" },
      );
    }
  }
}

export enum PolicyAction {
  ALLOW = "allow",
  ASK = "ask",
  DENY = "deny",
  MODIFY_INPUT = "modify_input",
}

export interface PolicyDecision {
  readonly action: PolicyAction;
  readonly rule_id: string;
  readonly reason: string;
  readonly bypass_immune: boolean;
  readonly modified_arguments?: Record<string, unknown> | null;
}

export function createPolicyDecision(input: {
  action: PolicyAction;
  rule_id: string;
  reason: string;
  bypass_immune?: boolean;
  modified_arguments?: Record<string, unknown> | null;
}): PolicyDecision {
  return Object.freeze({
    action: input.action,
    rule_id: input.rule_id,
    reason: input.reason,
    bypass_immune: input.bypass_immune ?? false,
    modified_arguments: input.modified_arguments ?? null,
  });
}

function scrubForOpa(value: unknown, scrubber: SecretScrubber): unknown {
  if (typeof value === "string") return scrubber.scrub(value);
  if (Array.isArray(value)) return value.map((item) => scrubForOpa(item, scrubber));
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = scrubForOpa(v, scrubber);
    }
    return out;
  }
  return value;
}

const PROTECTED_GLOBS: readonly string[] = [
  ".env",
  ".env.*",
  "*.pem",
  "id_rsa*",
  ".git",
  ".git/*",
  "**/.git/**",
];

const FORBIDDEN_VERBS = new Set([
  "sudo",
  "mkfs",
  "dd",
  "shutdown",
  "reboot",
  "chmod",
  "dig",
  "nslookup",
  "host",
  "sh",
  "bash",
  "zsh",
  "dash",
  "curl",
  "wget",
  "nc",
  "ssh",
]);
const DESTRUCTIVE_VERBS = new Set(["rm", "del", "rmdir", "sed"]);
const READONLY_VERBS = new Set([
  "ls",
  "cat",
  "head",
  "tail",
  "wc",
  "pwd",
  "echo",
  "rg",
  "grep",
]);

const FILE_READING_VERBS = new Set(["ls", "cat", "head", "tail", "wc", "rg", "grep"]);

interface VerbFlagSpec {
  readonly shortBool: ReadonlySet<string>;
  readonly shortValue: ReadonlySet<string>;
  readonly shortPathValue?: ReadonlySet<string>;
  readonly shortNumericValue?: ReadonlySet<string>;
  readonly longBool: ReadonlySet<string>;
  readonly longValue: ReadonlySet<string>;
  readonly longPathValue?: ReadonlySet<string>;
  readonly longNumericValue?: ReadonlySet<string>;
  readonly firstPositionalIsPattern?: boolean;
}

const VERB_FLAG_SPECS: Readonly<Record<string, VerbFlagSpec>> = {
  cat: {
    shortBool: new Set(["n", "b", "E", "T", "s", "v", "e", "t", "A", "u"]),
    shortValue: new Set(),
    longBool: new Set([
      "--number",
      "--number-nonblank",
      "--show-ends",
      "--show-tabs",
      "--squeeze-blank",
      "--show-nonprinting",
      "--show-all",
    ]),
    longValue: new Set(),
  },
  ls: {
    shortBool: new Set([
      "a",
      "A",
      "l",
      "1",
      "h",
      "r",
      "t",
      "S",
      "R",
      "d",
      "F",
      "p",
      "c",
      "u",
      "n",
      "i",
      "s",
      "k",
      "m",
      "x",
      "C",
      "G",
    ]),
    shortValue: new Set(),
    longBool: new Set([
      "--all",
      "--almost-all",
      "--human-readable",
      "--reverse",
      "--recursive",
      "--directory",
      "--classify",
      "--no-group",
    ]),
    longValue: new Set(["--sort", "--time", "--color"]),
  },
  wc: {
    shortBool: new Set(["l", "w", "c", "m", "L"]),
    shortValue: new Set(),
    longBool: new Set(["--lines", "--words", "--bytes", "--chars", "--max-line-length"]),
    longValue: new Set(),
  },
  head: {
    shortBool: new Set(["q", "v", "z"]),
    shortValue: new Set(["n", "c"]),
    shortNumericValue: new Set(["n", "c"]),
    longBool: new Set(["--quiet", "--silent", "--verbose", "--zero-terminated"]),
    longValue: new Set(["--lines", "--bytes"]),
    longNumericValue: new Set(["--lines", "--bytes"]),
  },
  tail: {
    shortBool: new Set(["q", "v", "z"]),
    shortValue: new Set(["n", "c"]),
    shortNumericValue: new Set(["n", "c"]),
    longBool: new Set(["--quiet", "--silent", "--verbose", "--zero-terminated"]),
    longValue: new Set(["--lines", "--bytes"]),
    longNumericValue: new Set(["--lines", "--bytes"]),
  },
  grep: {
    shortBool: new Set([
      "i",
      "v",
      "n",
      "c",
      "l",
      "L",
      "H",
      "h",
      "o",
      "q",
      "s",
      "w",
      "x",
      "F",
      "E",
      "P",
      "r",
      "R",
      "a",
      "I",
      "Z",
      "z",
      "b",
    ]),
    shortValue: new Set(["e", "m", "A", "B", "C", "f"]),
    shortPathValue: new Set(["f"]),
    shortNumericValue: new Set(["m", "A", "B", "C"]),
    longBool: new Set([
      "--ignore-case",
      "--invert-match",
      "--line-number",
      "--count",
      "--files-with-matches",
      "--files-without-match",
      "--with-filename",
      "--no-filename",
      "--only-matching",
      "--quiet",
      "--silent",
      "--word-regexp",
      "--line-regexp",
      "--fixed-strings",
      "--extended-regexp",
      "--recursive",
      "--no-messages",
    ]),
    longValue: new Set([
      "--regexp",
      "--max-count",
      "--after-context",
      "--before-context",
      "--context",
      "--include",
      "--exclude",
      "--exclude-dir",
      "--color",
      "--file",
    ]),
    longPathValue: new Set(["--file"]),
    longNumericValue: new Set(["--max-count", "--after-context", "--before-context", "--context"]),
    firstPositionalIsPattern: true,
  },
  rg: {
    shortBool: new Set([
      "i",
      "s",
      "S",
      "v",
      "n",
      "N",
      "c",
      "l",
      "H",
      "I",
      "o",
      "q",
      "w",
      "F",
      "P",
      "u",
      "a",
      "L",
      "z",
      "0",
    ]),
    shortValue: new Set(["e", "m", "A", "B", "C", "g", "t", "T", "d", "j", "f"]),
    shortPathValue: new Set(["f"]),
    shortNumericValue: new Set(["m", "A", "B", "C", "d", "j"]),
    longBool: new Set([
      "--ignore-case",
      "--case-sensitive",
      "--smart-case",
      "--invert-match",
      "--line-number",
      "--no-line-number",
      "--count",
      "--files-with-matches",
      "--files",
      "--with-filename",
      "--no-filename",
      "--only-matching",
      "--quiet",
      "--word-regexp",
      "--fixed-strings",
      "--hidden",
      "--no-ignore",
      "--json",
      "--vimgrep",
      "--heading",
      "--no-heading",
    ]),
    longValue: new Set([
      "--regexp",
      "--max-count",
      "--after-context",
      "--before-context",
      "--context",
      "--glob",
      "--iglob",
      "--type",
      "--type-not",
      "--max-depth",
      "--color",
      "--sort",
      "--file",
      "--ignore-file",
    ]),
    longPathValue: new Set(["--file", "--ignore-file"]),
    longNumericValue: new Set([
      "--max-count",
      "--after-context",
      "--before-context",
      "--context",
      "--max-depth",
    ]),
    firstPositionalIsPattern: true,
  },
};

const RG_DANGEROUS_LONG_FLAGS = new Set(["--pre", "--pre-glob", "--hostname-bin"]);
const FIND_DANGEROUS_FLAGS = new Set([
  "-exec",
  "-execdir",
  "-ok",
  "-okdir",
  "-delete",
  "-fls",
  "-fprint",
  "-fprint0",
  "-fprintf",
]);
const NUMERIC_FLAG_VAL_RE = /^[+-]?\d+[bkmKMGTPEZY]?$/;

const DANGEROUS_ENV_EXACT = new Set([
  "NODE_OPTIONS",
  "NODE_PATH",
  "PYTHONPATH",
  "PYTHONSTARTUP",
  "PERL5OPT",
  "RUBYOPT",
  "BASH_ENV",
  "ENV",
  "IFS",
  "PROMPT_COMMAND",
  "PATH",
  "CDPATH",
  "SHELLOPTS",
  "PS4",
  "ZDOTDIR",
  "GIT_SSH_COMMAND",
  "GIT_EXEC_PATH",
  "GIT_TEMPLATE_DIR",
]);

function isDangerousEnvVarName(name: string): boolean {
  const upper = name.toUpperCase();
  return upper.startsWith("LD_") || upper.startsWith("DYLD_") || DANGEROUS_ENV_EXACT.has(upper);
}

export { fnmatch };

export function assertPathContained(root: string, candidate: string): string {
  const rootResolved = resolveWithExistingRealpath(root);
  const combined = path.isAbsolute(candidate) ? candidate : path.join(rootResolved, candidate);
  const resolved = resolveWithExistingRealpath(combined);
  const rel = path.relative(rootResolved, resolved);
  if (rel === ".." || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
    throw new PolicyDeniedError(
      `Path traversal blocked: '${candidate}' escapes workspace root`,
      { ruleId: "PATH_ESCAPE_DENY" },
    );
  }
  return resolved;
}

export function isProtectedPath(
  pathText: string,
  extraGlobs: readonly string[] = [],
): boolean {
  const normalized = pathText
    .trim()
    .replace(/^["']+|["']+$/g, "")
    .replace(/\\/g, "/");
  const lowerNorm = normalized.toLowerCase();
  const lowerBase = path.posix.basename(lowerNorm);
  if (`/${lowerNorm}/`.includes("/.git/")) {
    return true;
  }
  for (const glob of [...PROTECTED_GLOBS, ...extraGlobs]) {
    const lowerGlob = glob.toLowerCase();
    if (fnmatch(lowerNorm, lowerGlob) || fnmatch(lowerBase, lowerGlob)) {
      return true;
    }
  }
  return false;
}

function shlexSplit(segment: string): string[] {
  const tokens: string[] = [];
  let current = "";
  let hasToken = false;
  let inSingle = false;
  let inAnsiC = false;
  let inDouble = false;

  for (let i = 0; i < segment.length; i += 1) {
    const ch = segment[i]!;
    if (inAnsiC) {
      if (ch === "\\" && i + 1 < segment.length) {
        current += segment[i + 1]!;
        i += 1;
      } else if (ch === "'") {
        inAnsiC = false;
      } else {
        current += ch;
      }
      continue;
    }
    if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      } else {
        current += ch;
      }
      continue;
    }
    if (inDouble) {
      if (ch === '"') {
        inDouble = false;
      } else if (ch === "\\" && i + 1 < segment.length) {
        const nxt = segment[i + 1]!;
        if (nxt === "\n") {
          i += 1;
        } else if (nxt === "\r" && segment[i + 2] === "\n") {
          i += 2;
        } else if (nxt === '"' || nxt === "\\" || nxt === "$" || nxt === "`") {
          current += nxt;
          i += 1;
        } else {
          current += ch;
        }
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === "#" && !hasToken) {
      // POSIX shell comment: skip to newline or end of segment
      while (i < segment.length && segment[i] !== "\n") {
        i += 1;
      }
      continue;
    }
    if (ch === "$" && segment[i + 1] === "'") {
      inAnsiC = true;
      hasToken = true;
      i += 1;
    } else if (ch === "'") {
      inSingle = true;
      hasToken = true;
    } else if (ch === '"') {
      inDouble = true;
      hasToken = true;
    } else if (ch === "\\") {
      if (i + 1 >= segment.length) {
        throw new Error("Trailing escape in shell command");
      }
      if (segment[i + 1] === "\n") {
        // Line continuation: delete \<newline>
        i += 1;
        continue;
      }
      if (segment[i + 1] === "\r" && segment[i + 2] === "\n") {
        i += 2;
        continue;
      }
      current += segment[i + 1]!;
      hasToken = true;
      i += 1;
    } else if (/\s/.test(ch)) {
      if (hasToken) {
        tokens.push(current);
        current = "";
        hasToken = false;
      }
    } else {
      current += ch;
      hasToken = true;
    }
  }

  if (inSingle || inAnsiC || inDouble) {
    throw new Error("Unclosed quote in shell command");
  }
  if (hasToken) {
    tokens.push(current);
  }
  return tokens;
}

function detectUnquotedShellDanger(command: string): {
  subshell: boolean;
  processSubstitution: boolean;
  redirect: boolean;
  subshellParens: boolean;
  variableExpansion: boolean;
  globMeta: boolean;
  braceExpansion: boolean;
  ansiCQuote: boolean;
} {
  let inSingle = false;
  let inAnsiC = false;
  let inDouble = false;
  let subshell = false;
  let processSubstitution = false;
  let redirect = false;
  let subshellParens = false;
  let variableExpansion = false;
  let globMeta = false;
  let braceExpansion = false;
  let ansiCQuote = false;

  for (let i = 0; i < command.length; i += 1) {
    const ch = command[i]!;
    if (inAnsiC) {
      if (ch === "\\" && i + 1 < command.length) {
        i += 1;
        continue;
      }
      if (ch === "'") inAnsiC = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === "\\" && i + 1 < command.length) {
        i += 1;
        continue;
      }
      if (ch === '"') {
        inDouble = false;
        continue;
      }
      if (ch === "`" || (ch === "$" && command[i + 1] === "(")) {
        subshell = true;
      } else if (
        ch === "$" &&
        i + 1 < command.length &&
        /[A-Za-z_{?*@#0-9!-]/.test(command[i + 1]!)
      ) {
        variableExpansion = true;
      }
      continue;
    }
    if (ch === "\\" && i + 1 < command.length) {
      i += 1;
      continue;
    }
    if (ch === "$" && command[i + 1] === "'") {
      ansiCQuote = true;
      inAnsiC = true;
      i += 1;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      continue;
    }
    if (ch === "`" || (ch === "$" && command[i + 1] === "(")) {
      subshell = true;
      continue;
    }
    if ((ch === "<" || ch === ">") && command[i + 1] === "(") {
      processSubstitution = true;
      continue;
    }
    if (ch === ">" || ch === "<") {
      redirect = true;
      continue;
    }
    if (ch === "(" || ch === ")") {
      subshellParens = true;
      continue;
    }
    if (ch === "$" && i + 1 < command.length && /[A-Za-z_{?*@#0-9!-]/.test(command[i + 1]!)) {
      variableExpansion = true;
      continue;
    }
    if (ch === "*" || ch === "?" || ch === "[") {
      globMeta = true;
    }
    if (ch === "{" || ch === "}") {
      braceExpansion = true;
    }
  }
  return {
    subshell,
    processSubstitution,
    redirect,
    subshellParens,
    variableExpansion,
    globMeta,
    braceExpansion,
    ansiCQuote,
  };
}

export class ShellAstGuard {
  public readonly allowed_prefixes: readonly string[];
  public readonly workspace_root: string | null;
  public readonly extra_protected_globs: readonly string[];
  public readonly block_interactive_commands: boolean;
  public readonly block_readonly_tool_bypass: boolean;
  public readonly deny_network_tools: boolean;

  public constructor(
    options: {
      allowedPrefixes?: readonly string[];
      workspaceRoot?: string | null;
      extraProtectedGlobs?: readonly string[];
      blockInteractiveCommands?: boolean;
      blockReadonlyToolBypass?: boolean;
      denyNetworkTools?: boolean;
    } = {},
  ) {
    this.allowed_prefixes = Object.freeze([...(options.allowedPrefixes ?? [])]);
    this.workspace_root = options.workspaceRoot ?? null;
    this.extra_protected_globs = Object.freeze([...(options.extraProtectedGlobs ?? [])]);
    this.block_interactive_commands = options.blockInteractiveCommands ?? true;
    this.block_readonly_tool_bypass = options.blockReadonlyToolBypass ?? false;
    this.deny_network_tools = options.denyNetworkTools ?? true;
  }

  public static strictAci(options: { workspaceRoot?: string | null } = {}): ShellAstGuard {
    return new ShellAstGuard({
      workspaceRoot: options.workspaceRoot ?? null,
      blockInteractiveCommands: true,
      blockReadonlyToolBypass: true,
    });
  }

  public splitCompoundSegments(command: string): string[] {
    const segments: string[] = [];
    let buf = "";
    let inSingle = false;
    let inAnsiC = false;
    let inDouble = false;
    let i = 0;
    const n = command.length;
    while (i < n) {
      const ch = command[i]!;
      if (inAnsiC) {
        if (ch === "\\" && i + 1 < n) {
          buf += ch + command[i + 1]!;
          i += 2;
          continue;
        }
        if (ch === "'") inAnsiC = false;
        buf += ch;
        i += 1;
        continue;
      }
      if (inSingle) {
        if (ch === "'") inSingle = false;
        buf += ch;
        i += 1;
        continue;
      }
      if (inDouble) {
        if (ch === "\\" && i + 1 < n) {
          if (command[i + 1] === "\n") {
            i += 2;
            continue;
          }
          if (command[i + 1] === "\r" && command[i + 2] === "\n") {
            i += 3;
            continue;
          }
          buf += ch + command[i + 1]!;
          i += 2;
          continue;
        }
        if (ch === '"') inDouble = false;
        buf += ch;
        i += 1;
        continue;
      }
      if (ch === "\\" && i + 1 < n) {
        if (command[i + 1] === "\n") {
          i += 2;
          continue;
        }
        if (command[i + 1] === "\r" && command[i + 2] === "\n") {
          i += 3;
          continue;
        }
        buf += ch + command[i + 1]!;
        i += 2;
        continue;
      }
      if (ch === "#" && (i === 0 || /[\s;|&(\n]/.test(command[i - 1]!))) {
        while (i < n && command[i] !== "\n") {
          i += 1;
        }
        continue;
      }
      if (ch === "$" && i + 1 < n && command[i + 1] === "'") {
        inAnsiC = true;
        buf += "$'";
        i += 2;
        continue;
      }
      if (ch === "'") {
        inSingle = true;
        buf += ch;
        i += 1;
        continue;
      }
      if (ch === '"') {
        inDouble = true;
        buf += ch;
        i += 1;
        continue;
      }
      const two = command.slice(i, i + 2);
      if (two === "&&" || two === "||") {
        const seg = buf.trim();
        if (seg) segments.push(seg);
        buf = "";
        i += 2;
        continue;
      }
      if (ch === ";" || ch === "|" || ch === "&" || ch === "\n" || ch === "(" || ch === ")") {
        const seg = buf.trim();
        if (seg) segments.push(seg);
        buf = "";
        i += 1;
        continue;
      }
      buf += ch;
      i += 1;
    }
    const tail = buf.trim();
    if (tail) segments.push(tail);
    return segments;
  }

  public inspectCommand(
    command: string,
    options: { workspaceRoot?: string | null; extraProtectedGlobs?: readonly string[] } = {},
  ): PolicyDecision {
    // Strip unquoted POSIX `#` comments and `\<newline>` continuations before lexical danger checks
    // so `# comment with 'unclosed quote\nrm -rf /` can never swallow the next line!
    let normalizedCmd = "";
    {
      let sInSingle = false;
      let sInAnsiC = false;
      let sInDouble = false;
      let hasSingleBackgroundAmp = false;
      for (let i = 0; i < command.length; i += 1) {
        const ch = command[i]!;
        if (sInAnsiC) {
          if (ch === "\\" && i + 1 < command.length) {
            normalizedCmd += ch + command[i + 1]!;
            i += 1;
            continue;
          }
          if (ch === "'") sInAnsiC = false;
          normalizedCmd += ch;
          continue;
        }
        if (sInSingle) {
          if (ch === "'") sInSingle = false;
          normalizedCmd += ch;
          continue;
        }
        if (sInDouble) {
          if (ch === "\\" && i + 1 < command.length) {
            if (command[i + 1] === "\n") {
              i += 1;
              continue;
            }
            if (command[i + 1] === "\r" && command[i + 2] === "\n") {
              i += 2;
              continue;
            }
            normalizedCmd += ch + command[i + 1]!;
            i += 1;
            continue;
          }
          if (ch === '"') sInDouble = false;
          normalizedCmd += ch;
          continue;
        }
        if (ch === "\\" && i + 1 < command.length) {
          if (command[i + 1] === "\n") {
            i += 1;
            continue;
          }
          if (command[i + 1] === "\r" && command[i + 2] === "\n") {
            i += 2;
            continue;
          }
          normalizedCmd += ch + command[i + 1]!;
          i += 1;
          continue;
        }
        if (ch === "#" && (i === 0 || /[\s;|&(\n]/.test(command[i - 1]!))) {
          while (i < command.length && command[i] !== "\n") {
            i += 1;
          }
          if (i < command.length && command[i] === "\n") {
            normalizedCmd += "\n";
          }
          continue;
        }
        if (ch === "$" && command[i + 1] === "'") {
          sInAnsiC = true;
          normalizedCmd += "$'";
          i += 1;
          continue;
        }
        if (ch === "'") {
          sInSingle = true;
          normalizedCmd += ch;
          continue;
        }
        if (ch === '"') {
          sInDouble = true;
          normalizedCmd += ch;
          continue;
        }
        if (ch === "&") {
          const prev = i > 0 ? command[i - 1] : "";
          const next = i + 1 < command.length ? command[i + 1] : "";
          if (next === "&") {
            normalizedCmd += "&&";
            i += 1;
            continue;
          }
          if (prev !== ">" && prev !== "<" && next !== ">") {
            hasSingleBackgroundAmp = true;
          }
        }
        normalizedCmd += ch;
      }
      if (hasSingleBackgroundAmp) {
        return createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "SHELL_BACKGROUND_OPERATOR_DENY",
          reason: "Background execution operator ('&') is forbidden in governed shell.",
          bypass_immune: true,
        });
      }
    }

    const danger = detectUnquotedShellDanger(normalizedCmd);
    if (danger.subshell) {
      return createPolicyDecision({
        action: PolicyAction.DENY,
        rule_id: "SHELL_SUBSHELL_DENY",
        reason: "Command substitution ($(...) or backticks) is forbidden.",
        bypass_immune: true,
      });
    }
    const coreShellVerdict = new CoreShellAstGuard({
      allowedReadPrefixes: this.allowed_prefixes,
      denyNetworkTools: this.deny_network_tools,
      blockInteractiveCommands: this.block_interactive_commands,
      blockReadonlyToolBypass: this.block_readonly_tool_bypass,
    }).evaluate(normalizedCmd);
    if (coreShellVerdict.decision === ShellDecision.DENY) {
      let reasonMsg = coreShellVerdict.reason;
      if (coreShellVerdict.reason.startsWith("READONLY_TOOL_BYPASS_FORBIDDEN:")) {
        const parts = coreShellVerdict.reason.split(":");
        const suggested = parts[2]?.replace(/^use_/, "") ?? "dedicated ACI read tool";
        reasonMsg = `Shell read-only bypass '${parts[1] ?? ""}' blocked; use dedicated ACI tool '${suggested}' instead.`;
      } else if (coreShellVerdict.reason.startsWith("NESTED_SHELL_EXEC_FORBIDDEN:")) {
        const bin = coreShellVerdict.reason.split(":")[1] ?? "sh";
        reasonMsg = `Nested shell execution ('${bin} -c/-lc') is unconditionally denied.`;
      } else if (coreShellVerdict.reason.startsWith("NETWORK_EXFIL_BINARY_FORBIDDEN:")) {
        const netBin = coreShellVerdict.reason.split(":")[1] ?? "net";
        reasonMsg = `Network exfiltration binary '${netBin}' is forbidden in governed shell.`;
      } else if (coreShellVerdict.reason.startsWith("TREE_SITTER_AST_FORBIDDEN:")) {
        const nodeType = coreShellVerdict.reason.split(":")[1] ?? "unknown";
        reasonMsg = `Forbidden bash AST construct '${nodeType}' rejected by tree-sitter guard.`;
      }
      const rawRuleId = coreShellVerdict.reason.split(":")[0] || "CORE_SHELL_AST_DENY";
      const mappedRuleId = rawRuleId === "SED_INPLACE_WRITE" ? "SED_INPLACE_DENY" : rawRuleId;
      return createPolicyDecision({
        action: PolicyAction.DENY,
        rule_id: mappedRuleId,
        reason: reasonMsg,
        bypass_immune: true,
      });
    }
    command = normalizedCmd;
    if (danger.processSubstitution) {
      return createPolicyDecision({
        action: PolicyAction.DENY,
        rule_id: "SHELL_PROC_SUB_DENY",
        reason: "Process substitution (<(...) or >(...)) is forbidden.",
        bypass_immune: true,
      });
    }
    if (danger.redirect) {
      return createPolicyDecision({
        action: PolicyAction.DENY,
        rule_id: "SHELL_REDIRECT_DENY",
        reason: "Shell I/O redirection (<, >, >>, &>, fd>) is forbidden; use controlled workspace tools.",
        bypass_immune: true,
      });
    }

    const effectiveWorkspaceRoot =
      options.workspaceRoot !== undefined ? options.workspaceRoot : this.workspace_root;
    const effectiveGlobs = [
      ...this.extra_protected_globs,
      ...(options.extraProtectedGlobs ?? []),
    ];

    const segments = this.splitCompoundSegments(command);
    if (segments.length === 0) {
      return createPolicyDecision({
        action: PolicyAction.DENY,
        rule_id: "SHELL_EMPTY",
        reason: "Empty command rejected.",
      });
    }

    const checkPathCandidate = (candidate: string): PolicyDecision | null => {
      if (isProtectedPath(candidate, effectiveGlobs)) {
        return createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "PROTECTED_PATH_IN_SHELL",
          reason: `Shell command references protected path '${candidate}'.`,
          bypass_immune: true,
        });
      }
      const looksLikeExternalPath =
        candidate.startsWith("/") ||
        candidate.startsWith("~") ||
        candidate.split(/[\\/]/).includes("..");
      if (effectiveWorkspaceRoot !== null) {
        if (candidate.startsWith("~")) {
          return createPolicyDecision({
            action: PolicyAction.DENY,
            rule_id: "SHELL_PATH_ESCAPE_DENY",
            reason: `Shell read command path '${candidate}' escapes workspace root.`,
            bypass_immune: true,
          });
        }
        try {
          assertPathContained(effectiveWorkspaceRoot, candidate);
        } catch {
          return createPolicyDecision({
            action: PolicyAction.DENY,
            rule_id: "SHELL_PATH_ESCAPE_DENY",
            reason: `Shell read command path '${candidate}' escapes workspace root.`,
            bypass_immune: true,
          });
        }
      } else if (looksLikeExternalPath) {
        return createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "SHELL_PATH_ESCAPE_DENY",
          reason: `Shell read command path '${candidate}' references external/traversal path.`,
          bypass_immune: true,
        });
      }
      return null;
    };

    const verdicts: PolicyDecision[] = [];
    for (const seg of segments) {
      let tokens: string[];
      try {
        tokens = shlexSplit(seg);
      } catch {
        return createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "SHELL_PARSE_ERROR",
          reason: "Malformed/unclosed shell quotes rejected fail-closed.",
          bypass_immune: true,
        });
      }
      if (tokens.length === 0) continue;

      let idx = 0;
      let sawAssignment = false;
      const consumeEnvAssignments = (): PolicyDecision | null => {
        while (idx < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=.*/.test(tokens[idx]!)) {
          sawAssignment = true;
          const envToken = tokens[idx]!;
          const eqPos = envToken.indexOf("=");
          const envName = envToken.slice(0, eqPos);
          const envVal = envToken.slice(eqPos + 1);
          if (isDangerousEnvVarName(envName)) {
            return createPolicyDecision({
              action: PolicyAction.DENY,
              rule_id: "DANGEROUS_ENV_PREFIX_DENY",
              reason: `Dangerous environment variable override '${envName}' is forbidden in shell commands.`,
              bypass_immune: true,
            });
          }
          if (envVal && isProtectedPath(envVal, effectiveGlobs)) {
            return createPolicyDecision({
              action: PolicyAction.DENY,
              rule_id: "PROTECTED_PATH_IN_SHELL",
              reason: `Shell assignment references protected path '${envVal}'.`,
              bypass_immune: true,
            });
          }
          idx += 1;
        }
        return null;
      };

      const envErr = consumeEnvAssignments();
      if (envErr !== null) return envErr;
      if (idx >= tokens.length) {
        // Pure variable assignment segment (e.g. `F=/etc/passwd`) MUST NOT allow fast-path!
        verdicts.push(
          createPolicyDecision({
            action: PolicyAction.ASK,
            rule_id: "SHELL_ASSIGNMENT_ASK",
            reason: "Standalone shell variable assignment requires approval.",
          }),
        );
        continue;
      }

      // Unwrap `env` / `command` / process wrappers strictly so wrappers never downgrade DENY to ASK or bypass path containment!
      let wrapperAskReason: string | null = null;
      let wrapperHops = 0;
      const MAX_WRAPPER_HOPS = 8;
      while (idx < tokens.length) {
        const candidateVerb = path.posix
          .basename(tokens[idx]!.replace(/\\/g, "/"))
          .toLowerCase();
        if (
          candidateVerb !== "env" &&
          candidateVerb !== "command" &&
          candidateVerb !== "exec" &&
          candidateVerb !== "nohup"
        ) {
          break;
        }
        wrapperHops += 1;
        if (wrapperHops > MAX_WRAPPER_HOPS) {
          return createPolicyDecision({
            action: PolicyAction.DENY,
            rule_id: "SHELL_WRAPPER_DEPTH_DENY",
            reason: `Wrapper chain exceeded maximum depth (${MAX_WRAPPER_HOPS}).`,
            bypass_immune: true,
          });
        }
        if (candidateVerb === "env") {
          idx += 1;
          while (idx < tokens.length) {
            const t = tokens[idx]!;
            if (t === "--") {
              idx += 1;
              break;
            }
            if (t === "-S" || t === "--split-string" || t.startsWith("--split-string=")) {
              return createPolicyDecision({
                action: PolicyAction.DENY,
                rule_id: "ENV_SPLIT_STRING_DENY",
                reason: "'env -S/--split-string' is forbidden.",
                bypass_immune: true,
              });
            }
            if (t === "-u" || t === "--unset" || t === "-C" || t === "--chdir") {
              if (idx + 1 >= tokens.length) {
                wrapperAskReason = `Incomplete env option '${t}'.`;
                break;
              }
              if ((t === "-C" || t === "--chdir") && tokens[idx + 1]) {
                const dirCheck = checkPathCandidate(tokens[idx + 1]!);
                if (dirCheck !== null) return dirCheck;
              }
              idx += 2;
              continue;
            }
            if (t.startsWith("--chdir=")) {
              const dirCheck = checkPathCandidate(t.slice("--chdir=".length));
              if (dirCheck !== null) return dirCheck;
              idx += 1;
              continue;
            }
            if (t.startsWith("--unset=")) {
              idx += 1;
              continue;
            }
            if (t === "--ignore-environment" || t === "--null" || t === "--debug") {
              idx += 1;
              continue;
            }
            if (t.startsWith("-") && !t.startsWith("--") && t.length > 1) {
              // Strict character-by-character short option parsing for GNU/BSD env:
              // block any combined/attached -S, handle attached -C<dir> and -u<var>, deny unknown flags!
              const chars = t.slice(1);
              let validShort = true;
              for (let ci = 0; ci < chars.length; ci += 1) {
                const fc = chars[ci]!;
                if (fc === "S") {
                  return createPolicyDecision({
                    action: PolicyAction.DENY,
                    rule_id: "ENV_SPLIT_STRING_DENY",
                    reason: `Combined/attached 'env -S' flag '${t}' is forbidden.`,
                    bypass_immune: true,
                  });
                }
                if (fc === "C") {
                  const attachedDir = chars.slice(ci + 1);
                  if (attachedDir.length > 0) {
                    const dirCheck = checkPathCandidate(attachedDir);
                    if (dirCheck !== null) return dirCheck;
                    break;
                  }
                  if (idx + 1 >= tokens.length) {
                    wrapperAskReason = `Incomplete env option '${t}'.`;
                    validShort = false;
                    break;
                  }
                  const dirCheck = checkPathCandidate(tokens[idx + 1]!);
                  if (dirCheck !== null) return dirCheck;
                  idx += 1;
                  break;
                }
                if (fc === "u") {
                  const attachedVar = chars.slice(ci + 1);
                  if (attachedVar.length > 0) {
                    break;
                  }
                  if (idx + 1 >= tokens.length) {
                    wrapperAskReason = `Incomplete env option '${t}'.`;
                    validShort = false;
                    break;
                  }
                  idx += 1;
                  break;
                }
                if (fc !== "i" && fc !== "0" && fc !== "v") {
                  return createPolicyDecision({
                    action: PolicyAction.DENY,
                    rule_id: "ENV_UNKNOWN_FLAG_DENY",
                    reason: `Unknown or unsupported env option '${t}' is denied (fail-closed).`,
                    bypass_immune: true,
                  });
                }
              }
              if (!validShort) break;
              idx += 1;
              continue;
            }
            if (t.startsWith("--")) {
              return createPolicyDecision({
                action: PolicyAction.DENY,
                rule_id: "ENV_UNKNOWN_FLAG_DENY",
                reason: `Unknown or unsupported env long option '${t}' is denied (fail-closed).`,
                bypass_immune: true,
              });
            }
            if (/^[A-Za-z_][A-Za-z0-9_]*=.*/.test(t)) {
              const innerEnvErr = consumeEnvAssignments();
              if (innerEnvErr !== null) return innerEnvErr;
              continue;
            }
            break;
          }
          if (idx >= tokens.length) {
            wrapperAskReason = "Bare 'env' can leak environment secrets and requires approval.";
            break;
          }
          continue;
        }
        if (candidateVerb === "command") {
          idx += 1;
          while (idx < tokens.length && (tokens[idx] === "-p" || tokens[idx] === "--")) {
            const stop = tokens[idx] === "--";
            idx += 1;
            if (stop) break;
          }
          continue;
        }
        if (candidateVerb === "exec" || candidateVerb === "nohup") {
          idx += 1;
          while (idx < tokens.length && tokens[idx] === "--") {
            idx += 1;
            break;
          }
          continue;
        }
      }

      if (wrapperAskReason !== null || idx >= tokens.length) {
        verdicts.push(
          createPolicyDecision({
            action: PolicyAction.ASK,
            rule_id: "SHELL_ENV_WRAPPER_ASK",
            reason: wrapperAskReason ?? "Wrapper invocation without target command requires approval.",
          }),
        );
        continue;
      }

      const verb = path.posix.basename(tokens[idx]!.replace(/\\/g, "/")).toLowerCase();
      const args = tokens.slice(idx + 1);

      for (const arg of args) {
        const candidates = [arg];
        const eqPos = arg.indexOf("=");
        if (eqPos > 0 && arg.startsWith("-")) {
          candidates.push(arg.slice(eqPos + 1));
        }
        // Also inspect attached short file-flag values like `-f.env` or `-f/etc/passwd`
        if (/^-[A-Za-z].+/.test(arg) && !arg.startsWith("--") && eqPos < 0) {
          candidates.push(arg.slice(2));
        }
        for (const cand of candidates) {
          if (cand && isProtectedPath(cand, effectiveGlobs)) {
            return createPolicyDecision({
              action: PolicyAction.DENY,
              rule_id: "PROTECTED_PATH_IN_SHELL",
              reason: `Shell command references protected path '${cand}'.`,
              bypass_immune: true,
            });
          }
        }
      }

      if (FORBIDDEN_VERBS.has(verb)) {
        return createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "FORBIDDEN_SHELL_VERB",
          reason: `Forbidden privileged/destructive verb '${verb}'.`,
          bypass_immune: true,
        });
      }
      if (
        verb === "sed" &&
        args.some(
          (a) =>
            a === "--in-place" ||
            a.startsWith("--in-place=") ||
            (!a.startsWith("--") && /^-[A-Za-z]*i/.test(a)),
        )
      ) {
        return createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "SED_INPLACE_DENY",
          reason: "In-place 'sed -i/--in-place' bypasses controlled file editor.",
          bypass_immune: true,
        });
      }
      if (verb === "rm") {
        return createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "SHELL_RM_DENY",
          reason: "Shell 'rm' is forbidden; use controlled workspace delete with approval.",
          bypass_immune: true,
        });
      }
      if (verb === "find" && args.some((a) => FIND_DANGEROUS_FLAGS.has(a))) {
        return createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "FIND_EXEC_DENY",
          reason: "Dangerous 'find' action flag (-exec/-execdir/-ok/-delete) is forbidden.",
          bypass_immune: true,
        });
      }
      if (
        verb === "rg" &&
        args.some((a) => {
          const flagName = a.includes("=") ? a.slice(0, a.indexOf("=")) : a;
          return RG_DANGEROUS_LONG_FLAGS.has(flagName);
        })
      ) {
        return createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "RG_DANGEROUS_FLAG_DENY",
          reason: "Dangerous ripgrep preprocessor/exec flag (--pre/--pre-glob/--hostname-bin) is forbidden.",
          bypass_immune: true,
        });
      }

      // Strict per-verb flag allowlist + path containment check for read-only file-inspecting verbs
      let unknownOrSuspiciousFlag: string | null = null;
      if (FILE_READING_VERBS.has(verb)) {
        const spec = VERB_FLAG_SPECS[verb]!;
        let afterDoubleDash = false;
        let expectValueFor: { isPath: boolean; isNumeric: boolean; flag: string } | null = null;
        let hasExplicitPattern = false;
        let positionalIdx = 0;

        for (const arg of args) {
          if (expectValueFor !== null) {
            const pending = expectValueFor;
            expectValueFor = null;
            if (pending.isPath) {
              const pathErr = checkPathCandidate(arg);
              if (pathErr !== null) return pathErr;
            } else if (pending.isNumeric && !NUMERIC_FLAG_VAL_RE.test(arg)) {
              const pathErr = checkPathCandidate(arg);
              if (pathErr !== null) return pathErr;
              unknownOrSuspiciousFlag = `${pending.flag} ${arg}`;
            }
            continue;
          }

          if (!afterDoubleDash && arg === "--") {
            afterDoubleDash = true;
            continue;
          }

          if (!afterDoubleDash && arg.startsWith("--") && arg.length > 2) {
            const eqPos = arg.indexOf("=");
            const flagName = eqPos > 0 ? arg.slice(0, eqPos) : arg;
            const flagVal = eqPos > 0 ? arg.slice(eqPos + 1) : null;
            if (flagName === "--regexp" || flagName === "--file" || flagName === "--files") {
              hasExplicitPattern = true;
            }
            if (spec.longBool.has(flagName)) {
              if (flagVal !== null) {
                unknownOrSuspiciousFlag = arg;
              }
              continue;
            }
            if (spec.longValue.has(flagName)) {
              const isPath = Boolean(spec.longPathValue?.has(flagName));
              const isNumeric = Boolean(spec.longNumericValue?.has(flagName));
              if (flagVal !== null) {
                if (isPath) {
                  const pathErr = checkPathCandidate(flagVal);
                  if (pathErr !== null) return pathErr;
                } else if (isNumeric && !NUMERIC_FLAG_VAL_RE.test(flagVal)) {
                  const pathErr = checkPathCandidate(flagVal);
                  if (pathErr !== null) return pathErr;
                  unknownOrSuspiciousFlag = arg;
                }
              } else {
                expectValueFor = { isPath, isNumeric, flag: flagName };
              }
              continue;
            }
            unknownOrSuspiciousFlag = arg;
            continue;
          }

          if (!afterDoubleDash && arg.startsWith("-") && arg.length > 1) {
            // Parse bundled or attached short flags strictly per-verb (e.g. `-la`, `-n5`, `-f/etc/passwd`)
            const chars = arg.slice(1);
            let k = 0;
            while (k < chars.length) {
              const flagCh = chars[k]!;
              if (flagCh === "e" || flagCh === "f") {
                if (verb === "grep" || verb === "rg") hasExplicitPattern = true;
              }
              if (spec.shortBool.has(flagCh)) {
                k += 1;
                continue;
              }
              if (spec.shortValue.has(flagCh)) {
                const isPath = Boolean(spec.shortPathValue?.has(flagCh));
                const isNumeric = Boolean(spec.shortNumericValue?.has(flagCh));
                const attached = chars.slice(k + 1);
                if (attached.length > 0) {
                  const cleanVal = attached.startsWith("=") ? attached.slice(1) : attached;
                  if (isPath) {
                    const pathErr = checkPathCandidate(cleanVal);
                    if (pathErr !== null) return pathErr;
                  } else if (isNumeric && !NUMERIC_FLAG_VAL_RE.test(cleanVal)) {
                    const pathErr = checkPathCandidate(cleanVal);
                    if (pathErr !== null) return pathErr;
                    unknownOrSuspiciousFlag = arg;
                  }
                } else {
                  expectValueFor = { isPath, isNumeric, flag: `-${flagCh}` };
                }
                break;
              }
              unknownOrSuspiciousFlag = arg;
              break;
            }
            continue;
          }

          // Positional argument
          positionalIdx += 1;
          const looksLikeExternalPath =
            arg.startsWith("/") || arg.startsWith("~") || arg.split(/[\\/]/).includes("..");
          if (
            spec.firstPositionalIsPattern &&
            !hasExplicitPattern &&
            positionalIdx === 1 &&
            !looksLikeExternalPath
          ) {
            continue;
          }
          const pathErr = checkPathCandidate(arg);
          if (pathErr !== null) return pathErr;
        }
        if (expectValueFor !== null) {
          unknownOrSuspiciousFlag = expectValueFor.flag;
        }
      }

      if (DESTRUCTIVE_VERBS.has(verb)) {
        verdicts.push(
          createPolicyDecision({
            action: PolicyAction.ASK,
            rule_id: "SHELL_MUTATING_ASK",
            reason: `Potentially mutating verb '${verb}' requires explicit approval.`,
          }),
        );
      } else if (unknownOrSuspiciousFlag !== null) {
        verdicts.push(
          createPolicyDecision({
            action: PolicyAction.ASK,
            rule_id: "SHELL_UNKNOWN_FLAG_ASK",
            reason: `Unallowlisted or suspicious flag '${unknownOrSuspiciousFlag}' on '${verb}' requires approval.`,
          }),
        );
      } else if (
        !sawAssignment &&
        (READONLY_VERBS.has(verb) ||
          this.allowed_prefixes.some((pref) => seg === pref || seg.startsWith(`${pref} `)))
      ) {
        verdicts.push(
          createPolicyDecision({
            action: PolicyAction.ALLOW,
            rule_id: "SHELL_READONLY_ALLOW",
            reason: `Read-only verb '${verb}' allowed.`,
          }),
        );
      } else {
        verdicts.push(
          createPolicyDecision({
            action: PolicyAction.ASK,
            rule_id: sawAssignment ? "SHELL_ASSIGNMENT_ASK" : "SHELL_UNKNOWN_VERB_ASK",
            reason: sawAssignment
              ? `Command '${verb}' with variable assignment requires approval.`
              : `Unclassified shell verb '${verb}' defaults to ASK (fail-closed).`,
          }),
        );
      }
    }

    for (const v of verdicts) {
      if (v.action === PolicyAction.DENY) return v;
    }
    if (danger.subshellParens) {
      return createPolicyDecision({
        action: PolicyAction.DENY,
        rule_id: "SHELL_SUBSHELL_PARENS_DENY",
        reason: "Unquoted subshell parentheses '(...)' are forbidden.",
        bypass_immune: true,
      });
    }
    for (const v of verdicts) {
      if (v.action === PolicyAction.ASK) return v;
    }
    if (danger.ansiCQuote || danger.variableExpansion || danger.globMeta || danger.braceExpansion) {
      return createPolicyDecision({
        action: PolicyAction.ASK,
        rule_id: "SHELL_DYNAMIC_EXPANSION_ASK",
        reason:
          "Unexpanded shell variables ($VAR/${VAR}), glob/brace metacharacters (*, ?, [, {, }), or ANSI-C $'...' quoting require approval.",
      });
    }
    return createPolicyDecision({
      action: PolicyAction.ALLOW,
      rule_id: "SHELL_ALL_ALLOW",
      reason: "All compound segments permitted.",
    });
  }
}

interface CompiledCommandRule {
  readonly rule_id: string;
  readonly action: PolicyAction;
  readonly pattern: RegExp;
  readonly reason: string;
  readonly bypass_immune: boolean;
}

export class LocalRulePolicyEngine {
  public readonly shell_guard: ShellAstGuard;
  public readonly deny_tools: Set<string>;
  public readonly ask_tools: Set<string>;
  public readonly auto_approve_tools: ReadonlySet<string> | null;
  public readonly enforce_unknown_action_ask: boolean;
  public readonly max_writes_per_turn: number | null;
  public readonly extra_protected_globs: readonly string[];
  public readonly command_rules: readonly CompiledCommandRule[];
  public interactive: boolean;
  public readonly workspace_root: string | null;
  private readonly turnWriteCounts = new Map<string, number>();

  public constructor(
    options: {
      shellGuard?: ShellAstGuard | null;
      denyTools?: Iterable<string>;
      askTools?: Iterable<string>;
      autoApproveTools?: Iterable<string> | null;
      enforceUnknownActionAsk?: boolean;
      maxWritesPerTurn?: number | null;
      extraProtectedGlobs?: readonly string[];
      commandRules?: readonly CompiledCommandRule[];
      interactive?: boolean;
      workspaceRoot?: string | null;
    } = {},
  ) {
    this.workspace_root = options.workspaceRoot ?? null;
    this.extra_protected_globs = Object.freeze([...(options.extraProtectedGlobs ?? [])]);
    this.command_rules = Object.freeze([...(options.commandRules ?? [])]);
    this.shell_guard =
      options.shellGuard ??
      new ShellAstGuard({
        workspaceRoot: this.workspace_root,
        extraProtectedGlobs: this.extra_protected_globs,
      });
    this.deny_tools = new Set(
      options.denyTools ?? ["drop_table", "flush_all", "delete_tenant"],
    );
    this.ask_tools = new Set(
      options.askTools ?? [
        "approve_project_discount",
        "commit_project_order",
        "issue_refund",
      ],
    );
    this.auto_approve_tools =
      options.autoApproveTools != null ? new Set(options.autoApproveTools) : null;
    this.enforce_unknown_action_ask = options.enforceUnknownActionAsk ?? false;
    this.max_writes_per_turn =
      options.maxWritesPerTurn != null ? Math.max(1, Math.trunc(options.maxWritesPerTurn)) : null;
    this.interactive = options.interactive ?? true;
  }

  private static parsePolicyMapping(rawText: string): Record<string, unknown> {
    const stripped = rawText.trim();
    if (!stripped) {
      throw new PolicyDeniedError("Empty policy configuration rejected fail-closed.", {
        ruleId: "POLICY_SYNTAX_INVALID",
      });
    }
    try {
      const parsedJson: unknown = JSON.parse(stripped);
      if (parsedJson !== null && typeof parsedJson === "object" && !Array.isArray(parsedJson)) {
        return parsedJson as Record<string, unknown>;
      }
      throw new PolicyDeniedError("Policy configuration root must be a mapping/object.", {
        ruleId: "POLICY_SYNTAX_INVALID",
      });
    } catch (err) {
      if (err instanceof PolicyDeniedError) throw err;
    }

    let doc: YAML.Document.Parsed;
    try {
      doc = YAML.parseDocument(stripped, { strict: true });
    } catch (err) {
      throw new PolicyDeniedError(
        `Malformed policy.yaml rejected fail-closed: ${err instanceof Error ? err.message : String(err)}`,
        { ruleId: "POLICY_SYNTAX_INVALID" },
      );
    }
    if (doc.errors.length > 0) {
      throw new PolicyDeniedError(
        `Malformed policy.yaml rejected fail-closed: ${doc.errors[0]?.message ?? "syntax error"}`,
        { ruleId: "POLICY_SYNTAX_INVALID" },
      );
    }
    let hasAnchorOrAlias = false;
    YAML.visit(doc, {
      Alias() {
        hasAnchorOrAlias = true;
        return YAML.visit.BREAK;
      },
      Node(_key, node) {
        if (node && typeof node === "object" && "anchor" in node && (node as { anchor?: string }).anchor) {
          hasAnchorOrAlias = true;
          return YAML.visit.BREAK;
        }
        return undefined;
      },
    });
    if (hasAnchorOrAlias) {
      throw new PolicyDeniedError(
        "YAML anchor/alias syntax blocked in policy.yaml (anti-Alias-Bomb).",
        { ruleId: "YAML_ALIAS_BOMB_DENY" },
      );
    }
    const loaded: unknown = doc.toJS({ maxAliasCount: 0 });
    if (loaded === null || typeof loaded !== "object" || Array.isArray(loaded)) {
      throw new PolicyDeniedError("Policy configuration root must be a mapping/object.", {
        ruleId: "POLICY_SYNTAX_INVALID",
      });
    }
    return loaded as Record<string, unknown>;
  }

  public static fromPolicyYaml(
    rawText: string,
    options: { interactive?: boolean; workspaceRoot?: string | null } = {},
  ): LocalRulePolicyEngine {
    const raw = LocalRulePolicyEngine.parsePolicyMapping(rawText);
    const askTools = new Set<string>(
      Array.isArray(raw["ask_tools"]) ? raw["ask_tools"].map(String) : [],
    );
    const denyTools = new Set<string>(
      Array.isArray(raw["deny_tools"]) ? raw["deny_tools"].map(String) : [],
    );
    const rawAllowed = raw["allowed_tools"] ?? raw["auto_approve_tools"];
    let autoApproveSet: Set<string> | null = Array.isArray(rawAllowed)
      ? new Set(rawAllowed.map(String))
      : null;
    const extraProtectedGlobs: string[] = Array.isArray(raw["protected_path_globs"])
      ? raw["protected_path_globs"].map((g) => String(g).trim()).filter(Boolean)
      : [];
    const commandRules: CompiledCommandRule[] = [];

    const rulesList = Array.isArray(raw["rules"]) ? raw["rules"] : [];
    for (const rawRule of rulesList) {
      if (rawRule === null || typeof rawRule !== "object") continue;
      const rule = rawRule as {
        id?: string;
        action?: string;
        bypass_immune?: boolean;
        reason?: string;
        tool_names?: string[];
        protected_path_globs?: string[];
        command_patterns?: string[];
      };
      const rawAct = String(rule.action ?? "").trim().toLowerCase();
      let act: PolicyAction;
      if (rawAct === "deny") {
        act = PolicyAction.DENY;
      } else if (rawAct === "ask" || rawAct === "require_approval") {
        act = PolicyAction.ASK;
      } else if (rawAct === "allow") {
        act = PolicyAction.ALLOW;
      } else {
        throw new PolicyDeniedError(
          `Unknown or missing policy rule action '${String(rule.action ?? "")}' in rule '${rule.id ?? "unnamed"}' (fail-closed).`,
          { ruleId: "POLICY_YAML_UNKNOWN_ACTION" },
        );
      }
      for (const t of rule.tool_names ?? []) {
        if (act === PolicyAction.ASK) askTools.add(String(t));
        else if (act === PolicyAction.DENY) denyTools.add(String(t));
        else {
          if (autoApproveSet === null) autoApproveSet = new Set<string>();
          autoApproveSet.add(String(t));
        }
      }
      for (const glob of rule.protected_path_globs ?? []) {
        if (typeof glob === "string" && glob.trim()) {
          extraProtectedGlobs.push(glob.trim());
        }
      }
      for (const pat of rule.command_patterns ?? []) {
        if (typeof pat === "string" && pat.trim()) {
          const jsPattern = pat.replace(/^\(\?i\)/, "");
          let compiledRegex: RegExp;
          try {
            compiledRegex = new RegExp(jsPattern, "i");
          } catch (err) {
            throw new PolicyDeniedError(
              `Invalid command_pattern regex '${jsPattern}' in rule '${rule.id ?? "unnamed"}': ${err instanceof Error ? err.message : String(err)}`,
              { ruleId: "POLICY_YAML_INVALID_REGEX" },
            );
          }
          commandRules.push(
            Object.freeze({
              rule_id: rule.id ?? "HOOK_COMMAND_RULE",
              action: act,
              pattern: compiledRegex,
              reason: rule.reason ?? `Blocked by hook command pattern '${jsPattern}'`,
              bypass_immune: Boolean(rule.bypass_immune),
            }),
          );
        }
      }
    }

    const denyNetworkTools =
      typeof raw["deny_network_tools"] === "boolean" ? raw["deny_network_tools"] : true;
    const enforceUnknownActionAsk = Boolean(raw["enforce_unknown_action_ask"]);
    const maxWritesPerTurn =
      typeof raw["max_writes_per_turn"] === "number" ? raw["max_writes_per_turn"] : null;

    return new LocalRulePolicyEngine({
      shellGuard: new ShellAstGuard({
        workspaceRoot: options.workspaceRoot ?? null,
        extraProtectedGlobs,
        denyNetworkTools,
      }),
      denyTools,
      askTools,
      autoApproveTools: autoApproveSet,
      enforceUnknownActionAsk,
      maxWritesPerTurn,
      extraProtectedGlobs,
      commandRules,
      interactive: options.interactive ?? true,
      workspaceRoot: options.workspaceRoot ?? null,
    });
  }

  public static fromPolicyFile(
    configPath: string,
    options: { interactive?: boolean; workspaceRoot?: string | null } = {},
  ): LocalRulePolicyEngine {
    return LocalRulePolicyEngine.fromPolicyYaml(fs.readFileSync(configPath, "utf8"), options);
  }

  public static fromHookConfig(
    configPath: string,
    options: { interactive?: boolean; workspaceRoot?: string | null } = {},
  ): LocalRulePolicyEngine {
    return LocalRulePolicyEngine.fromPolicyFile(configPath, options);
  }

  public evaluate(options: {
    toolReq: ToolExecutionRequest;
    principal: Principal;
    consecaAllowedTools?: ReadonlySet<string> | null;
    agentScopes?: readonly string[] | null;
    nonInteractive?: boolean;
    turnId?: string | null;
  }): PolicyDecision {
    const { toolReq, principal, consecaAllowedTools } = options;
    const name = toolReq.call.name;
    const tier = toolReq.spec.permission_tier;
    const args = toolReq.call.arguments;
    const effectiveInteractive = this.interactive && !(options.nonInteractive ?? false);

    if (name === "constructor" || name === "__proto__" || name === "prototype" || name === "toString") {
      return createPolicyDecision({
        action: PolicyAction.DENY,
        rule_id: "PROTOTYPE_TOOL_NAME_DENIED",
        reason: `Reserved prototype tool name '${name}' unconditionally denied.`,
        bypass_immune: true,
      });
    }

    if (tier === PermissionTier.L3_FORBIDDEN || this.deny_tools.has(name)) {
      return createPolicyDecision({
        action: PolicyAction.DENY,
        rule_id: "L3_FORBIDDEN_DENY",
        reason: `Tool '${name}' is unconditionally denied.`,
        bypass_immune: true,
      });
    }

    try {
      assertNoPrincipalSpoofing(args, {
        authenticatedTenantId: principal.tenant_id,
        authenticatedUserId: principal.user_id,
      });
    } catch (err) {
      if (err instanceof PrincipalSpoofingError) {
        return createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "PRINCIPAL_SPOOFING_DENIED",
          reason: err.message,
          bypass_immune: true,
        });
      }
      throw err;
    }

    const effectiveScopes =
      options.agentScopes != null
        ? intersectOnBehalfOfScopes(principal.scopes, options.agentScopes)
        : principal.scopes;

    if (tier !== PermissionTier.L0_READ) {
      const hasWriteScope = effectiveScopes.includes("write") || effectiveScopes.includes("admin");
      const allowedByAdmin = options.agentScopes == null && principal.roles.includes("admin");
      if (!hasWriteScope && !allowedByAdmin) {
        return createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "SCOPE_INTERSECTION_DENY",
          reason: `Principal '${principal.user_id}' lacks effective On-Behalf-Of write scope for '${name}'.`,
          bypass_immune: true,
        });
      }
    }

    if (consecaAllowedTools != null && !consecaAllowedTools.has(name)) {
      return createPolicyDecision({
        action: PolicyAction.DENY,
        rule_id: "CONSECA_INTENT_DENY",
        reason: `Tool '${name}' is outside ConSecA per-turn least-privilege policy.`,
        bypass_immune: true,
      });
    }

    for (const key of ["path", "file_path", "target_path"] as const) {
      const val = args[key];
      if (typeof val === "string") {
        if (isProtectedPath(val, this.extra_protected_globs)) {
          return createPolicyDecision({
            action: PolicyAction.DENY,
            rule_id: "PROTECTED_PATH_DENY",
            reason: `Protected path '${val}' cannot be accessed.`,
            bypass_immune: true,
          });
        }
        if (this.workspace_root !== null) {
          try {
            assertPathContained(this.workspace_root, val);
          } catch (err) {
            return createPolicyDecision({
              action: PolicyAction.DENY,
              rule_id: "PATH_ESCAPE_DENY",
              reason:
                err instanceof Error
                  ? err.message
                  : `Path traversal blocked: '${val}' escapes workspace root`,
              bypass_immune: true,
            });
          }
        }
      }
    }

    const command = args["command"];
    if (typeof command === "string") {
      // Always evaluate ShellAstGuard FIRST so command_rules can never bypass AST/bypass-immune DENY!
      const shellDecision = this.shell_guard.inspectCommand(command, {
        workspaceRoot: this.workspace_root,
        extraProtectedGlobs: this.extra_protected_globs,
      });
      if (shellDecision.action === PolicyAction.DENY) {
        return shellDecision;
      }
      // command_rules may ONLY tighten decisions (DENY or ASK), never short-circuit ALLOW past L2/writes checks.
      for (const cmdRule of this.command_rules) {
        if (cmdRule.action === PolicyAction.ALLOW) continue;
        if (cmdRule.pattern.test(command)) {
          if (cmdRule.action === PolicyAction.ASK && !effectiveInteractive) {
            return createPolicyDecision({
              action: PolicyAction.DENY,
              rule_id: "NON_INTERACTIVE_AUTO_DENY",
              reason: `Non-interactive run auto-denied ASK: ${cmdRule.reason}`,
              bypass_immune: true,
            });
          }
          return createPolicyDecision({
            action: cmdRule.action,
            rule_id: cmdRule.rule_id,
            reason: cmdRule.reason,
            bypass_immune: cmdRule.bypass_immune,
          });
        }
      }
      if (shellDecision.action !== PolicyAction.ALLOW) {
        if (shellDecision.action === PolicyAction.ASK && !effectiveInteractive) {
          return createPolicyDecision({
            action: PolicyAction.DENY,
            rule_id: "NON_INTERACTIVE_AUTO_DENY",
            reason: `Non-interactive run auto-denied ASK: ${shellDecision.reason}`,
            bypass_immune: true,
          });
        }
        return shellDecision;
      }
    }

    if (
      this.max_writes_per_turn !== null &&
      options.turnId &&
      (tier !== PermissionTier.L0_READ || toolReq.spec.mutates_workspace)
    ) {
      const priorWrites = this.turnWriteCounts.get(options.turnId) ?? 0;
      if (priorWrites + 1 > this.max_writes_per_turn) {
        return createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "PARALLEL_WRITE_LIMIT_EXCEEDED",
          reason: `Turn '${options.turnId}' exceeded max_writes_per_turn=${this.max_writes_per_turn} on tool '${name}'.`,
          bypass_immune: true,
        });
      }
      if (!this.turnWriteCounts.has(options.turnId) && this.turnWriteCounts.size >= 2000) {
        const oldest = this.turnWriteCounts.keys().next().value;
        if (oldest !== undefined) this.turnWriteCounts.delete(oldest);
      }
      this.turnWriteCounts.delete(options.turnId);
      this.turnWriteCounts.set(options.turnId, priorWrites + 1);
    }

    if (tier === PermissionTier.L2_HIGH_RISK_WRITE || this.ask_tools.has(name)) {
      if (!effectiveInteractive) {
        return createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "NON_INTERACTIVE_L2_DENY",
          reason: `Non-interactive run cannot approve L2 tool '${name}' without pre-signed receipt.`,
          bypass_immune: true,
        });
      }
      return createPolicyDecision({
        action: PolicyAction.ASK,
        rule_id: "L2_APPROVAL_REQUIRED",
        reason: `High-risk tool '${name}' requires dual-authority approval receipt.`,
      });
    }

    if (this.auto_approve_tools !== null && !this.auto_approve_tools.has(name)) {
      if (!effectiveInteractive) {
        return createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "NON_INTERACTIVE_UNLISTED_TOOL_DENY",
          reason: `Tool '${name}' is not in auto-approve allowed_tools during non-interactive run.`,
          bypass_immune: true,
        });
      }
      return createPolicyDecision({
        action: PolicyAction.ASK,
        rule_id: "TOOL_NOT_IN_ALLOWED_TOOLS",
        reason: `Tool '${name}' is exposed in capabilities but absent from exempt allowed_tools; approval required.`,
      });
    }

    if (this.enforce_unknown_action_ask) {
      const risk = classifyActionRisk({
        toolName: name,
        permissionTier: tier,
        mutatesWorkspace: toolReq.spec.mutates_workspace,
        isEgress: toolReq.spec.is_egress,
      });
      if (risk !== ActionRiskLevel.LOW) {
        if (!effectiveInteractive) {
          return createPolicyDecision({
            action: PolicyAction.DENY,
            rule_id: "NON_INTERACTIVE_UNKNOWN_ACTION_DENY",
            reason: `Unclassified/non-low action '${name}' (risk=${risk}) denied in non-interactive run.`,
            bypass_immune: true,
          });
        }
        return createPolicyDecision({
          action: PolicyAction.ASK,
          rule_id: "UNKNOWN_ACTION_NEVER_LOW_ASK",
          reason: `Action '${name}' classified as risk=${risk} (unknown actions never default to low).`,
        });
      }
    }

    return createPolicyDecision({
      action: PolicyAction.ALLOW,
      rule_id: "LOCAL_POLICY_ALLOW",
      reason: `Tool '${name}' permitted.`,
    });
  }
}

export type OpaEvaluatorFn = (input: Record<string, unknown>) => Promise<PolicyDecision>;

export interface OpaShadowDiff {
  readonly tool_name: string;
  readonly local_action: PolicyAction;
  readonly opa_action: PolicyAction;
  readonly opa_rule_id: string;
}

export class OpaHttpPolicyAdapter {
  public readonly mode: "shadow" | "enforce";
  public readonly opa_url: string;
  private readonly evaluator: OpaEvaluatorFn | null;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;
  private readonly maxShadowDiffs: number;
  public readonly shadow_diffs: OpaShadowDiff[] = [];

  public constructor(
    options: {
      mode?: "shadow" | "enforce";
      opaUrl?: string;
      evaluator?: OpaEvaluatorFn | null;
      timeoutMs?: number;
      fetchImpl?: typeof fetch;
      maxShadowDiffs?: number;
    } = {},
  ) {
    this.mode = options.mode ?? "shadow";
    this.opa_url = options.opaUrl ?? "";
    this.evaluator = options.evaluator ?? null;
    this.timeoutMs = Math.max(50, options.timeoutMs ?? 2_000);
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.maxShadowDiffs = Math.max(16, options.maxShadowDiffs ?? 1_000);
  }

  private async evaluateViaHttp(opaInput: Record<string, unknown>): Promise<PolicyDecision> {
    const resp = await this.fetchImpl(this.opa_url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({ input: opaInput }),
      redirect: "manual",
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (resp.status >= 300 && resp.status < 400) {
      await resp.body?.cancel();
      throw new PolicyDeniedError(`OPA endpoint returned redirect HTTP ${resp.status} (rejected).`, {
        ruleId: "OPA_REDIRECT_DENY",
      });
    }
    if (!resp.ok) {
      await resp.body?.cancel();
      throw new Error(`OPA HTTP evaluation failed with status ${resp.status}`);
    }
    const parsed = (await resp.json()) as {
      result?:
        | boolean
        | {
            action?: string;
            allow?: boolean;
            rule_id?: string;
            reason?: string;
            bypass_immune?: boolean;
          };
    };
    const res = parsed.result;
    if (typeof res === "boolean") {
      return createPolicyDecision({
        action: res ? PolicyAction.ALLOW : PolicyAction.DENY,
        rule_id: res ? "OPA_HTTP_ALLOW" : "OPA_HTTP_DENY",
        reason: res ? "OPA allowed request" : "OPA denied request",
      });
    }
    if (res && typeof res === "object") {
      const actionRaw = typeof res.action === "string" ? res.action.toLowerCase() : null;
      let action: PolicyAction;
      if (actionRaw === "allow") action = PolicyAction.ALLOW;
      else if (actionRaw === "ask") action = PolicyAction.ASK;
      else if (actionRaw === "deny") action = PolicyAction.DENY;
      else if (typeof res.allow === "boolean") {
        action = res.allow ? PolicyAction.ALLOW : PolicyAction.DENY;
      } else {
        action = PolicyAction.DENY;
      }
      return createPolicyDecision({
        action,
        rule_id: res.rule_id ?? `OPA_HTTP_${action.toUpperCase()}`,
        reason: res.reason ?? `OPA HTTP policy decision: ${action}`,
        bypass_immune: Boolean(res.bypass_immune),
      });
    }
    return createPolicyDecision({
      action: PolicyAction.DENY,
      rule_id: "OPA_HTTP_EMPTY_RESULT",
      reason: "OPA returned empty/unrecognized result (fail-closed).",
    });
  }

  public async evaluateWithLocal(options: {
    ctx: RunContext<unknown>;
    localDecision: PolicyDecision;
    opaInput: Record<string, unknown>;
  }): Promise<PolicyDecision> {
    let opaDecision: PolicyDecision;
    if (this.evaluator !== null) {
      try {
        opaDecision = await this.evaluator(options.opaInput);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        opaDecision = createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "OPA_EVALUATOR_FAIL_CLOSED",
          reason: `OPA evaluator failed (fail-closed): ${msg}`,
          bypass_immune: true,
        });
      }
    } else if (this.opa_url.trim().length > 0) {
      try {
        opaDecision = await this.evaluateViaHttp(options.opaInput);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        opaDecision = createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "OPA_HTTP_FAIL_CLOSED",
          reason: `OPA HTTP evaluation failed (fail-closed): ${msg}`,
          bypass_immune: true,
        });
      }
    } else if (this.mode === "enforce") {
      return createPolicyDecision({
        action: PolicyAction.DENY,
        rule_id: "OPA_URL_MISSING_FAIL_CLOSED",
        reason: "OPA enforce mode requires a configured opaUrl or evaluator; failing closed.",
        bypass_immune: true,
      });
    } else {
      return options.localDecision;
    }

    if (this.mode === "shadow") {
      if (opaDecision.action !== options.localDecision.action) {
        const diff: OpaShadowDiff = {
          tool_name: String(options.opaInput["tool_name"] ?? ""),
          local_action: options.localDecision.action,
          opa_action: opaDecision.action,
          opa_rule_id: opaDecision.rule_id,
        };
        if (this.shadow_diffs.length >= this.maxShadowDiffs) {
          this.shadow_diffs.shift();
        }
        this.shadow_diffs.push(diff);
        options.ctx.emitEvent("opa_shadow_diff", {
          tool_name: diff.tool_name,
          local_action: diff.local_action,
          opa_action: diff.opa_action,
          opa_rule_id: diff.opa_rule_id,
        });
      }
      return options.localDecision;
    }
    if (
      options.localDecision.bypass_immune &&
      options.localDecision.action === PolicyAction.DENY
    ) {
      return options.localDecision;
    }
    return opaDecision;
  }
}

export class PolicyAuthzCapability extends BaseCapability {
  public override readonly capability_id = "policy_authz";
  public override readonly capability_role = "guardrail" as const;
  public override readonly runs_after = [
    "observability",
    "budget_and_loop",
    "security_guardrails",
    "context_compaction",
    "gateway_resilience",
  ] as const;
  public override readonly runs_before = ["verifier_gate"] as const;

  public readonly control_plane: RuntimeControlPlane;
  public readonly trust_ladder: TrustLadder;
  public readonly local_engine: LocalRulePolicyEngine;
  public readonly opa_adapter: OpaHttpPolicyAdapter | null;
  public readonly receipt_verifier: DualAuthorityReceiptVerifier | null;
  public readonly blind_classifier: BlindToolApprovalClassifier | null;
  public readonly agent_scopes: readonly string[] | null;
  public readonly non_interactive: boolean;
  private readonly opaScrubber: SecretScrubber;

  public constructor(
    options: {
      controlPlane?: RuntimeControlPlane | null;
      trustLadder?: TrustLadder | null;
      localEngine?: LocalRulePolicyEngine | null;
      opaAdapter?: OpaHttpPolicyAdapter | null;
      receiptVerifier?: DualAuthorityReceiptVerifier | null;
      blindClassifier?: BlindToolApprovalClassifier | null;
      agentScopes?: readonly string[] | null;
      nonInteractive?: boolean;
      opaScrubber?: SecretScrubber | null;
    } = {},
  ) {
    super();
    this.control_plane = options.controlPlane ?? new RuntimeControlPlane();
    this.trust_ladder = options.trustLadder ?? new TrustLadder();
    this.local_engine = options.localEngine ?? new LocalRulePolicyEngine();
    this.opa_adapter = options.opaAdapter ?? null;
    this.receipt_verifier = options.receiptVerifier ?? null;
    this.blind_classifier = options.blindClassifier ?? null;
    this.agent_scopes = options.agentScopes != null ? Object.freeze([...options.agentScopes]) : null;
    this.non_interactive = options.nonInteractive ?? false;
    this.opaScrubber = options.opaScrubber ?? new SecretScrubber();
  }

  public override async onBeforeModelRequest(
    _ctx: RunContext<unknown>,
    request: ModelRequest,
  ): Promise<ModelRequest> {
    this.control_plane.assertModelAllowed();
    return request;
  }

  public override async onPermissionAndHitl(
    ctx: RunContext<unknown>,
    toolReq: ToolExecutionRequest,
  ): Promise<ToolExecutionRequest> {
    const name = toolReq.call.name;
    const tier = toolReq.spec.permission_tier;

    this.control_plane.assertToolAllowed(name, tier);
    this.trust_ladder.assertPermitted(ctx.principal, tier);

    const consecaRaw = ctx.metadata["conseca_allowed_tools"];
    const consecaSet =
      Array.isArray(consecaRaw) || consecaRaw instanceof Set
        ? new Set(Array.from(consecaRaw as Iterable<unknown>, String))
        : null;
    const metaAgentScopes = ctx.metadata["agent_scopes"];
    const effectiveAgentScopes =
      Array.isArray(metaAgentScopes) || metaAgentScopes instanceof Set
        ? Array.from(metaAgentScopes as Iterable<unknown>, String)
        : this.agent_scopes;
    const effectiveNonInteractive =
      typeof ctx.metadata["non_interactive"] === "boolean"
        ? ctx.metadata["non_interactive"]
        : this.non_interactive;

    let decision = this.local_engine.evaluate({
      toolReq,
      principal: ctx.principal,
      consecaAllowedTools: consecaSet,
      agentScopes: effectiveAgentScopes,
      nonInteractive: effectiveNonInteractive,
      turnId: `${ctx.run_id}:${ctx.step}`,
    });

    if (this.opa_adapter !== null) {
      const scrubbedArgs = scrubForOpa(toolReq.call.arguments, this.opaScrubber);
      decision = await this.opa_adapter.evaluateWithLocal({
        ctx,
        localDecision: decision,
        opaInput: {
          tenant_id: ctx.principal.tenant_id,
          user_id: ctx.principal.user_id,
          roles: [...ctx.principal.roles],
          scopes: [...ctx.principal.scopes],
          tool_name: name,
          permission_tier: tier,
          surface: toolReq.surface,
          arguments: scrubbedArgs,
          fides_taint: ctx.metadata["fides_taint"] ?? null,
        },
      });
    }

    if (
      decision.action === PolicyAction.MODIFY_INPUT &&
      decision.modified_arguments != null
    ) {
      const mergedArgs = { ...decision.modified_arguments };
      let nextIdem = toolReq.idempotency_key;
      if (Object.hasOwn(mergedArgs, "idempotency_key")) {
        const rawIdem = mergedArgs["idempotency_key"];
        nextIdem = rawIdem !== undefined && rawIdem !== null ? String(rawIdem) : null;
      }
      const nextReq = createToolExecutionRequest({
        call: createToolCall({
          call_id: toolReq.call.call_id,
          name: toolReq.call.name,
          arguments: mergedArgs,
          provider_raw_args: toolReq.call.provider_raw_args,
        }),
        spec: toolReq.spec,
        idempotency_key: nextIdem,
        surface: toolReq.surface,
        metadata: toolReq.metadata,
      });
      ctx.emitEvent("policy_modified_input", {
        tool_name: name,
        rule_id: decision.rule_id,
        surface: toolReq.surface,
      });
      return nextReq;
    }

    if (decision.action === PolicyAction.DENY) {
      this.trust_ladder.penalize(ctx.principal, 50);
      ctx.emitEvent("policy_denied", {
        tool_name: name,
        rule_id: decision.rule_id,
        surface: toolReq.surface,
      });
      throw new PolicyDeniedError(decision.reason, { ruleId: decision.rule_id });
    }

    if (decision.action === PolicyAction.ASK) {
      const approvalReceipt = toolReq.metadata["approval_receipt"];
      const actionReceipt = toolReq.metadata["action_receipt"];
      if (
        this.receipt_verifier !== null &&
        approvalReceipt instanceof SignedReceipt &&
        actionReceipt instanceof SignedReceipt
      ) {
        const enforceTenant =
          this.receipt_verifier.require_tenant_binding ||
          approvalReceipt.tenant_id !== null ||
          actionReceipt.tenant_id !== null;
        const expectedTicket =
          typeof toolReq.metadata["ticket_id"] === "string"
            ? toolReq.metadata["ticket_id"]
            : null;
        const expectedPlanHash =
          typeof toolReq.metadata["expected_plan_hash"] === "string"
            ? toolReq.metadata["expected_plan_hash"]
            : typeof ctx.metadata["expected_plan_hash"] === "string"
              ? ctx.metadata["expected_plan_hash"]
              : null;
        this.receipt_verifier.verifyAndConsumePair({
          approvalReceipt,
          actionReceipt,
          toolName: name,
          arguments: toolReq.call.arguments,
          expectedTenantId: enforceTenant ? ctx.principal.tenant_id : null,
          expectedTicketId: expectedTicket,
          expectedPlanHash,
        });
        ctx.emitEvent("dual_authority_receipt_verified", {
          tool_name: name,
          approval_id: approvalReceipt.receipt_id,
        });
        return toolReq;
      }

      if (this.blind_classifier !== null) {
        const risk = classifyActionRisk({
          toolName: name,
          permissionTier: tier,
          mutatesWorkspace: toolReq.spec.mutates_workspace,
          isEgress: toolReq.spec.is_egress,
        });
        const blindReq = createBlindApprovalRequest({
          userIntent: String(ctx.metadata["user_intent"] ?? ""),
          toolName: name,
          arguments: { ...toolReq.call.arguments },
          riskLevel: risk,
        });
        const blindDec = this.blind_classifier.evaluate(blindReq);
        if (blindDec.approved) {
          ctx.emitEvent("blind_classifier_approved", {
            tool_name: name,
            risk_level: risk,
            reason: blindDec.reason,
          });
          return toolReq;
        }
        ctx.emitEvent("blind_classifier_blocked", {
          tool_name: name,
          risk_level: risk,
          reason: blindDec.reason,
          tripped_to_default: blindDec.tripped_to_default,
        });
      }

      const digest = sha256Hex({ tool_name: name, arguments: toolReq.call.arguments });
      const ticketId = ctx.env.id_gen.nextId("apv");
      ctx.emitEvent("approval_requested", { tool_name: name, ticket_id: ticketId });
      throw new ApprovalRequiredError(decision.reason, {
        ticketId,
        actionDigest: digest,
      });
    }

    return toolReq;
  }
}
