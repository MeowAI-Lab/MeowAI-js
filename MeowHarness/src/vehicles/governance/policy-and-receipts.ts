/**
 * Vehicle 3B: Shell 7-Level AST, Local+OPA(Shadow), ConSecA, Trust Ladder, JCS+Ed25519 Receipts & Kill Switch.
 */

import crypto, { type KeyObject } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import {
  type BlindApprovalDecision,
  CoreShellAstGuard,
  PrincipalSpoofingError,
  ShellDecision,
  StandardKillSwitchController,
  StandardKillSwitchLevel,
  assertNoPrincipalSpoofing,
  intersectOnBehalfOfScopes,
} from "@meowai/core";

import {
  ApprovalRequiredError,
  PolicyDeniedError,
  ReceiptVerificationError,
} from "../../domain/errors.js";
import { PermissionMode, PermissionTier, type Principal } from "../../domain/models.js";
import {
  type ClockPort,
  SystemClock,
  canonicalJsonBytes,
  sha256Hex,
} from "../../domain/ports.js";
import type { ToolSpec } from "../../domain/protocols.js";
import { isProtectedPath } from "../workspace/fs-and-repomap.js";

export enum KillSwitchLevel {
  NORMAL = "normal",
  TOOL_SHEDDING = "tool_shedding",
  HUMAN_FALLBACK = "human_fallback",
  GLOBAL_KILL = "global_kill",
}

export class RuntimeControlPlane {
  private readonly controller = new StandardKillSwitchController();
  public level: KillSwitchLevel = KillSwitchLevel.NORMAL;
  public reason = "";
  public readonly shed_tools = new Set<string>();
  public readonly shed_lanes = new Set<string>();

  public setLevel(
    level: KillSwitchLevel,
    options: {
      reason?: string;
      updatedBy?: string;
      shedTools?: readonly string[];
      shedLanes?: readonly string[];
    } = {},
  ): void {
    this.level = level;
    this.reason = options.reason ?? "";
    if (options.shedTools !== undefined) {
      this.shed_tools.clear();
      for (const t of options.shedTools) {
        if (t.trim()) this.shed_tools.add(t.trim());
      }
    }
    if (options.shedLanes !== undefined) {
      this.shed_lanes.clear();
      for (const l of options.shedLanes) {
        if (l.trim()) this.shed_lanes.add(l.trim());
      }
    }
    const stdLevel =
      level === KillSwitchLevel.GLOBAL_KILL
        ? StandardKillSwitchLevel.GLOBAL_KILL
        : level === KillSwitchLevel.HUMAN_FALLBACK
          ? StandardKillSwitchLevel.DEGRADED_READ_ONLY
          : level === KillSwitchLevel.TOOL_SHEDDING
            ? StandardKillSwitchLevel.TOOL_SHEDDING
            : StandardKillSwitchLevel.NORMAL;
    this.controller.update({
      level: stdLevel,
      reason: this.reason,
      updatedBy: options.updatedBy ?? "ops",
    });
  }

  public applyStandard(
    level: StandardKillSwitchLevel,
    options: {
      reason?: string;
      updatedBy?: string;
      shedTools?: readonly string[];
      shedLanes?: readonly string[];
    } = {},
  ): void {
    this.controller.update({
      level,
      reason: options.reason ?? "",
      updatedBy: options.updatedBy ?? "ops",
    });
    if (options.shedTools !== undefined) {
      this.shed_tools.clear();
      for (const t of options.shedTools) {
        if (t.trim()) this.shed_tools.add(t.trim());
      }
    }
    if (options.shedLanes !== undefined) {
      this.shed_lanes.clear();
      for (const l of options.shedLanes) {
        if (l.trim()) this.shed_lanes.add(l.trim());
      }
    }
    const mapped =
      level === StandardKillSwitchLevel.GLOBAL_KILL
        ? KillSwitchLevel.GLOBAL_KILL
        : level === StandardKillSwitchLevel.DEGRADED_READ_ONLY
          ? KillSwitchLevel.HUMAN_FALLBACK
          : level === StandardKillSwitchLevel.TOOL_SHEDDING
            ? KillSwitchLevel.TOOL_SHEDDING
            : KillSwitchLevel.NORMAL;
    this.level = mapped;
    this.reason = this.controller.state.reason;
  }

  public get standardState(): Record<string, unknown> {
    return {
      ...this.controller.state.toDict(),
      shed_tools: [...this.shed_tools].sort(),
      shed_lanes: [...this.shed_lanes].sort(),
    };
  }

  public restoreAll(): void {
    this.setLevel(KillSwitchLevel.NORMAL, { reason: "" });
    this.shed_tools.clear();
    this.shed_lanes.clear();
  }

  public assertModelAllowed(): void {
    if (this.level === KillSwitchLevel.GLOBAL_KILL) {
      throw new PolicyDeniedError(`Runtime halted (${this.level}): ${this.reason}`, {
        ruleId: "KILL_SWITCH",
      });
    }
  }

  public assertToolAllowed(toolName: string, tier: PermissionTier): void {
    this.assertModelAllowed();
    if (this.shed_tools.has(toolName)) {
      throw new PolicyDeniedError(`Tool '${toolName}' shed.`, { ruleId: "TOOL_SHED" });
    }
    if (
      (this.level === KillSwitchLevel.TOOL_SHEDDING ||
        this.level === KillSwitchLevel.HUMAN_FALLBACK) &&
      tier !== PermissionTier.L0_READ
    ) {
      throw new PolicyDeniedError(
        `Tool Capability Shedding / Degraded Read-Only active: write tool '${toolName}' disabled; L0 reads preserved.`,
        { ruleId: "TOOL_CAPABILITY_SHEDDING" },
      );
    }
  }
}

/**
 * 0-1000 dynamic behavioral trust ladder.
 */
export class TrustLadder {
  private readonly scores = new Map<string, number>();

  private keyOf(principal: Principal): string {
    return `${principal.tenant_id}\0${principal.user_id}`;
  }

  public scoreOf(principal: Principal): number {
    return this.scores.get(this.keyOf(principal)) ?? principal.trust_score;
  }

  public penalize(principal: Principal, delta = 100): number {
    const val = Math.max(0, this.scoreOf(principal) - Math.abs(delta));
    this.scores.set(this.keyOf(principal), val);
    return val;
  }

  public assertPermitted(principal: Principal, tier: PermissionTier): void {
    const sc = this.scoreOf(principal);
    if (sc < 300) {
      throw new PolicyDeniedError("Principal SUSPENDED (trust < 300).", {
        ruleId: "TRUST_SUSPENDED",
      });
    }
    if (sc < 500 && tier !== PermissionTier.L0_READ) {
      throw new PolicyDeniedError("Principal RESTRICTED (trust < 500); write tools blocked.", {
        ruleId: "TRUST_RESTRICTED",
      });
    }
  }
}

export enum PolicyAction {
  ALLOW = "allow",
  ASK = "ask",
  DENY = "deny",
}

export interface PolicyDecision {
  readonly action: PolicyAction;
  readonly rule_id: string;
  readonly reason: string;
  readonly bypass_immune: boolean;
}

export function createPolicyDecision(input: {
  action: PolicyAction;
  rule_id: string;
  reason: string;
  bypass_immune?: boolean;
}): PolicyDecision {
  return Object.freeze({
    action: input.action,
    rule_id: input.rule_id,
    reason: input.reason,
    bypass_immune: input.bypass_immune ?? false,
  });
}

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
]);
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
const DANGEROUS_ENV_EXACT = new Set([
  "PATH",
  "IFS",
  "NODE_OPTIONS",
  "BASH_ENV",
  "ENV",
  "PYTHONPATH",
  "PYTHONSTARTUP",
  "JAVA_TOOL_OPTIONS",
  "GIT_SSH_COMMAND",
  "GIT_EXEC_PATH",
  "GIT_TEMPLATE_DIR",
  "PERL5OPT",
  "RUBYOPT",
]);
const NESTED_SHELL_VERBS = new Set(["sh", "bash", "zsh", "dash", "ksh", "csh", "fish", "pwsh"]);
const PRIVILEGE_ESCALATION_VERBS = new Set(["su", "doas", "sudo"]);

function isDangerousEnvName(name: string): boolean {
  const upper = name.toUpperCase();
  return (
    upper.startsWith("LD_") ||
    upper.startsWith("DYLD_") ||
    upper.startsWith("GIT_") ||
    upper.startsWith("PYTHON") ||
    upper.startsWith("NODE_") ||
    upper.startsWith("PERL") ||
    upper.startsWith("RUBY") ||
    DANGEROUS_ENV_EXACT.has(upper)
  );
}

function hasUnquotedRedirect(cmd: string): boolean {
  let inS = false;
  let inD = false;
  for (let i = 0; i < cmd.length; i += 1) {
    const ch = cmd[i]!;
    if (inS) {
      if (ch === "'") inS = false;
      continue;
    }
    if (inD) {
      if (ch === "\\" && i + 1 < cmd.length) {
        i += 1;
        continue;
      }
      if (ch === '"') inD = false;
      continue;
    }
    if (ch === "\\" && i + 1 < cmd.length) {
      i += 1;
      continue;
    }
    if (ch === "'") {
      inS = true;
    } else if (ch === '"') {
      inD = true;
    } else if (ch === ">" || ch === "<") {
      return true;
    }
  }
  return false;
}

function hasUnquotedSubshellParens(cmd: string): boolean {
  let inS = false;
  let inD = false;
  for (let i = 0; i < cmd.length; i += 1) {
    const ch = cmd[i]!;
    if (inS) {
      if (ch === "'") inS = false;
      continue;
    }
    if (inD) {
      if (ch === "\\" && i + 1 < cmd.length) {
        i += 1;
        continue;
      }
      if (ch === '"') inD = false;
      continue;
    }
    if (ch === "\\" && i + 1 < cmd.length) {
      i += 1;
      continue;
    }
    if (ch === "'") {
      inS = true;
    } else if (ch === '"') {
      inD = true;
    } else if (ch === "(" || ch === ")") {
      return true;
    }
  }
  return false;
}

function isSedInplaceFlag(arg: string): boolean {
  if (arg === "--in-place" || arg.startsWith("--in-place=")) return true;
  if (arg.startsWith("-") && !arg.startsWith("--") && arg.length > 1) {
    const flags = arg.slice(1);
    if (flags.startsWith("i")) return true;
    if (/^[A-Za-z]+$/.test(flags) && flags.includes("i")) return true;
    if (/^[nErsuzl]+i/.test(flags)) return true;
  }
  return false;
}

interface ParsedShellToken {
  readonly value: string;
  readonly hasUnquotedGlob: boolean;
  readonly hasExpandableVar: boolean;
  readonly hasAnsiCQuote: boolean;
}

function shlexSplitDetailed(segment: string): ParsedShellToken[] {
  const tokens: ParsedShellToken[] = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;
  let hasToken = false;
  let hasUnquotedGlob = false;
  let hasExpandableVar = false;
  let hasAnsiCQuote = false;

  const isVarStarter = (ch: string | undefined): boolean =>
    ch !== undefined && /[A-Za-z0-9_{?*@#!-]/.test(ch);

  for (let i = 0; i < segment.length; i += 1) {
    const ch = segment[i]!;
    if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      } else {
        current += ch;
      }
    } else if (inDouble) {
      if (ch === "\\") {
        const next = segment[i + 1];
        if (next === undefined) {
          throw new Error("Unclosed escape in double quotes");
        }
        if (next === '"' || next === "\\" || next === "$" || next === "`") {
          current += next;
          i += 1;
        } else {
          current += ch;
        }
      } else if (ch === '"') {
        inDouble = false;
      } else {
        if (ch === "$" && isVarStarter(segment[i + 1])) {
          hasExpandableVar = true;
        }
        current += ch;
      }
    } else if (ch === "$" && (segment[i + 1] === "'" || segment[i + 1] === '"')) {
      hasExpandableVar = true;
      hasAnsiCQuote = true;
      current += ch;
      hasToken = true;
    } else if (ch === "'") {
      inSingle = true;
      hasToken = true;
    } else if (ch === '"') {
      inDouble = true;
      hasToken = true;
    } else if (ch === "\\") {
      const next = segment[i + 1];
      if (next === undefined) {
        throw new Error("Trailing backslash");
      }
      current += next;
      hasToken = true;
      i += 1;
    } else if (/\s/.test(ch)) {
      if (hasToken) {
        tokens.push({ value: current, hasUnquotedGlob, hasExpandableVar, hasAnsiCQuote });
        current = "";
        hasToken = false;
        hasUnquotedGlob = false;
        hasExpandableVar = false;
        hasAnsiCQuote = false;
      }
    } else {
      if (ch === "*" || ch === "?" || ch === "[" || ch === "{" || ch === "}") {
        hasUnquotedGlob = true;
      } else if (ch === "$" && isVarStarter(segment[i + 1])) {
        hasExpandableVar = true;
      } else if (ch === "~" && current === "") {
        hasExpandableVar = true;
      }
      current += ch;
      hasToken = true;
    }
  }

  if (inSingle || inDouble) {
    throw new Error("Unclosed quote");
  }
  if (hasToken) {
    tokens.push({ value: current, hasUnquotedGlob, hasExpandableVar, hasAnsiCQuote });
  }
  return tokens;
}

const ENV_OPTION_WITH_ARG = new Set(["-u", "--unset", "-C", "--chdir"]);
const SHELL_WRAPPER_VERBS = new Set([
  "command",
  "exec",
  "nohup",
  "time",
  "nice",
  "stdbuf",
  "timeout",
]);
const WRAPPER_OPTS_WITH_ARG: Readonly<Record<string, ReadonlySet<string>>> = {
  exec: new Set(["-a"]),
  nice: new Set(["-n", "--adjustment"]),
  stdbuf: new Set(["-i", "-o", "-e", "--input", "--output", "--error"]),
  timeout: new Set(["-k", "--kill-after", "-s", "--signal"]),
};
const WRAPPER_SHORT_ARG_FLAGS: Readonly<Record<string, ReadonlySet<string>>> = {
  exec: new Set(["a"]),
  nice: new Set(["n"]),
  stdbuf: new Set(["i", "o", "e"]),
  timeout: new Set(["k", "s"]),
};

function tokenTouchesProtectedPath(tok: string): boolean {
  if (isProtectedPath(tok)) return true;
  const eqIdx = tok.indexOf("=");
  if (eqIdx >= 0 && eqIdx + 1 < tok.length) {
    if (isProtectedPath(tok.slice(eqIdx + 1))) return true;
  }
  // Short-option attached path e.g. `grep -f.env`, `env -C.git`, `cat -b.env`
  if (/^-[A-Za-z](.+)$/.test(tok)) {
    const attached = tok.slice(2);
    if (isProtectedPath(attached)) return true;
  }
  const multiShortMatch = /^-[A-Za-z]+([./~].+)$/.exec(tok);
  if (multiShortMatch && isProtectedPath(multiShortMatch[1]!)) {
    return true;
  }
  return false;
}

/**
 * 7-level compound shell parser blocking quoted .env, 2nd sed -i, env prefix, subshell, redirect & lsof!=ls.
 */
export class ShellAstGuard {
  public readonly allowed_prefixes: readonly string[];
  public readonly block_interactive_commands: boolean;
  public readonly block_readonly_tool_bypass: boolean;
  private readonly coreGuard: CoreShellAstGuard;

  public constructor(options: {
    allowedPrefixes?: readonly string[];
    blockInteractiveCommands?: boolean;
    blockReadonlyToolBypass?: boolean;
  } = {}) {
    this.allowed_prefixes = [...(options.allowedPrefixes ?? [])];
    this.block_interactive_commands = options.blockInteractiveCommands ?? true;
    this.block_readonly_tool_bypass = options.blockReadonlyToolBypass ?? false;
    this.coreGuard = new CoreShellAstGuard({
      allowedReadPrefixes: this.allowed_prefixes.length > 0 ? this.allowed_prefixes : undefined,
      denyNetworkTools: false,
      blockInteractiveCommands: this.block_interactive_commands,
      blockReadonlyToolBypass: this.block_readonly_tool_bypass,
    });
  }

  public static strictAci(options: { allowedPrefixes?: readonly string[] } = {}): ShellAstGuard {
    return new ShellAstGuard({
      allowedPrefixes: options.allowedPrefixes,
      blockInteractiveCommands: true,
      blockReadonlyToolBypass: true,
    });
  }

  private splitCompound(cmd: string): string[] {
    const segs: string[] = [];
    let buf = "";
    let inS = false;
    let inD = false;
    let i = 0;
    while (i < cmd.length) {
      const ch = cmd[i]!;
      if (inS) {
        if (ch === "'") inS = false;
        buf += ch;
        i += 1;
      } else if (inD) {
        if (ch === "\\" && i + 1 < cmd.length) {
          buf += ch + cmd[i + 1]!;
          i += 2;
          continue;
        }
        if (ch === '"') inD = false;
        buf += ch;
        i += 1;
      } else if (ch === "\\" && i + 1 < cmd.length) {
        buf += ch + cmd[i + 1]!;
        i += 2;
      } else if (ch === "'") {
        inS = true;
        buf += ch;
        i += 1;
      } else if (ch === '"') {
        inD = true;
        buf += ch;
        i += 1;
      } else {
        const two = cmd.slice(i, i + 2);
        if (two === "&&" || two === "||") {
          if (buf.trim()) segs.push(buf.trim());
          buf = "";
          i += 2;
          continue;
        }
        if (ch === ";" || ch === "|" || ch === "&" || ch === "\n") {
          if (buf.trim()) segs.push(buf.trim());
          buf = "";
          i += 1;
          continue;
        }
        buf += ch;
        i += 1;
      }
    }
    if (buf.trim()) segs.push(buf.trim());
    return segs;
  }

  public inspectCommand(command: string): PolicyDecision {
    if (
      command.includes("$(") ||
      command.includes("`") ||
      command.includes("<(") ||
      command.includes(">(") ||
      hasUnquotedSubshellParens(command)
    ) {
      return createPolicyDecision({
        action: PolicyAction.DENY,
        rule_id: "SHELL_SUBSHELL_DENY",
        reason: "Subshell or process substitution forbidden.",
        bypass_immune: true,
      });
    }
    if (hasUnquotedRedirect(command)) {
      return createPolicyDecision({
        action: PolicyAction.DENY,
        rule_id: "SHELL_REDIRECT_DENY",
        reason: "Redirect forbidden.",
        bypass_immune: true,
      });
    }

    const coreEval = this.coreGuard.evaluate(command);
    const segs = this.splitCompound(command);
    if (segs.length === 0) {
      return createPolicyDecision({
        action: PolicyAction.DENY,
        rule_id: "SHELL_EMPTY",
        reason: "Empty command.",
      });
    }

    const verdicts: PolicyDecision[] = [];
    for (const seg of segs) {
      let parsedToks: ParsedShellToken[];
      try {
        parsedToks = shlexSplitDetailed(seg);
      } catch {
        return createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "SHELL_PARSE_ERR",
          reason: "Unclosed quote.",
          bypass_immune: true,
        });
      }
      const toks = parsedToks.map((t) => t.value);
      let idx = 0;
      while (idx < toks.length && /^[A-Za-z_][A-Za-z0-9_]*=.*/.test(toks[idx]!)) {
        const assignTok = toks[idx]!;
        const eqIdx = assignTok.indexOf("=");
        const envName = assignTok.slice(0, eqIdx);
        const envVal = assignTok.slice(eqIdx + 1);
        if (isDangerousEnvName(envName)) {
          return createPolicyDecision({
            action: PolicyAction.DENY,
            rule_id: "SHELL_DANGEROUS_ENV",
            reason: `Dangerous environment prefix '${envName}' denied.`,
            bypass_immune: true,
          });
        }
        if (envVal && isProtectedPath(envVal)) {
          return createPolicyDecision({
            action: PolicyAction.DENY,
            rule_id: "SHELL_PROTECTED_PATH",
            reason: `Protected path '${envVal}' in assignment '${envName}'.`,
            bypass_immune: true,
          });
        }
        idx += 1;
      }
      if (idx >= toks.length) {
        // Standalone assignment segment (e.g. `F=foo`) MUST NOT silently get ALLOW!
        verdicts.push(
          createPolicyDecision({
            action: PolicyAction.ASK,
            rule_id: "SHELL_ASSIGNMENT_ASK",
            reason: "Standalone shell variable assignment requires approval.",
          }),
        );
        continue;
      }

      // Unwrap `env [opts] [K=V ...] <cmd>` and shell wrappers (`command`, `exec`, `nohup`, `time`)
      while (idx < toks.length) {
        const curVerb = path.posix.basename(toks[idx]!).toLowerCase();
        if (curVerb === "env") {
          let cursor = idx + 1;
          let endOpts = false;
          let foundWrapped = false;
          while (cursor < toks.length) {
            const a = toks[cursor]!;
            if (!endOpts && (a === "--" || a === "-")) {
              endOpts = true;
              cursor += 1;
              continue;
            }
            if (!endOpts && (a === "-S" || a.startsWith("--split-string"))) {
              const splitPayload = a.startsWith("--split-string=")
                ? a.slice("--split-string=".length)
                : (toks[cursor + 1] ?? "");
              if (splitPayload) {
                const nested = this.inspectCommand(splitPayload);
                if (nested.action === PolicyAction.DENY) {
                  return nested;
                }
              }
              return createPolicyDecision({
                action: PolicyAction.DENY,
                rule_id: "SHELL_ENV_SPLIT_DENY",
                reason: "env -S / --split-string wrapper denied.",
                bypass_immune: true,
              });
            }
            if (!endOpts && ENV_OPTION_WITH_ARG.has(a)) {
              const nextVal = toks[cursor + 1];
              if (nextVal !== undefined && tokenTouchesProtectedPath(nextVal)) {
                return createPolicyDecision({
                  action: PolicyAction.DENY,
                  rule_id: "SHELL_PROTECTED_PATH",
                  reason: `Protected path '${nextVal}' in env option.`,
                  bypass_immune: true,
                });
              }
              cursor += 2;
              continue;
            }
            if (!endOpts && a.startsWith("-") && !a.startsWith("--") && a.length > 1) {
              const shortFlags = a.slice(1);
              if (shortFlags.includes("S")) {
                const sIdx = shortFlags.indexOf("S");
                const inlinePayload = shortFlags.slice(sIdx + 1);
                const splitPayload = inlinePayload || (toks[cursor + 1] ?? "");
                if (splitPayload) {
                  const nested = this.inspectCommand(splitPayload);
                  if (nested.action === PolicyAction.DENY) {
                    return nested;
                  }
                }
                return createPolicyDecision({
                  action: PolicyAction.DENY,
                  rule_id: "SHELL_ENV_SPLIT_DENY",
                  reason: "env -S / --split-string wrapper denied.",
                  bypass_immune: true,
                });
              }
              const argFlagIdx = [...shortFlags].findIndex((f) => f === "u" || f === "C");
              if (argFlagIdx !== -1) {
                const inlineArg = shortFlags.slice(argFlagIdx + 1);
                if (inlineArg.length > 0) {
                  if (tokenTouchesProtectedPath(inlineArg)) {
                    return createPolicyDecision({
                      action: PolicyAction.DENY,
                      rule_id: "SHELL_PROTECTED_PATH",
                      reason: `Protected path '${inlineArg}' in env option.`,
                      bypass_immune: true,
                    });
                  }
                  cursor += 1;
                } else {
                  const nextVal = toks[cursor + 1];
                  if (nextVal !== undefined && tokenTouchesProtectedPath(nextVal)) {
                    return createPolicyDecision({
                      action: PolicyAction.DENY,
                      rule_id: "SHELL_PROTECTED_PATH",
                      reason: `Protected path '${nextVal}' in env option.`,
                      bypass_immune: true,
                    });
                  }
                  cursor += 2;
                }
                continue;
              }
              cursor += 1;
              continue;
            }
            if (!endOpts && a.startsWith("-")) {
              if (tokenTouchesProtectedPath(a)) {
                return createPolicyDecision({
                  action: PolicyAction.DENY,
                  rule_id: "SHELL_PROTECTED_PATH",
                  reason: `Protected path '${a}' in env option.`,
                  bypass_immune: true,
                });
              }
              cursor += 1;
              continue;
            }
            if (/^[A-Za-z_][A-Za-z0-9_]*=.*/.test(a)) {
              const eqIdx = a.indexOf("=");
              const envName = a.slice(0, eqIdx);
              const envVal = a.slice(eqIdx + 1);
              if (isDangerousEnvName(envName)) {
                return createPolicyDecision({
                  action: PolicyAction.DENY,
                  rule_id: "SHELL_DANGEROUS_ENV",
                  reason: `Dangerous environment prefix '${envName}' denied.`,
                  bypass_immune: true,
                });
              }
              if (envVal && isProtectedPath(envVal)) {
                return createPolicyDecision({
                  action: PolicyAction.DENY,
                  rule_id: "SHELL_PROTECTED_PATH",
                  reason: `Protected path '${envVal}' in env assignment '${envName}'.`,
                  bypass_immune: true,
                });
              }
              cursor += 1;
              continue;
            }
            // Reached the actual wrapped command invoked by `env`
            idx = cursor;
            foundWrapped = true;
            break;
          }
          if (!foundWrapped) {
            break;
          }
          continue;
        }
        if (SHELL_WRAPPER_VERBS.has(curVerb)) {
          let cursor = idx + 1;
          const optsWithArg = WRAPPER_OPTS_WITH_ARG[curVerb];
          const shortArgFlags = WRAPPER_SHORT_ARG_FLAGS[curVerb];
          while (cursor < toks.length && toks[cursor]!.startsWith("-")) {
            const flag = toks[cursor]!;
            if (flag === "--") {
              cursor += 1;
              break;
            }
            if (optsWithArg?.has(flag)) {
              const nextVal = toks[cursor + 1];
              if (nextVal !== undefined && tokenTouchesProtectedPath(nextVal)) {
                return createPolicyDecision({
                  action: PolicyAction.DENY,
                  rule_id: "SHELL_PROTECTED_PATH",
                  reason: `Protected path '${nextVal}' in ${curVerb} option.`,
                  bypass_immune: true,
                });
              }
              cursor += 2;
              continue;
            }
            if (!flag.startsWith("--") && flag.length > 2 && shortArgFlags) {
              const shortChars = flag.slice(1);
              const argIdx = [...shortChars].findIndex((c) => shortArgFlags.has(c));
              if (argIdx !== -1 && argIdx === shortChars.length - 1) {
                const nextVal = toks[cursor + 1];
                if (nextVal !== undefined && tokenTouchesProtectedPath(nextVal)) {
                  return createPolicyDecision({
                    action: PolicyAction.DENY,
                    rule_id: "SHELL_PROTECTED_PATH",
                    reason: `Protected path '${nextVal}' in ${curVerb} option.`,
                    bypass_immune: true,
                  });
                }
                cursor += 2;
                continue;
              }
            }
            cursor += 1;
          }
          if (curVerb === "timeout" && cursor < toks.length) {
            // Skip mandatory positional DURATION argument of `timeout`
            cursor += 1;
          }
          if (cursor < toks.length) {
            idx = cursor;
            continue;
          }
        }
        break;
      }

      const verbRaw = toks[idx]!;
      const verb = path.posix.basename(verbRaw).toLowerCase();
      const args = toks.slice(idx + 1);

      for (const pt of parsedToks) {
        if (pt.hasAnsiCQuote) {
          return createPolicyDecision({
            action: PolicyAction.DENY,
            rule_id: "SHELL_ANSIC_QUOTE_FORBIDDEN",
            reason: "ANSI-C ($'...') or localized ($\"...\") quoting forbidden.",
            bypass_immune: true,
          });
        }
      }

      for (const tok of toks) {
        if (tokenTouchesProtectedPath(tok)) {
          return createPolicyDecision({
            action: PolicyAction.DENY,
            rule_id: "SHELL_PROTECTED_PATH",
            reason: `Protected path '${tok}' in shell command.`,
            bypass_immune: true,
          });
        }
      }
      if (FORBIDDEN_VERBS.has(verb) || verb === "rm" || PRIVILEGE_ESCALATION_VERBS.has(verb)) {
        return createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "SHELL_FORBIDDEN_VERB",
          reason: `Verb '${verb}' denied.`,
          bypass_immune: true,
        });
      }
      if (NESTED_SHELL_VERBS.has(verb)) {
        return createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "NESTED_SHELL_EXEC_DENY",
          reason: `Nested shell interpreter '${verb}' denied.`,
          bypass_immune: true,
        });
      }
      if (verb === "rg" && args.some((a) => a === "--pre" || a.startsWith("--pre="))) {
        return createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "RG_PREPROCESSOR_EXEC",
          reason: "ripgrep --pre preprocessor execution denied.",
          bypass_immune: true,
        });
      }
      if (verb === "git") {
        const sub = args.find((a) => !a.startsWith("-"))?.toLowerCase() ?? "";
        const joined = args.join(" ");
        if (
          (sub === "reset" && args.includes("--hard")) ||
          (sub === "push" && (args.includes("--force") || args.includes("-f") || args.includes("--force-with-lease"))) ||
          (sub === "clean" && args.some((a) => /^-[a-zA-Z]*f/.test(a) || a === "--force")) ||
          (sub === "checkout" && (joined.includes("-- .") || args.includes("-f") || args.includes("--force"))) ||
          (sub === "branch" && args.includes("-D"))
        ) {
          return createPolicyDecision({
            action: PolicyAction.DENY,
            rule_id: "DESTRUCTIVE_GIT_DENY",
            reason: `Destructive git operation '${sub}' denied.`,
            bypass_immune: true,
          });
        }
      }
      if (verb === "sed") {
        for (const a of args) {
          if (a === "--") break;
          if (isSedInplaceFlag(a)) {
            return createPolicyDecision({
              action: PolicyAction.DENY,
              rule_id: "SED_INPLACE_DENY",
              reason: "sed in-place modification denied.",
              bypass_immune: true,
            });
          }
        }
      }

      const hasDynamicExpansion = parsedToks.some(
        (t) => t.hasExpandableVar || t.hasUnquotedGlob,
      );
      const isBareVerb = !verbRaw.includes("/") && !verbRaw.includes("\\");
      const prefixAllowed = this.allowed_prefixes.some((p) => seg === p || seg.startsWith(`${p} `));
      if ((READONLY_VERBS.has(verb) && isBareVerb) || prefixAllowed) {
        if (hasDynamicExpansion) {
          verdicts.push(
            createPolicyDecision({
              action: PolicyAction.ASK,
              rule_id: "SHELL_DYNAMIC_EXPANSION_ASK",
              reason: `Unexpanded shell variable or glob wildcard in '${verb}' requires approval.`,
            }),
          );
        } else {
          verdicts.push(
            createPolicyDecision({
              action: PolicyAction.ALLOW,
              rule_id: "SHELL_RO_ALLOW",
              reason: "Read-only.",
            }),
          );
        }
      } else {
        verdicts.push(
          createPolicyDecision({
            action: PolicyAction.ASK,
            rule_id: "SHELL_ASK",
            reason: `Verb '${verb}' needs approval.`,
          }),
        );
      }
    }

    for (const v of verdicts) {
      if (v.action === PolicyAction.DENY) return v;
    }
    if (coreEval.decision === ShellDecision.DENY) {
      let reasonMsg = `CoreShellAstGuard denied command (${coreEval.reason}).`;
      if (coreEval.reason.startsWith("READONLY_TOOL_BYPASS_FORBIDDEN:")) {
        const parts = coreEval.reason.split(":");
        const suggested = parts[2]?.replace(/^use_/, "") ?? "dedicated ACI read tool";
        reasonMsg = `Shell read-only bypass '${parts[1] ?? ""}' blocked; use dedicated ACI tool '${suggested}' instead.`;
      }
      return createPolicyDecision({
        action: PolicyAction.DENY,
        rule_id: coreEval.reason.split(":")[0]!,
        reason: reasonMsg,
        bypass_immune: true,
      });
    }
    for (const v of verdicts) {
      if (v.action === PolicyAction.ASK) return v;
    }
    return createPolicyDecision({
      action: PolicyAction.ALLOW,
      rule_id: "SHELL_ALL_ALLOW",
      reason: "All segments allowed.",
    });
  }
}

export type OpaEvaluatorFn = (input: Record<string, unknown>) => Promise<PolicyDecision>;

export class OpaPolicyAdapter {
  public readonly mode: "shadow" | "enforce";
  public readonly opa_url: string | null;
  public readonly timeout_ms: number;
  private readonly evaluator: OpaEvaluatorFn | null;
  public readonly shadow_diffs: Array<Record<string, string>> = [];

  public constructor(
    options: {
      mode?: "shadow" | "enforce";
      opaUrl?: string | null;
      timeoutMs?: number;
      evaluator?: OpaEvaluatorFn | null;
    } = {},
  ) {
    this.mode = options.mode ?? "shadow";
    this.opa_url = options.opaUrl ?? null;
    this.timeout_ms = Math.max(100, options.timeoutMs ?? 3000);
    this.evaluator = options.evaluator ?? null;
  }

  private async evaluateHttp(opaInput: Record<string, unknown>): Promise<PolicyDecision> {
    if (!this.opa_url) {
      throw new Error("OPA_URL_NOT_CONFIGURED");
    }
    const resp = await fetch(this.opa_url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({ input: opaInput }),
      redirect: "manual",
      signal: AbortSignal.timeout(this.timeout_ms),
    });
    if (!resp.ok) {
      throw new Error(`OPA HTTP ${resp.status}`);
    }
    const body = (await resp.json()) as { result?: unknown };
    const result = body?.result;
    if (typeof result === "boolean") {
      return createPolicyDecision({
        action: result ? PolicyAction.ALLOW : PolicyAction.DENY,
        rule_id: result ? "OPA_ALLOW" : "OPA_DENY",
        reason: result ? "OPA allowed" : "OPA denied",
      });
    }
    if (result && typeof result === "object" && !Array.isArray(result)) {
      const obj = result as Record<string, unknown>;
      const rawAction = typeof obj["action"] === "string" ? obj["action"].toLowerCase() : null;
      let action: PolicyAction;
      if (rawAction === PolicyAction.ALLOW) {
        action = PolicyAction.ALLOW;
      } else if (rawAction === PolicyAction.ASK) {
        action = PolicyAction.ASK;
      } else if (rawAction === PolicyAction.DENY) {
        action = PolicyAction.DENY;
      } else if (typeof obj["allow"] === "boolean") {
        action = obj["allow"] ? PolicyAction.ALLOW : PolicyAction.DENY;
      } else {
        action = PolicyAction.DENY;
      }
      return createPolicyDecision({
        action,
        rule_id: typeof obj["rule_id"] === "string" ? obj["rule_id"] : `OPA_${action.toUpperCase()}`,
        reason: typeof obj["reason"] === "string" ? obj["reason"] : `OPA decision: ${action}`,
        bypass_immune: Boolean(obj["bypass_immune"]),
      });
    }
    return createPolicyDecision({
      action: PolicyAction.DENY,
      rule_id: "OPA_EMPTY_RESULT_DENY",
      reason: "OPA returned empty or invalid decision payload (fail-closed).",
      bypass_immune: true,
    });
  }

  public async evaluateWithLocal(options: {
    localDecision: PolicyDecision;
    opaInput: Record<string, unknown>;
  }): Promise<PolicyDecision> {
    if (this.evaluator === null && this.opa_url === null) {
      return options.localDecision;
    }
    let opaDec: PolicyDecision;
    try {
      opaDec =
        this.evaluator !== null
          ? await this.evaluator(options.opaInput)
          : await this.evaluateHttp(options.opaInput);
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      if (this.mode === "shadow") {
        this.shadow_diffs.push({
          tool: String(options.opaInput["tool_name"] ?? ""),
          local: options.localDecision.action,
          opa: `error:${errMsg}`,
        });
        return options.localDecision;
      }
      return createPolicyDecision({
        action: PolicyAction.DENY,
        rule_id: "OPA_UNAVAILABLE_DENY",
        reason: `OPA policy endpoint failed closed: ${errMsg}`,
        bypass_immune: true,
      });
    }
    if (this.mode === "shadow") {
      if (opaDec.action !== options.localDecision.action) {
        this.shadow_diffs.push({
          tool: String(options.opaInput["tool_name"] ?? ""),
          local: options.localDecision.action,
          opa: opaDec.action,
        });
      }
      return options.localDecision;
    }
    if (options.localDecision.bypass_immune && options.localDecision.action === PolicyAction.DENY) {
      return options.localDecision;
    }
    return opaDec;
  }
}

export type ReceiptType = "human.approval.v1" | "agent.action.v1";

export interface SignedReceiptInput {
  receipt_type: ReceiptType;
  receipt_id: string;
  key_id: string;
  policy_version: string;
  action_digest: string;
  idempotency_key: string;
  issued_at_utc: Date;
  expires_at_utc: Date;
  parent_approval_ref?: string | null;
  previous_receipt_hash?: string;
  plan_hash?: string | null;
  signature_b64: string;
  inline_public_key_b64?: string | null;
}

export class SignedReceipt {
  public readonly receipt_type: ReceiptType;
  public readonly receipt_id: string;
  public readonly key_id: string;
  public readonly policy_version: string;
  public readonly action_digest: string;
  public readonly idempotency_key: string;
  public readonly issued_at_utc: Date;
  public readonly expires_at_utc: Date;
  public readonly parent_approval_ref: string | null;
  public readonly previous_receipt_hash: string;
  public readonly plan_hash: string | null;
  public readonly signature_b64: string;
  public readonly inline_public_key_b64: string | null;

  public constructor(input: SignedReceiptInput) {
    if (input.action_digest.length !== 64) {
      throw new Error("SignedReceipt action_digest must be 64 hex chars");
    }
    this.receipt_type = input.receipt_type;
    this.receipt_id = input.receipt_id;
    this.key_id = input.key_id;
    this.policy_version = input.policy_version;
    this.action_digest = input.action_digest;
    this.idempotency_key = input.idempotency_key;
    this.issued_at_utc = input.issued_at_utc;
    this.expires_at_utc = input.expires_at_utc;
    this.parent_approval_ref = input.parent_approval_ref ?? null;
    this.previous_receipt_hash = input.previous_receipt_hash ?? "";
    this.plan_hash = input.plan_hash ?? null;
    this.signature_b64 = input.signature_b64;
    this.inline_public_key_b64 = input.inline_public_key_b64 ?? null;
    Object.freeze(this);
  }

  public signableBytes(): Buffer {
    const payload: Record<string, unknown> = {
      receipt_type: this.receipt_type,
      receipt_id: this.receipt_id,
      key_id: this.key_id,
      policy_version: this.policy_version,
      action_digest: this.action_digest,
      idempotency_key: this.idempotency_key,
      issued_at_utc: this.issued_at_utc.toISOString(),
      expires_at_utc: this.expires_at_utc.toISOString(),
      parent_approval_ref: this.parent_approval_ref,
      previous_receipt_hash: this.previous_receipt_hash,
    };
    if (this.plan_hash !== null) {
      payload["plan_hash"] = this.plan_hash;
    }
    return canonicalJsonBytes(payload);
  }

  public receiptHash(): string {
    return sha256Hex(
      Buffer.concat([this.signableBytes(), Buffer.from(this.signature_b64, "utf8")]),
    );
  }
}

export interface Ed25519KeyPair {
  readonly privateKey: KeyObject;
  readonly publicKey: KeyObject;
}

export function generateEd25519KeyPair(): Ed25519KeyPair {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  return { privateKey, publicKey };
}

export class PinnedKeyRegistry {
  public readonly approver_keys: Record<string, KeyObject> = {};
  public readonly agent_keys: Record<string, KeyObject> = {};

  public constructor(
    options: {
      approverKeys?: Record<string, KeyObject>;
      agentKeys?: Record<string, KeyObject>;
    } = {},
  ) {
    Object.assign(this.approver_keys, options.approverKeys ?? {});
    Object.assign(this.agent_keys, options.agentKeys ?? {});
  }
}

export function signReceipt(options: {
  privateKey: KeyObject;
  receiptType: ReceiptType;
  receiptId: string;
  keyId: string;
  policyVersion: string;
  actionDigest: string;
  idempotencyKey: string;
  issuedAtUtc: Date;
  ttlSeconds?: number;
  parentApprovalRef?: string | null;
  previousReceiptHash?: string;
  planHash?: string | null;
}): SignedReceipt {
  const ttlMs = Math.round((options.ttlSeconds ?? 300.0) * 1000);
  const expiresAtUtc = new Date(options.issuedAtUtc.getTime() + ttlMs);
  const draft = new SignedReceipt({
    receipt_type: options.receiptType,
    receipt_id: options.receiptId,
    key_id: options.keyId,
    policy_version: options.policyVersion,
    action_digest: options.actionDigest,
    idempotency_key: options.idempotencyKey,
    issued_at_utc: options.issuedAtUtc,
    expires_at_utc: expiresAtUtc,
    parent_approval_ref: options.parentApprovalRef ?? null,
    previous_receipt_hash: options.previousReceiptHash ?? "",
    plan_hash: options.planHash ?? null,
    signature_b64: "pending",
  });
  const sig = crypto.sign(null, draft.signableBytes(), options.privateKey);
  return new SignedReceipt({
    receipt_type: draft.receipt_type,
    receipt_id: draft.receipt_id,
    key_id: draft.key_id,
    policy_version: draft.policy_version,
    action_digest: draft.action_digest,
    idempotency_key: draft.idempotency_key,
    issued_at_utc: draft.issued_at_utc,
    expires_at_utc: draft.expires_at_utc,
    parent_approval_ref: draft.parent_approval_ref,
    previous_receipt_hash: draft.previous_receipt_hash,
    plan_hash: draft.plan_hash,
    signature_b64: sig.toString("base64"),
  });
}

export class DualAuthorityReceiptVerifier {
  public readonly registry: PinnedKeyRegistry;
  public readonly expected_policy_version: string;
  private readonly clock: ClockPort;
  private readonly consumed = new Set<string>();
  private readonly revokedReceiptIds = new Set<string>();
  private readonly revokedKeyIds = new Set<string>();
  private db: DatabaseSync | null = null;

  public constructor(options: {
    registry: PinnedKeyRegistry;
    expectedPolicyVersion?: string;
    clock?: ClockPort | null;
    sqlitePath?: string | null;
  }) {
    this.registry = options.registry;
    this.expected_policy_version = options.expectedPolicyVersion ?? "1.0";
    this.clock = options.clock ?? new SystemClock();
    if (options.sqlitePath) {
      if (options.sqlitePath !== ":memory:") {
        fs.mkdirSync(path.dirname(path.resolve(options.sqlitePath)), { recursive: true });
      }
      this.db = new DatabaseSync(options.sqlitePath);
      this.db.exec(`
        PRAGMA busy_timeout = 5000;
        CREATE TABLE IF NOT EXISTS consumed_receipt_keys (
          idempotency_key TEXT PRIMARY KEY,
          action_digest TEXT NOT NULL,
          consumed_at_utc TEXT NOT NULL
        );
      `);
    }
  }

  public revokeReceipt(receiptId: string): void {
    this.revokedReceiptIds.add(receiptId);
  }

  public revokeKey(keyId: string): void {
    this.revokedKeyIds.add(keyId);
  }

  public close(): void {
    if (this.db !== null) {
      this.db.close();
      this.db = null;
    }
  }

  public [Symbol.dispose](): void {
    this.close();
  }

  private hasConsumedKey(key: string): boolean {
    if (this.consumed.has(key)) return true;
    if (this.db !== null) {
      const row = this.db
        .prepare("SELECT 1 FROM consumed_receipt_keys WHERE idempotency_key = ?")
        .get(key);
      if (row) {
        this.consumed.add(key);
        return true;
      }
    }
    return false;
  }

  private markConsumedKey(key: string, digest: string): void {
    this.consumed.add(key);
    if (this.db !== null) {
      try {
        this.db
          .prepare(
            "INSERT INTO consumed_receipt_keys(idempotency_key, action_digest, consumed_at_utc) VALUES (?, ?, ?)",
          )
          .run(key, digest, this.clock.nowUtc().toISOString());
      } catch {
        throw new ReceiptVerificationError("Receipt replay blocked (durable ledger)", {
          errorCode: "REPLAY",
        });
      }
    }
  }

  private verifyOne(
    receipt: SignedReceipt,
    expectedType: ReceiptType,
    expectedDigest: string,
    expectedPlanHash: string | null = null,
  ): void {
    if (receipt.receipt_type !== expectedType) {
      throw new ReceiptVerificationError("Receipt type mismatch", { errorCode: "TYPE_MISMATCH" });
    }
    if (receipt.policy_version !== this.expected_policy_version) {
      throw new ReceiptVerificationError("Stale policy_version", { errorCode: "STALE_POLICY" });
    }
    if (this.revokedReceiptIds.has(receipt.receipt_id)) {
      throw new ReceiptVerificationError(`Receipt '${receipt.receipt_id}' has been revoked.`, {
        errorCode: "RECEIPT_REVOKED",
      });
    }
    if (this.revokedKeyIds.has(receipt.key_id)) {
      throw new ReceiptVerificationError(`Signing key '${receipt.key_id}' has been revoked.`, {
        errorCode: "KEY_REVOKED",
      });
    }
    const nowMs = this.clock.nowUtc().getTime();
    if (
      !Number.isFinite(receipt.issued_at_utc.getTime()) ||
      !Number.isFinite(receipt.expires_at_utc.getTime()) ||
      receipt.expires_at_utc.getTime() <= receipt.issued_at_utc.getTime()
    ) {
      throw new ReceiptVerificationError("Invalid receipt timestamp window", {
        errorCode: "INVALID_TIMESTAMPS",
      });
    }
    if (receipt.issued_at_utc.getTime() > nowMs + 60_000) {
      throw new ReceiptVerificationError("Receipt issued_at_utc is in the future", {
        errorCode: "FUTURE_RECEIPT",
      });
    }
    if (receipt.expires_at_utc.getTime() <= nowMs) {
      throw new ReceiptVerificationError("Receipt expired", { errorCode: "EXPIRED" });
    }
    if (receipt.action_digest !== expectedDigest) {
      throw new ReceiptVerificationError("Action digest mismatch", {
        errorCode: "DIGEST_MISMATCH",
      });
    }
    if (expectedPlanHash !== null && receipt.plan_hash !== expectedPlanHash) {
      throw new ReceiptVerificationError("Plan hash mismatch (TOCTOU)", {
        errorCode: "PLAN_HASH_MISMATCH",
      });
    }
    const pool =
      expectedType === "human.approval.v1"
        ? this.registry.approver_keys
        : this.registry.agent_keys;
    const pub = Object.hasOwn(pool, receipt.key_id) ? pool[receipt.key_id] : undefined;
    if (!pub) {
      throw new ReceiptVerificationError(
        `Key '${receipt.key_id}' not in pinned ${expectedType} registry (forged/Confused Deputy).`,
        { errorCode: "UNPINNED_KEY" },
      );
    }
    const isStdBase64 = /^[A-Za-z0-9+/]+=*$/.test(receipt.signature_b64);
    const isBase64Url = /^[A-Za-z0-9_-]+$/.test(receipt.signature_b64);
    if (!isStdBase64 && !isBase64Url) {
      throw new ReceiptVerificationError("Invalid Ed25519 signature", { errorCode: "BAD_SIG" });
    }
    const sigBuf = Buffer.from(
      receipt.signature_b64,
      isBase64Url && (receipt.signature_b64.includes("-") || receipt.signature_b64.includes("_") || !receipt.signature_b64.includes("="))
        ? "base64url"
        : "base64",
    );
    const ok = crypto.verify(null, receipt.signableBytes(), pub, sigBuf);
    if (!ok) {
      throw new ReceiptVerificationError("Invalid Ed25519 signature", { errorCode: "BAD_SIG" });
    }
  }

  public verifyAndConsume(options: {
    approval: SignedReceipt;
    action: SignedReceipt;
    toolName: string;
    arguments: Record<string, unknown>;
    consume?: boolean;
    expectedPlanHash?: string | null;
  }): void {
    const digest = sha256Hex({ tool_name: options.toolName, arguments: options.arguments });
    const expectedPlan = options.expectedPlanHash ?? null;
    this.verifyOne(options.approval, "human.approval.v1", digest, expectedPlan);
    this.verifyOne(options.action, "agent.action.v1", digest, expectedPlan);
    if (options.action.parent_approval_ref !== options.approval.receipt_id) {
      throw new ReceiptVerificationError("Broken parent_approval_ref chain", {
        errorCode: "BROKEN_CHAIN",
      });
    }
    if (
      options.action.previous_receipt_hash &&
      options.action.previous_receipt_hash !== options.approval.receiptHash()
    ) {
      throw new ReceiptVerificationError("Broken previous_receipt_hash chain", {
        errorCode: "BROKEN_HASH_CHAIN",
      });
    }
    if (options.action.idempotency_key !== options.approval.idempotency_key) {
      throw new ReceiptVerificationError("Idempotency key mismatch", {
        errorCode: "IDEM_MISMATCH",
      });
    }
    if (this.hasConsumedKey(options.action.idempotency_key)) {
      throw new ReceiptVerificationError("Receipt replay blocked", { errorCode: "REPLAY" });
    }
    if (options.consume !== false) {
      this.markConsumedKey(options.action.idempotency_key, digest);
    }
  }
}

/**
 * Unified policy evaluator combining Kill Switch, Trust, Mode, ConSecA, Shell AST, OPA & Receipts.
 */
export class GovernancePolicyEngine {
  public readonly control_plane: RuntimeControlPlane;
  public readonly trust_ladder: TrustLadder;
  public readonly shell_guard: ShellAstGuard;
  public readonly opa: OpaPolicyAdapter | null;
  public readonly receipt_verifier: DualAuthorityReceiptVerifier | null;

  public constructor(
    options: {
      controlPlane?: RuntimeControlPlane | null;
      trustLadder?: TrustLadder | null;
      shellGuard?: ShellAstGuard | null;
      opa?: OpaPolicyAdapter | null;
      receiptVerifier?: DualAuthorityReceiptVerifier | null;
    } = {},
  ) {
    this.control_plane = options.controlPlane ?? new RuntimeControlPlane();
    this.trust_ladder = options.trustLadder ?? new TrustLadder();
    this.shell_guard = options.shellGuard ?? new ShellAstGuard();
    this.opa = options.opa ?? null;
    this.receipt_verifier = options.receiptVerifier ?? null;
  }

  public async authorizeTool(options: {
    spec: ToolSpec;
    arguments: Record<string, unknown>;
    principal: Principal;
    mode: PermissionMode;
    consecaAllowed?: ReadonlySet<string> | null;
    receipts?: readonly [SignedReceipt, SignedReceipt] | null;
    consumeReceipt?: boolean;
    agentScopes?: readonly string[] | null;
    nonInteractive?: boolean;
    userIntent?: string;
    planModeController?: {
      evaluateAutoModeAction(opts: {
        userIntent: string;
        toolName: string;
        arguments: Record<string, unknown>;
        permissionTier: PermissionTier;
        mutatesWorkspace?: boolean;
        isEgress?: boolean;
      }): BlindApprovalDecision;
    } | null;
    expectedPlanHash?: string | null;
  }): Promise<PolicyDecision> {
    const { spec, arguments: args, principal, mode } = options;
    this.control_plane.assertToolAllowed(spec.name, spec.permission_tier);
    this.trust_ladder.assertPermitted(principal, spec.permission_tier);

    // Option A: Fail-Closed anti-spoofing (model MUST NOT forge user_id/tenant_id/org_id in args)
    try {
      assertNoPrincipalSpoofing(args, {
        authenticatedTenantId: principal.tenant_id,
        authenticatedUserId: principal.user_id,
      });
    } catch (err) {
      if (err instanceof PrincipalSpoofingError) {
        this.trust_ladder.penalize(principal, 100);
        throw new PolicyDeniedError(err.message, { ruleId: "PRINCIPAL_SPOOFING_DENIED" });
      }
      throw err;
    }

    if (spec.permission_tier === PermissionTier.L3_FORBIDDEN) {
      throw new PolicyDeniedError(`L3 tool '${spec.name}' unconditionally denied.`, {
        ruleId: "L3_DENY",
      });
    }
    if (
      mode === PermissionMode.PLAN &&
      (spec.permission_tier !== PermissionTier.L0_READ || spec.mutates_workspace)
    ) {
      throw new PolicyDeniedError(`PlanMode physically blocks mutating tool '${spec.name}'.`, {
        ruleId: "PLAN_MODE_DENY",
      });
    }

    // On-Behalf-Of permission intersection (`user_scopes ∩ agent_scopes`)
    const effectiveScopes = intersectOnBehalfOfScopes(principal.scopes, options.agentScopes);
    if (spec.permission_tier !== PermissionTier.L0_READ && !effectiveScopes.includes("write")) {
      throw new PolicyDeniedError(
        `Principal/Agent On-Behalf-Of intersection lacks write scope for '${spec.name}'.`,
        { ruleId: "SCOPE_DENY" },
      );
    }
    if (options.consecaAllowed && !options.consecaAllowed.has(spec.name)) {
      throw new PolicyDeniedError(`Tool '${spec.name}' outside ConSecA intent policy.`, {
        ruleId: "CONSECA_DENY",
      });
    }

    for (const k of ["path", "file_path", "target_path"]) {
      const val = args[k];
      if (typeof val === "string" && isProtectedPath(val)) {
        throw new PolicyDeniedError(`Protected path '${val}' blocked.`, {
          ruleId: "PROTECTED_PATH",
        });
      }
    }

    let decision = createPolicyDecision({
      action: PolicyAction.ALLOW,
      rule_id: "DEFAULT_ALLOW",
      reason: "Permitted.",
    });
    if (spec.permission_tier === PermissionTier.L2_HIGH_RISK_WRITE) {
      if (mode === PermissionMode.BYPASS_PERMISSIONS && !spec.bypass_immune) {
        decision = createPolicyDecision({
          action: PolicyAction.ALLOW,
          rule_id: "BYPASS_SANDBOX_ALLOW",
          reason: "Sandbox bypass.",
        });
      } else if (
        mode === PermissionMode.ACCEPT_EDITS &&
        (spec.name === "edit_file" || spec.name === "apply_patch" || spec.name === "write_file")
      ) {
        decision = createPolicyDecision({
          action: PolicyAction.ALLOW,
          rule_id: "ACCEPT_EDITS_ALLOW",
          reason: "acceptEdits.",
        });
      } else if (mode === PermissionMode.AUTO && options.planModeController) {
        const verdict = options.planModeController.evaluateAutoModeAction({
          userIntent: options.userIntent ?? "",
          toolName: spec.name,
          arguments: args,
          permissionTier: spec.permission_tier,
          mutatesWorkspace: spec.mutates_workspace,
          isEgress: spec.is_egress,
        });
        decision = verdict.approved
          ? createPolicyDecision({
              action: PolicyAction.ALLOW,
              rule_id: "AUTO_BLIND_CLASSIFIER_ALLOW",
              reason: verdict.reason,
            })
          : createPolicyDecision({
              action: PolicyAction.ASK,
              rule_id: verdict.tripped_to_default
                ? "AUTO_BLIND_CLASSIFIER_TRIPPED"
                : "AUTO_BLIND_CLASSIFIER_ASK",
              reason: verdict.reason,
            });
      } else {
        decision = createPolicyDecision({
          action: PolicyAction.ASK,
          rule_id: "L2_ASK",
          reason: "L2 write requires approval.",
        });
      }
    }
    if (typeof args["command"] === "string") {
      const shellDecision = this.shell_guard.inspectCommand(args["command"]);
      if (spec.permission_tier === PermissionTier.L2_HIGH_RISK_WRITE) {
        // P0-17: shell_guard may ONLY escalate an L2 tool to DENY; it can NEVER downgrade L2_ASK to ALLOW!
        if (shellDecision.action === PolicyAction.DENY) {
          decision = shellDecision;
        }
      } else {
        decision = shellDecision;
      }
    }

    if (this.opa !== null) {
      decision = await this.opa.evaluateWithLocal({
        localDecision: decision,
        opaInput: {
          tool_name: spec.name,
          tier: spec.permission_tier,
          user_id: principal.user_id,
        },
      });
    }

    if (decision.action === PolicyAction.DENY) {
      this.trust_ladder.penalize(principal, 50);
      throw new PolicyDeniedError(decision.reason, { ruleId: decision.rule_id });
    }

    if (decision.action === PolicyAction.ASK) {
      if (mode === PermissionMode.DONT_ASK || options.nonInteractive) {
        throw new PolicyDeniedError(
          `Non-interactive/headless mode auto-denied '${spec.name}' (never waits for stdin).`,
          {
            ruleId:
              mode === PermissionMode.DONT_ASK
                ? "DONT_ASK_DENY"
                : "NON_INTERACTIVE_APPROVAL_DENY",
          },
        );
      }
      if (options.receipts && this.receipt_verifier !== null) {
        this.receipt_verifier.verifyAndConsume({
          approval: options.receipts[0],
          action: options.receipts[1],
          toolName: spec.name,
          arguments: args,
          consume: options.consumeReceipt ?? true,
          expectedPlanHash: options.expectedPlanHash ?? null,
        });
        return createPolicyDecision({
          action: PolicyAction.ALLOW,
          rule_id: "RECEIPT_VERIFIED",
          reason: "Dual-authority receipt valid.",
        });
      }
      throw new ApprovalRequiredError(decision.reason, {
        ticketId: `apv_${spec.name}`,
        actionDigest: sha256Hex({ tool_name: spec.name, arguments: args }),
      });
    }

    return decision;
  }
}
