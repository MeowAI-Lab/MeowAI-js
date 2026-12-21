/**
 * Slot 4: OPA (Local + HTTP/Shadow), Shell AST, 0-1000 Trust Ladder, JCS+Ed25519 Receipts & Kill Switch.
 */

import crypto, { type KeyObject } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import {
  ApprovalRequiredError,
  PolicyDeniedError,
  ReceiptVerificationError,
} from "../../domain/errors.js";
import { PermissionTier, type Principal } from "../../domain/models.js";
import {
  type ClockPort,
  SystemClock,
  canonicalJsonBytes,
  sha256Hex,
} from "../../domain/ports.js";
import { BaseCapability } from "../bus.js";
import type { ModelRequest, RunContext, ToolExecutionRequest } from "../context.js";

export enum KillSwitchLevel {
  NORMAL = "normal",
  TOOL_SHEDDING = "tool_shedding",
  HUMAN_FALLBACK = "human_fallback",
  GLOBAL_KILL = "global_kill",
}

export class RuntimeControlPlane {
  public level: KillSwitchLevel = KillSwitchLevel.NORMAL;
  public readonly shed_tools = new Set<string>();
  public reason = "";

  public setLevel(level: KillSwitchLevel, options: { reason?: string } = {}): void {
    this.level = level;
    this.reason = options.reason ?? "";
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

export class TrustLadder {
  private readonly scores: Map<string, number>;

  public constructor(initialScores?: Record<string, number> | null) {
    this.scores = new Map(Object.entries(initialScores ?? {}));
  }

  public scoreOf(principal: Principal): number {
    return this.scores.get(principal.user_id) ?? principal.trust_score;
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
    this.scores.set(principal.user_id, nextScore);
    return nextScore;
  }

  public reward(principal: Principal, delta = 20): number {
    const nextScore = Math.min(1000, this.scoreOf(principal) + Math.abs(delta));
    this.scores.set(principal.user_id, nextScore);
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

const PROTECTED_GLOBS: readonly string[] = [
  ".env",
  ".env.*",
  "*.pem",
  "id_rsa*",
  ".git",
  ".git/*",
  "**/.git/**",
];

const FORBIDDEN_VERBS = new Set(["sudo", "mkfs", "dd", "shutdown", "reboot", "chmod"]);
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

export function fnmatch(text: string, pattern: string): boolean {
  let regexStr = "^";
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i]!;
    if (ch === "*") {
      regexStr += ".*";
    } else if (ch === "?") {
      regexStr += ".";
    } else if (ch === "[") {
      let j = i + 1;
      if (j < pattern.length && pattern[j] === "!") j += 1;
      if (j < pattern.length && pattern[j] === "]") j += 1;
      while (j < pattern.length && pattern[j] !== "]") j += 1;
      if (j >= pattern.length) {
        regexStr += "\\[";
      } else {
        let cls = pattern.slice(i + 1, j);
        const negated = cls.startsWith("!");
        if (negated) {
          cls = cls.slice(1);
        }
        cls = cls.replace(/\\/g, "\\\\").replace(/\[/g, "\\[");
        if (negated) {
          cls = `^${cls}`;
        } else if (cls.startsWith("^")) {
          cls = `\\^${cls.slice(1)}`;
        }
        regexStr += `[${cls}]`;
        i = j;
      }
    } else if (/[.+^${}()|\\[\]]/.test(ch)) {
      regexStr += `\\${ch}`;
    } else {
      regexStr += ch;
    }
  }
  regexStr += "$";
  return new RegExp(regexStr, "s").test(text);
}

function resolveCanonicalPath(target: string): string {
  const abs = path.resolve(target);
  try {
    return fs.realpathSync(abs);
  } catch {
    // Walk up until an existing parent is found, then append remaining segments.
    const parts: string[] = [];
    let cur = abs;
    while (true) {
      try {
        const realParent = fs.realpathSync(cur);
        return parts.length > 0 ? path.join(realParent, ...parts.reverse()) : realParent;
      } catch {
        const parent = path.dirname(cur);
        if (parent === cur) return abs;
        parts.push(path.basename(cur));
        cur = parent;
      }
    }
  }
}

export function assertPathContained(root: string, candidate: string): string {
  const rootResolved = resolveCanonicalPath(root);
  const combined = path.isAbsolute(candidate) ? candidate : path.join(rootResolved, candidate);
  const resolved = resolveCanonicalPath(combined);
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
  const basename = path.posix.basename(normalized);
  for (const glob of [...PROTECTED_GLOBS, ...extraGlobs]) {
    if (
      fnmatch(normalized, glob) ||
      fnmatch(basename, glob) ||
      `/${normalized}/`.includes("/.git/")
    ) {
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
  let inDouble = false;

  for (let i = 0; i < segment.length; i += 1) {
    const ch = segment[i]!;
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
        if (nxt === '"' || nxt === "\\" || nxt === "$" || nxt === "`") {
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
    if (ch === "'") {
      inSingle = true;
      hasToken = true;
    } else if (ch === '"') {
      inDouble = true;
      hasToken = true;
    } else if (ch === "\\") {
      if (i + 1 >= segment.length) {
        throw new Error("Trailing escape in shell command");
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

  if (inSingle || inDouble) {
    throw new Error("Unclosed quote in shell command");
  }
  if (hasToken) {
    tokens.push(current);
  }
  return tokens;
}

export class ShellAstGuard {
  public readonly allowed_prefixes: readonly string[];

  public constructor(options: { allowedPrefixes?: readonly string[] } = {}) {
    this.allowed_prefixes = Object.freeze([...(options.allowedPrefixes ?? [])]);
  }

  public splitCompoundSegments(command: string): string[] {
    const segments: string[] = [];
    let buf = "";
    let inSingle = false;
    let inDouble = false;
    let i = 0;
    const n = command.length;
    while (i < n) {
      const ch = command[i]!;
      if (ch === "'" && !inDouble) {
        inSingle = !inSingle;
        buf += ch;
        i += 1;
      } else if (ch === '"' && !inSingle) {
        inDouble = !inDouble;
        buf += ch;
        i += 1;
      } else if (!inSingle && !inDouble) {
        const two = command.slice(i, i + 2);
        if (two === "&&" || two === "||") {
          const seg = buf.trim();
          if (seg) segments.push(seg);
          buf = "";
          i += 2;
          continue;
        }
        if (ch === ";" || ch === "|" || ch === "\n") {
          const seg = buf.trim();
          if (seg) segments.push(seg);
          buf = "";
          i += 1;
          continue;
        }
        buf += ch;
        i += 1;
      } else {
        buf += ch;
        i += 1;
      }
    }
    const tail = buf.trim();
    if (tail) segments.push(tail);
    return segments;
  }

  public inspectCommand(command: string): PolicyDecision {
    if (command.includes("$(") || command.includes("`")) {
      return createPolicyDecision({
        action: PolicyAction.DENY,
        rule_id: "SHELL_SUBSHELL_DENY",
        reason: "Command substitution ($(...) or backticks) is forbidden.",
        bypass_immune: true,
      });
    }
    if (/(?:^|\s)[12]?>>?\s*[^\s]+/.test(command)) {
      return createPolicyDecision({
        action: PolicyAction.DENY,
        rule_id: "SHELL_REDIRECT_DENY",
        reason: "Output shell redirection is forbidden; use controlled workspace write tools.",
        bypass_immune: true,
      });
    }

    const segments = this.splitCompoundSegments(command);
    if (segments.length === 0) {
      return createPolicyDecision({
        action: PolicyAction.DENY,
        rule_id: "SHELL_EMPTY",
        reason: "Empty command rejected.",
      });
    }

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
      while (idx < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=.*/.test(tokens[idx]!)) {
        idx += 1;
      }
      if (idx >= tokens.length) continue;

      const verb = path.posix.basename(tokens[idx]!.replace(/\\/g, "/")).toLowerCase();
      const args = tokens.slice(idx + 1);

      for (const arg of args) {
        if (isProtectedPath(arg)) {
          return createPolicyDecision({
            action: PolicyAction.DENY,
            rule_id: "PROTECTED_PATH_IN_SHELL",
            reason: `Shell command references protected path '${arg}'.`,
            bypass_immune: true,
          });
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
      if (verb === "sed" && args.some((a) => a.startsWith("-i"))) {
        return createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "SED_INPLACE_DENY",
          reason: "In-place 'sed -i' bypasses controlled file editor.",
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
      if (DESTRUCTIVE_VERBS.has(verb)) {
        verdicts.push(
          createPolicyDecision({
            action: PolicyAction.ASK,
            rule_id: "SHELL_MUTATING_ASK",
            reason: `Potentially mutating verb '${verb}' requires explicit approval.`,
          }),
        );
      } else if (
        READONLY_VERBS.has(verb) ||
        this.allowed_prefixes.some((pref) => seg === pref || seg.startsWith(`${pref} `))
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
            rule_id: "SHELL_UNKNOWN_VERB_ASK",
            reason: `Unclassified shell verb '${verb}' defaults to ASK (fail-closed).`,
          }),
        );
      }
    }

    for (const v of verdicts) {
      if (v.action === PolicyAction.DENY) return v;
    }
    for (const v of verdicts) {
      if (v.action === PolicyAction.ASK) return v;
    }
    return createPolicyDecision({
      action: PolicyAction.ALLOW,
      rule_id: "SHELL_ALL_ALLOW",
      reason: "All compound segments permitted.",
    });
  }
}

export class LocalRulePolicyEngine {
  public readonly shell_guard: ShellAstGuard;
  public readonly deny_tools: Set<string>;
  public readonly ask_tools: Set<string>;
  public interactive: boolean;
  public readonly workspace_root: string | null;

  public constructor(
    options: {
      shellGuard?: ShellAstGuard | null;
      denyTools?: Iterable<string>;
      askTools?: Iterable<string>;
      interactive?: boolean;
      workspaceRoot?: string | null;
    } = {},
  ) {
    this.shell_guard = options.shellGuard ?? new ShellAstGuard();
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
    this.interactive = options.interactive ?? true;
    this.workspace_root = options.workspaceRoot ?? null;
  }

  public static fromHookConfig(
    configPath: string,
    options: { interactive?: boolean; workspaceRoot?: string | null } = {},
  ): LocalRulePolicyEngine {
    const raw = JSON.parse(fs.readFileSync(configPath, "utf8")) as {
      rules?: Array<{ action?: string; tool_names?: string[] }>;
    };
    const askTools = new Set<string>();
    const denyTools = new Set<string>();
    for (const rule of raw.rules ?? []) {
      for (const t of rule.tool_names ?? []) {
        if (rule.action === "ask") askTools.add(String(t));
        else if (rule.action === "deny") denyTools.add(String(t));
      }
    }
    return new LocalRulePolicyEngine({
      denyTools,
      askTools,
      interactive: options.interactive ?? true,
      workspaceRoot: options.workspaceRoot ?? null,
    });
  }

  public evaluate(options: {
    toolReq: ToolExecutionRequest;
    principal: Principal;
    consecaAllowedTools?: ReadonlySet<string> | null;
  }): PolicyDecision {
    const { toolReq, principal, consecaAllowedTools } = options;
    const name = toolReq.call.name;
    const tier = toolReq.spec.permission_tier;
    const args = toolReq.call.arguments;

    if (tier === PermissionTier.L3_FORBIDDEN || this.deny_tools.has(name)) {
      return createPolicyDecision({
        action: PolicyAction.DENY,
        rule_id: "L3_FORBIDDEN_DENY",
        reason: `Tool '${name}' is unconditionally denied.`,
        bypass_immune: true,
      });
    }

    if (
      tier !== PermissionTier.L0_READ &&
      !principal.scopes.includes("write") &&
      !principal.roles.includes("admin")
    ) {
      return createPolicyDecision({
        action: PolicyAction.DENY,
        rule_id: "SCOPE_INTERSECTION_DENY",
        reason: `Principal '${principal.user_id}' lacks write scope for '${name}'.`,
        bypass_immune: true,
      });
    }

    if (consecaAllowedTools != null && !consecaAllowedTools.has(name)) {
      return createPolicyDecision({
        action: PolicyAction.DENY,
        rule_id: "CONSECA_INTENT_DENY",
        reason: `Tool '${name}' is outside ConSecA per-turn least-privilege policy.`,
      });
    }

    for (const key of ["path", "file_path", "target_path"] as const) {
      const val = args[key];
      if (typeof val === "string") {
        if (isProtectedPath(val)) {
          return createPolicyDecision({
            action: PolicyAction.DENY,
            rule_id: "PROTECTED_PATH_DENY",
            reason: `Protected path '${val}' cannot be accessed.`,
            bypass_immune: true,
          });
        }
        if (this.workspace_root !== null) {
          assertPathContained(this.workspace_root, val);
        }
      }
    }

    const command = args["command"];
    if (typeof command === "string") {
      const shellDecision = this.shell_guard.inspectCommand(command);
      if (shellDecision.action !== PolicyAction.ALLOW) {
        if (shellDecision.action === PolicyAction.ASK && !this.interactive) {
          return createPolicyDecision({
            action: PolicyAction.DENY,
            rule_id: "NON_INTERACTIVE_AUTO_DENY",
            reason: `Non-interactive run auto-denied ASK: ${shellDecision.reason}`,
          });
        }
        return shellDecision;
      }
    }

    if (tier === PermissionTier.L2_HIGH_RISK_WRITE || this.ask_tools.has(name)) {
      if (!this.interactive) {
        return createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "NON_INTERACTIVE_L2_DENY",
          reason: `Non-interactive run cannot approve L2 tool '${name}' without pre-signed receipt.`,
        });
      }
      return createPolicyDecision({
        action: PolicyAction.ASK,
        rule_id: "L2_APPROVAL_REQUIRED",
        reason: `High-risk tool '${name}' requires dual-authority approval receipt.`,
      });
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
  public readonly shadow_diffs: OpaShadowDiff[] = [];

  public constructor(
    options: {
      mode?: "shadow" | "enforce";
      opaUrl?: string;
      evaluator?: OpaEvaluatorFn | null;
    } = {},
  ) {
    this.mode = options.mode ?? "shadow";
    this.opa_url = options.opaUrl ?? "http://127.0.0.1:8181/v1/data/meowflow/authz";
    this.evaluator = options.evaluator ?? null;
  }

  public async evaluateWithLocal(options: {
    ctx: RunContext<unknown>;
    localDecision: PolicyDecision;
    opaInput: Record<string, unknown>;
  }): Promise<PolicyDecision> {
    if (!this.evaluator) return options.localDecision;
    const opaDecision = await this.evaluator(options.opaInput);
    if (this.mode === "shadow") {
      if (opaDecision.action !== options.localDecision.action) {
        const diff: OpaShadowDiff = {
          tool_name: String(options.opaInput["tool_name"] ?? ""),
          local_action: options.localDecision.action,
          opa_action: opaDecision.action,
          opa_rule_id: opaDecision.rule_id,
        };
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

function formatUtcIsoCompat(d: Date): string {
  const iso = d.toISOString();
  if (iso.endsWith(".000Z")) {
    return `${iso.slice(0, -5)}+00:00`;
  }
  return iso.replace(/\.(\d{3})Z$/, ".$1000+00:00");
}

export class SignedReceipt {
  public readonly receipt_type: "human.approval.v1" | "agent.action.v1";
  public readonly receipt_id: string;
  public readonly key_id: string;
  public readonly policy_version: string;
  public readonly action_digest: string;
  public readonly idempotency_key: string;
  public readonly issued_at_utc: Date;
  public readonly expires_at_utc: Date;
  public readonly parent_approval_ref: string | null;
  public readonly previous_receipt_hash: string;
  public readonly signature_b64: string;
  public readonly inline_public_key_b64: string | null;

  public constructor(input: {
    receipt_type: "human.approval.v1" | "agent.action.v1";
    receipt_id: string;
    key_id: string;
    policy_version: string;
    action_digest: string;
    idempotency_key: string;
    issued_at_utc: Date;
    expires_at_utc: Date;
    parent_approval_ref?: string | null;
    previous_receipt_hash?: string;
    signature_b64: string;
    inline_public_key_b64?: string | null;
  }) {
    if (!input.receipt_id || !input.key_id || !input.policy_version || !input.idempotency_key) {
      throw new Error("SignedReceipt required fields must be non-empty");
    }
    if (input.action_digest.length !== 64) {
      throw new Error("SignedReceipt action_digest must be a 64-char SHA-256 hex string");
    }
    if (!input.signature_b64) {
      throw new Error("SignedReceipt signature_b64 must be non-empty");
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
    this.signature_b64 = input.signature_b64;
    this.inline_public_key_b64 = input.inline_public_key_b64 ?? null;
    Object.freeze(this);
  }

  public canonicalSignableBytes(): Buffer {
    const payload = {
      receipt_type: this.receipt_type,
      receipt_id: this.receipt_id,
      key_id: this.key_id,
      policy_version: this.policy_version,
      action_digest: this.action_digest,
      idempotency_key: this.idempotency_key,
      issued_at_utc: formatUtcIsoCompat(this.issued_at_utc),
      expires_at_utc: formatUtcIsoCompat(this.expires_at_utc),
      parent_approval_ref: this.parent_approval_ref,
      previous_receipt_hash: this.previous_receipt_hash,
    };
    return canonicalJsonBytes(payload);
  }

  public receiptHash(): string {
    return sha256Hex(
      Buffer.concat([this.canonicalSignableBytes(), Buffer.from(this.signature_b64, "utf8")]),
    );
  }

  public withUpdates(
    updates: Partial<{
      receipt_type: "human.approval.v1" | "agent.action.v1";
      receipt_id: string;
      key_id: string;
      policy_version: string;
      action_digest: string;
      idempotency_key: string;
      issued_at_utc: Date;
      expires_at_utc: Date;
      parent_approval_ref: string | null;
      previous_receipt_hash: string;
      signature_b64: string;
      inline_public_key_b64: string | null;
    }>,
  ): SignedReceipt {
    return new SignedReceipt({
      receipt_type: updates.receipt_type ?? this.receipt_type,
      receipt_id: updates.receipt_id ?? this.receipt_id,
      key_id: updates.key_id ?? this.key_id,
      policy_version: updates.policy_version ?? this.policy_version,
      action_digest: updates.action_digest ?? this.action_digest,
      idempotency_key: updates.idempotency_key ?? this.idempotency_key,
      issued_at_utc: updates.issued_at_utc ?? this.issued_at_utc,
      expires_at_utc: updates.expires_at_utc ?? this.expires_at_utc,
      parent_approval_ref:
        updates.parent_approval_ref !== undefined
          ? updates.parent_approval_ref
          : this.parent_approval_ref,
      previous_receipt_hash: updates.previous_receipt_hash ?? this.previous_receipt_hash,
      signature_b64: updates.signature_b64 ?? this.signature_b64,
      inline_public_key_b64:
        updates.inline_public_key_b64 !== undefined
          ? updates.inline_public_key_b64
          : this.inline_public_key_b64,
    });
  }
}

export function generateEd25519KeyPair(): {
  privateKey: KeyObject;
  publicKey: KeyObject;
} {
  return crypto.generateKeyPairSync("ed25519");
}

export class PinnedKeyRegistry {
  public readonly approver_keys = new Map<string, KeyObject>();
  public readonly agent_keys = new Map<string, KeyObject>();

  public registerApproverKey(keyId: string, publicKey: KeyObject): void {
    this.approver_keys.set(keyId, publicKey);
  }

  public registerAgentKey(keyId: string, publicKey: KeyObject): void {
    this.agent_keys.set(keyId, publicKey);
  }
}

export function signReceipt(options: {
  privateKey: KeyObject;
  receiptType: "human.approval.v1" | "agent.action.v1";
  receiptId: string;
  keyId: string;
  policyVersion: string;
  actionDigest: string;
  idempotencyKey: string;
  issuedAtUtc: Date;
  ttlSeconds?: number;
  parentApprovalRef?: string | null;
  previousReceiptHash?: string;
}): SignedReceipt {
  const ttl = options.ttlSeconds ?? 300.0;
  const unsigned = new SignedReceipt({
    receipt_type: options.receiptType,
    receipt_id: options.receiptId,
    key_id: options.keyId,
    policy_version: options.policyVersion,
    action_digest: options.actionDigest,
    idempotency_key: options.idempotencyKey,
    issued_at_utc: options.issuedAtUtc,
    expires_at_utc: new Date(options.issuedAtUtc.getTime() + ttl * 1000),
    parent_approval_ref: options.parentApprovalRef ?? null,
    previous_receipt_hash: options.previousReceiptHash ?? "",
    signature_b64: "pending",
  });
  const sig = crypto.sign(null, unsigned.canonicalSignableBytes(), options.privateKey);
  return unsigned.withUpdates({ signature_b64: sig.toString("base64") });
}

export class DualAuthorityReceiptVerifier {
  public readonly registry: PinnedKeyRegistry;
  public readonly expected_policy_version: string;
  private readonly clock: ClockPort;
  private readonly consumedIdempotencyKeys = new Set<string>();

  public constructor(options: {
    registry: PinnedKeyRegistry;
    expectedPolicyVersion?: string;
    clock?: ClockPort | null;
  }) {
    this.registry = options.registry;
    this.expected_policy_version = options.expectedPolicyVersion ?? "1.0";
    this.clock = options.clock ?? new SystemClock();
  }

  private verifySingle(
    receipt: SignedReceipt,
    options: {
      expectedType: "human.approval.v1" | "agent.action.v1";
      expectedActionDigest: string;
    },
  ): void {
    if (receipt.receipt_type !== options.expectedType) {
      throw new ReceiptVerificationError(
        `Expected receipt_type='${options.expectedType}', got '${receipt.receipt_type}'`,
        { errorCode: "RECEIPT_TYPE_MISMATCH" },
      );
    }
    if (receipt.policy_version !== this.expected_policy_version) {
      throw new ReceiptVerificationError(
        `Stale policy_version '${receipt.policy_version}' != '${this.expected_policy_version}'`,
        { errorCode: "STALE_POLICY_VERSION" },
      );
    }
    const now = this.clock.nowUtc();
    if (receipt.expires_at_utc.getTime() <= now.getTime()) {
      throw new ReceiptVerificationError(
        `Receipt '${receipt.receipt_id}' expired at ${receipt.expires_at_utc.toISOString()}`,
        { errorCode: "RECEIPT_EXPIRED" },
      );
    }
    if (receipt.action_digest !== options.expectedActionDigest) {
      throw new ReceiptVerificationError(
        "Action digest substitution detected: receipt digest does not match execution payload.",
        { errorCode: "ACTION_DIGEST_MISMATCH" },
      );
    }
    const keyPool =
      options.expectedType === "human.approval.v1"
        ? this.registry.approver_keys
        : this.registry.agent_keys;
    const pinnedKey = keyPool.get(receipt.key_id);
    if (!pinnedKey) {
      throw new ReceiptVerificationError(
        `Key '${receipt.key_id}' is not pinned in ${options.expectedType} registry (forged or Confused Deputy rejected).`,
        { errorCode: "UNPINNED_OR_CONFUSED_KEY" },
      );
    }

    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(receipt.signature_b64)) {
      throw new ReceiptVerificationError(
        `Ed25519 signature verification failed for receipt '${receipt.receipt_id}'`,
        { errorCode: "INVALID_SIGNATURE" },
      );
    }
    const sigBytes = Buffer.from(receipt.signature_b64, "base64");
    const verified =
      sigBytes.length === 64 &&
      crypto.verify(null, receipt.canonicalSignableBytes(), pinnedKey, sigBytes);
    if (!verified) {
      throw new ReceiptVerificationError(
        `Ed25519 signature verification failed for receipt '${receipt.receipt_id}'`,
        { errorCode: "INVALID_SIGNATURE" },
      );
    }
  }

  public verifyAndConsumePair(options: {
    approvalReceipt: SignedReceipt;
    actionReceipt: SignedReceipt;
    toolName: string;
    arguments: Record<string, unknown>;
  }): void {
    const expectedDigest = sha256Hex({
      tool_name: options.toolName,
      arguments: options.arguments,
    });
    this.verifySingle(options.approvalReceipt, {
      expectedType: "human.approval.v1",
      expectedActionDigest: expectedDigest,
    });
    this.verifySingle(options.actionReceipt, {
      expectedType: "agent.action.v1",
      expectedActionDigest: expectedDigest,
    });
    if (options.actionReceipt.parent_approval_ref !== options.approvalReceipt.receipt_id) {
      throw new ReceiptVerificationError(
        "agent.action.v1 parent_approval_ref does not match human.approval.v1 receipt_id",
        { errorCode: "BROKEN_APPROVAL_CHAIN" },
      );
    }
    if (options.actionReceipt.idempotency_key !== options.approvalReceipt.idempotency_key) {
      throw new ReceiptVerificationError(
        "Idempotency key mismatch between approval and action receipts",
        { errorCode: "IDEMPOTENCY_KEY_MISMATCH" },
      );
    }
    if (this.consumedIdempotencyKeys.has(options.actionReceipt.idempotency_key)) {
      throw new ReceiptVerificationError(
        `Receipt idempotency_key '${options.actionReceipt.idempotency_key}' already consumed (replay blocked).`,
        { errorCode: "RECEIPT_REPLAY" },
      );
    }
    this.consumedIdempotencyKeys.add(options.actionReceipt.idempotency_key);
  }
}

export class PolicyAuthzCapability extends BaseCapability {
  public override readonly capability_id = "policy_authz";
  public override readonly runs_after = ["security_guardrails"] as const;
  public override readonly runs_before = ["context_compaction", "budget_and_loop"] as const;

  public readonly control_plane: RuntimeControlPlane;
  public readonly trust_ladder: TrustLadder;
  public readonly local_engine: LocalRulePolicyEngine;
  public readonly opa_adapter: OpaHttpPolicyAdapter | null;
  public readonly receipt_verifier: DualAuthorityReceiptVerifier | null;

  public constructor(
    options: {
      controlPlane?: RuntimeControlPlane | null;
      trustLadder?: TrustLadder | null;
      localEngine?: LocalRulePolicyEngine | null;
      opaAdapter?: OpaHttpPolicyAdapter | null;
      receiptVerifier?: DualAuthorityReceiptVerifier | null;
    } = {},
  ) {
    super();
    this.control_plane = options.controlPlane ?? new RuntimeControlPlane();
    this.trust_ladder = options.trustLadder ?? new TrustLadder();
    this.local_engine = options.localEngine ?? new LocalRulePolicyEngine();
    this.opa_adapter = options.opaAdapter ?? null;
    this.receipt_verifier = options.receiptVerifier ?? null;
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
    let decision = this.local_engine.evaluate({
      toolReq,
      principal: ctx.principal,
      consecaAllowedTools: consecaSet,
    });

    if (this.opa_adapter !== null) {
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
          arguments: toolReq.call.arguments,
        },
      });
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
        this.receipt_verifier.verifyAndConsumePair({
          approvalReceipt,
          actionReceipt,
          toolName: name,
          arguments: toolReq.call.arguments,
        });
        ctx.emitEvent("dual_authority_receipt_verified", {
          tool_name: name,
          approval_id: approvalReceipt.receipt_id,
        });
        return toolReq;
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
