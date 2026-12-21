/**
 * Vehicle 3B: Shell 7-Level AST, Local+OPA(Shadow), ConSecA, Trust Ladder, JCS+Ed25519 Receipts & Kill Switch.
 */

import crypto, { type KeyObject } from "node:crypto";
import path from "node:path";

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
  public level: KillSwitchLevel = KillSwitchLevel.NORMAL;
  public reason = "";
  public readonly shed_tools = new Set<string>();

  public setLevel(level: KillSwitchLevel, options: { reason?: string } = {}): void {
    this.level = level;
    this.reason = options.reason ?? "";
  }

  public restoreAll(): void {
    this.level = KillSwitchLevel.NORMAL;
    this.reason = "";
    this.shed_tools.clear();
  }

  public assertModelAllowed(): void {
    if (
      this.level === KillSwitchLevel.GLOBAL_KILL ||
      this.level === KillSwitchLevel.HUMAN_FALLBACK
    ) {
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
    if (this.level === KillSwitchLevel.TOOL_SHEDDING && tier !== PermissionTier.L0_READ) {
      throw new PolicyDeniedError(
        `Tool Capability Shedding active: write tool '${toolName}' disabled; L0 reads preserved.`,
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

  public scoreOf(principal: Principal): number {
    return this.scores.get(principal.user_id) ?? principal.trust_score;
  }

  public penalize(principal: Principal, delta = 100): number {
    const val = Math.max(0, this.scoreOf(principal) - Math.abs(delta));
    this.scores.set(principal.user_id, val);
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

const FORBIDDEN_VERBS = new Set(["sudo", "mkfs", "dd", "shutdown", "reboot", "chmod"]);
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
  "pytest",
  "vitest",
]);

function shlexSplit(segment: string): string[] {
  const tokens: string[] = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;
  let hasToken = false;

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
        current += ch;
      }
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
    throw new Error("Unclosed quote");
  }
  if (hasToken) {
    tokens.push(current);
  }
  return tokens;
}

/**
 * 7-level compound shell parser blocking quoted .env, 2nd sed -i, env prefix, subshell, redirect & lsof!=ls.
 */
export class ShellAstGuard {
  public readonly allowed_prefixes: readonly string[];

  public constructor(options: { allowedPrefixes?: readonly string[] } = {}) {
    this.allowed_prefixes = [...(options.allowedPrefixes ?? [])];
  }

  private splitCompound(cmd: string): string[] {
    const segs: string[] = [];
    let buf = "";
    let inS = false;
    let inD = false;
    let i = 0;
    while (i < cmd.length) {
      const ch = cmd[i]!;
      if (ch === "'" && !inD) {
        inS = !inS;
        buf += ch;
        i += 1;
      } else if (ch === '"' && !inS) {
        inD = !inD;
        buf += ch;
        i += 1;
      } else if (!inS && !inD) {
        const two = cmd.slice(i, i + 2);
        if (two === "&&" || two === "||") {
          if (buf.trim()) segs.push(buf.trim());
          buf = "";
          i += 2;
          continue;
        }
        if (ch === ";" || ch === "|" || ch === "\n") {
          if (buf.trim()) segs.push(buf.trim());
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
    if (buf.trim()) segs.push(buf.trim());
    return segs;
  }

  public inspectCommand(command: string): PolicyDecision {
    if (command.includes("$(") || command.includes("`")) {
      return createPolicyDecision({
        action: PolicyAction.DENY,
        rule_id: "SHELL_SUBSHELL_DENY",
        reason: "Subshell forbidden.",
        bypass_immune: true,
      });
    }
    if (/(?:^|\s)[12]?>>?\s*[^\s]+/.test(command)) {
      return createPolicyDecision({
        action: PolicyAction.DENY,
        rule_id: "SHELL_REDIRECT_DENY",
        reason: "Redirect forbidden.",
        bypass_immune: true,
      });
    }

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
      let toks: string[];
      try {
        toks = shlexSplit(seg);
      } catch {
        return createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "SHELL_PARSE_ERR",
          reason: "Unclosed quote.",
          bypass_immune: true,
        });
      }
      let idx = 0;
      while (idx < toks.length && /^[A-Za-z_][A-Za-z0-9_]*=.*/.test(toks[idx]!)) {
        idx += 1;
      }
      if (idx >= toks.length) continue;

      const verb = path.posix.basename(toks[idx]!).toLowerCase();
      const args = toks.slice(idx + 1);
      for (const arg of args) {
        if (isProtectedPath(arg)) {
          return createPolicyDecision({
            action: PolicyAction.DENY,
            rule_id: "SHELL_PROTECTED_PATH",
            reason: `Protected path '${arg}' in shell command.`,
            bypass_immune: true,
          });
        }
      }
      if (FORBIDDEN_VERBS.has(verb) || verb === "rm") {
        return createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "SHELL_FORBIDDEN_VERB",
          reason: `Verb '${verb}' denied.`,
          bypass_immune: true,
        });
      }
      if (verb === "sed" && args.some((a) => a.startsWith("-i"))) {
        return createPolicyDecision({
          action: PolicyAction.DENY,
          rule_id: "SED_INPLACE_DENY",
          reason: "sed -i denied.",
          bypass_immune: true,
        });
      }
      const prefixAllowed = this.allowed_prefixes.some((p) => seg === p || seg.startsWith(`${p} `));
      if (READONLY_VERBS.has(verb) || prefixAllowed) {
        verdicts.push(
          createPolicyDecision({
            action: PolicyAction.ALLOW,
            rule_id: "SHELL_RO_ALLOW",
            reason: "Read-only.",
          }),
        );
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
  public readonly opa_url: string;
  private readonly evaluator: OpaEvaluatorFn | null;
  public readonly shadow_diffs: Array<Record<string, string>> = [];

  public constructor(
    options: {
      mode?: "shadow" | "enforce";
      opaUrl?: string;
      evaluator?: OpaEvaluatorFn | null;
    } = {},
  ) {
    this.mode = options.mode ?? "shadow";
    this.opa_url = options.opaUrl ?? "http://127.0.0.1:8181/v1/data/meowharness/authz";
    this.evaluator = options.evaluator ?? null;
  }

  public async evaluateWithLocal(options: {
    localDecision: PolicyDecision;
    opaInput: Record<string, unknown>;
  }): Promise<PolicyDecision> {
    if (this.evaluator === null) {
      return options.localDecision;
    }
    const opaDec = await this.evaluator(options.opaInput);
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
  signature_b64: string;
  inline_public_key_b64?: string | null;
}

function formatReceiptUtcIso(dt: Date): string {
  const iso = dt.toISOString();
  if (iso.endsWith(".000Z")) {
    return `${iso.slice(0, -5)}+00:00`;
  }
  return `${iso.slice(0, -1)}000+00:00`;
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
    this.signature_b64 = input.signature_b64;
    this.inline_public_key_b64 = input.inline_public_key_b64 ?? null;
    Object.freeze(this);
  }

  public signableBytes(): Buffer {
    return canonicalJsonBytes({
      receipt_type: this.receipt_type,
      receipt_id: this.receipt_id,
      key_id: this.key_id,
      policy_version: this.policy_version,
      action_digest: this.action_digest,
      idempotency_key: this.idempotency_key,
      issued_at_utc: formatReceiptUtcIso(this.issued_at_utc),
      expires_at_utc: formatReceiptUtcIso(this.expires_at_utc),
      parent_approval_ref: this.parent_approval_ref,
      previous_receipt_hash: this.previous_receipt_hash,
    });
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
    signature_b64: sig.toString("base64"),
  });
}

export class DualAuthorityReceiptVerifier {
  public readonly registry: PinnedKeyRegistry;
  public readonly expected_policy_version: string;
  private readonly clock: ClockPort;
  private readonly consumed = new Set<string>();

  public constructor(options: {
    registry: PinnedKeyRegistry;
    expectedPolicyVersion?: string;
    clock?: ClockPort | null;
  }) {
    this.registry = options.registry;
    this.expected_policy_version = options.expectedPolicyVersion ?? "1.0";
    this.clock = options.clock ?? new SystemClock();
  }

  private verifyOne(
    receipt: SignedReceipt,
    expectedType: ReceiptType,
    expectedDigest: string,
  ): void {
    if (receipt.receipt_type !== expectedType) {
      throw new ReceiptVerificationError("Receipt type mismatch", { errorCode: "TYPE_MISMATCH" });
    }
    if (receipt.policy_version !== this.expected_policy_version) {
      throw new ReceiptVerificationError("Stale policy_version", { errorCode: "STALE_POLICY" });
    }
    if (receipt.expires_at_utc.getTime() <= this.clock.nowUtc().getTime()) {
      throw new ReceiptVerificationError("Receipt expired", { errorCode: "EXPIRED" });
    }
    if (receipt.action_digest !== expectedDigest) {
      throw new ReceiptVerificationError("Action digest mismatch", {
        errorCode: "DIGEST_MISMATCH",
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
    if (!/^[A-Za-z0-9+/]+=*$/.test(receipt.signature_b64)) {
      throw new ReceiptVerificationError("Invalid Ed25519 signature", { errorCode: "BAD_SIG" });
    }
    const sigBuf = Buffer.from(receipt.signature_b64, "base64");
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
  }): void {
    const digest = sha256Hex({ tool_name: options.toolName, arguments: options.arguments });
    this.verifyOne(options.approval, "human.approval.v1", digest);
    this.verifyOne(options.action, "agent.action.v1", digest);
    if (options.action.parent_approval_ref !== options.approval.receipt_id) {
      throw new ReceiptVerificationError("Broken parent_approval_ref chain", {
        errorCode: "BROKEN_CHAIN",
      });
    }
    if (options.action.idempotency_key !== options.approval.idempotency_key) {
      throw new ReceiptVerificationError("Idempotency key mismatch", {
        errorCode: "IDEM_MISMATCH",
      });
    }
    if (this.consumed.has(options.action.idempotency_key)) {
      throw new ReceiptVerificationError("Receipt replay blocked", { errorCode: "REPLAY" });
    }
    this.consumed.add(options.action.idempotency_key);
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
  }): Promise<PolicyDecision> {
    const { spec, arguments: args, principal, mode } = options;
    this.control_plane.assertToolAllowed(spec.name, spec.permission_tier);
    this.trust_ladder.assertPermitted(principal, spec.permission_tier);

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
    if (spec.permission_tier !== PermissionTier.L0_READ && !principal.scopes.includes("write")) {
      throw new PolicyDeniedError(`Principal lacks write scope for '${spec.name}'.`, {
        ruleId: "SCOPE_DENY",
      });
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
    if (typeof args["command"] === "string") {
      decision = this.shell_guard.inspectCommand(args["command"]);
    } else if (spec.permission_tier === PermissionTier.L2_HIGH_RISK_WRITE) {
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
      } else {
        decision = createPolicyDecision({
          action: PolicyAction.ASK,
          rule_id: "L2_ASK",
          reason: "L2 write requires approval.",
        });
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
      if (mode === PermissionMode.DONT_ASK) {
        throw new PolicyDeniedError(`Headless dontAsk mode auto-denied '${spec.name}'.`, {
          ruleId: "DONT_ASK_DENY",
        });
      }
      if (options.receipts && this.receipt_verifier !== null) {
        this.receipt_verifier.verifyAndConsume({
          approval: options.receipts[0],
          action: options.receipts[1],
          toolName: spec.name,
          arguments: args,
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
