/**
 * FIDES Information-Flow Taint Defense, ModelContext Handle Isolation & Tool Rug-Pull Fingerprinting.
 */

import crypto from "node:crypto";
import { sha256JcsHex } from "../crypto/jcs-receipts.js";
import {
  ConfidentialityLabel,
  createFidesLabel,
  type FidesLabel,
  IntegrityLabel,
} from "../models.js";

const CONF_RANK: Readonly<Record<ConfidentialityLabel, number>> = {
  [ConfidentialityLabel.PUBLIC]: 0,
  [ConfidentialityLabel.INTERNAL]: 1,
  [ConfidentialityLabel.CONFIDENTIAL]: 2,
  [ConfidentialityLabel.SECRET]: 3,
};

/** Monotonic lattice join: UNTRUSTED taints TRUSTED; higher confidentiality dominates. */
export function joinFidesLabels(a: FidesLabel, b: FidesLabel): FidesLabel {
  const integrity =
    a.integrity === IntegrityLabel.UNTRUSTED || b.integrity === IntegrityLabel.UNTRUSTED
      ? IntegrityLabel.UNTRUSTED
      : IntegrityLabel.TRUSTED;
  const confidentiality =
    CONF_RANK[a.confidentiality] >= CONF_RANK[b.confidentiality]
      ? a.confidentiality
      : b.confidentiality;
  return {
    integrity,
    confidentiality,
    source: `join(${a.source},${b.source})`,
  };
}

export interface SinkCheckResult {
  readonly allowed: boolean;
  readonly reason: string;
  readonly effective_label: FidesLabel;
}

/**
 * Tracks context & variable taint labels, stores untrusted payloads behind opaque handles.
 */
export class FidesTaintController {
  public context_label: FidesLabel = createFidesLabel({
    integrity: IntegrityLabel.TRUSTED,
    confidentiality: ConfidentialityLabel.PUBLIC,
    source: "session_init",
  });
  private readonly _var_store = new Map<string, readonly [string, FidesLabel]>();

  /** Store UNTRUSTED/CONFIDENTIAL tool outputs behind an opaque `var://` handle (FIDES indirection). */
  public ingestToolOutput(input: {
    payload: string;
    label: FidesLabel;
    auto_hide_untrusted?: boolean;
  }): [string, string | null] {
    const autoHide = input.auto_hide_untrusted ?? true;
    if (
      autoHide &&
      (input.label.integrity === IntegrityLabel.UNTRUSTED ||
        CONF_RANK[input.label.confidentiality] >= CONF_RANK[ConfidentialityLabel.CONFIDENTIAL])
    ) {
      const handleId = `var://${crypto.randomBytes(6).toString("hex")}`;
      this._var_store.set(handleId, [input.payload, input.label]);
      return [
        `[FIDES_INDIRECT_HANDLE ${handleId} integrity=${input.label.integrity} ` +
          `confidentiality=${input.label.confidentiality}; inspect via quarantined_llm only]`,
        handleId,
      ];
    }
    this.context_label = joinFidesLabels(this.context_label, input.label);
    return [input.payload, null];
  }

  /** Enforce confidentiality & integrity bounds before calling an external/public sink tool. */
  public checkSinkInvocation(input: {
    sink_name: string;
    referenced_handles: readonly string[];
    max_allowed_confidentiality?: ConfidentialityLabel;
    allow_untrusted_trigger?: boolean;
    actor_present?: boolean;
  }): SinkCheckResult {
    const maxConf = input.max_allowed_confidentiality ?? ConfidentialityLabel.PUBLIC;
    const allowUntrusted = input.allow_untrusted_trigger ?? false;
    const actorPresent = input.actor_present ?? true;

    if (!actorPresent) {
      return Object.freeze({
        allowed: false,
        reason: `PTC_CODEMODE_ACTOR_MISSING_DENIED:${input.sink_name}`,
        effective_label: this.context_label,
      });
    }

    let effective = this.context_label;
    for (const h of input.referenced_handles) {
      const stored = this._var_store.get(h);
      if (!stored) {
        return Object.freeze({
          allowed: false,
          reason: `MODELCONTEXT_UNKNOWN_HANDLE_FAIL_CLOSED:${h}`,
          effective_label: effective,
        });
      }
      effective = joinFidesLabels(effective, stored[1]);
    }

    if (CONF_RANK[effective.confidentiality] > CONF_RANK[maxConf]) {
      return Object.freeze({
        allowed: false,
        reason:
          `FIDES_CONFIDENTIALITY_EXFIL_BLOCKED:sink=${input.sink_name} ` +
          `data=${effective.confidentiality}>max=${maxConf}`,
        effective_label: effective,
      });
    }

    if (effective.integrity === IntegrityLabel.UNTRUSTED && !allowUntrusted) {
      return Object.freeze({
        allowed: false,
        reason: `FIDES_UNTRUSTED_SINK_HIJACK_BLOCKED:sink=${input.sink_name}`,
        effective_label: effective,
      });
    }

    return Object.freeze({
      allowed: true,
      reason: "FIDES_ALLOW",
      effective_label: effective,
    });
  }
}

/**
 * Pins SHA-256 fingerprints of tool descriptions & schemas to catch post-approval Rug Pulls.
 */
export class ToolRugPullGuard {
  private readonly _baselines = new Map<string, string>();

  public static fingerprintTool(input: {
    name: string;
    description: string;
    input_schema: Record<string, unknown>;
  }): string {
    return sha256JcsHex({
      name: input.name,
      description_tagged: ["str", input.description],
      input_schema: input.input_schema,
    });
  }

  public pinCatalog(tools: ReadonlyArray<Record<string, unknown>>): Record<string, string> {
    const pinned: Record<string, string> = {};
    for (const t of tools) {
      const name = String(t["name"]);
      const fp = ToolRugPullGuard.fingerprintTool({
        name,
        description: String(t["description"] ?? ""),
        input_schema: { ...((t["input_schema"] as Record<string, unknown> | undefined) ?? {}) },
      });
      this._baselines.set(name, fp);
      pinned[name] = fp;
    }
    return pinned;
  }

  /** Return list of tool names whose description or schema drifted after pinning (Rug Pull!). */
  public detectDrift(currentTools: ReadonlyArray<Record<string, unknown>>): string[] {
    const drifted: string[] = [];
    for (const t of currentTools) {
      const name = String(t["name"]);
      const baseline = this._baselines.get(name);
      if (baseline === undefined) continue;
      const fp = ToolRugPullGuard.fingerprintTool({
        name,
        description: String(t["description"] ?? ""),
        input_schema: { ...((t["input_schema"] as Record<string, unknown> | undefined) ?? {}) },
      });
      if (fp !== baseline) {
        drifted.push(name);
      }
    }
    return drifted;
  }
}
