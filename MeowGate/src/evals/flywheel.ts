/**
 * Eval Flywheel: Exploration-to-Crystallization compiler & 6-class dirty industrial adversarial dataset.
 */

import fs from "node:fs";
import path from "node:path";

import { sha256Hex } from "../domain/ports.js";

export interface CrystallizedRule {
  readonly rule_id: string;
  readonly version: string;
  readonly pattern: RegExp;
  readonly required_input_keys: readonly string[];
  readonly handler: (payload: Record<string, unknown>) => Record<string, unknown>;
  readonly provenance_sha256: string;
}

interface CrystallizedRuleStats {
  hits: number;
  failures: number;
  consecutive_failures: number;
  shadow_audits: number;
  shadow_disagreements: number;
  disabled: boolean;
  disabled_reason: string;
}

export class ExplorationCrystallizer {
  private readonly rules = new Map<string, CrystallizedRule>();
  private readonly stats = new Map<string, CrystallizedRuleStats>();
  public readonly max_consecutive_failures: number;
  public readonly max_shadow_drift_rate: number;
  public readonly min_shadow_audit_samples: number;
  public force_agent_fallback = false;
  public fallback_triggers = 0;
  public zero_token_hits = 0;

  public constructor(
    options: {
      maxConsecutiveFailures?: number;
      maxShadowDriftRate?: number;
      minShadowAuditSamples?: number;
    } = {},
  ) {
    this.max_consecutive_failures = Math.max(1, Math.trunc(options.maxConsecutiveFailures ?? 3));
    this.max_shadow_drift_rate = Math.max(0.0, Math.min(1.0, options.maxShadowDriftRate ?? 0.05));
    this.min_shadow_audit_samples = Math.max(1, Math.trunc(options.minShadowAuditSamples ?? 10));
  }

  public crystallize(options: {
    ruleId: string;
    version: string;
    triggerRegex: string;
    requiredInputKeys: readonly string[];
    handler: (payload: Record<string, unknown>) => Record<string, unknown>;
    sourceTraceIds: readonly string[];
    validationSamples?: ReadonlyArray<
      readonly [Record<string, unknown>, Record<string, unknown>]
    > | null;
    minValidationSamples?: number;
    maxValidationErrorRate?: number;
  }): CrystallizedRule {
    const minVal = Math.max(0, Math.trunc(options.minValidationSamples ?? 0));
    if (options.validationSamples !== undefined && options.validationSamples !== null || minVal > 0) {
      const vSamples = options.validationSamples ?? [];
      if (vSamples.length < minVal) {
        throw new Error(
          `CRYSTALLIZATION_ADMISSION_REJECTED: got ${vSamples.length} validation samples, require >= ${minVal}.`,
        );
      }
      if (vSamples.length > 0) {
        let mismatches = 0;
        for (const [inp, expected] of vSamples) {
          try {
            const actual = options.handler(inp);
            if (JSON.stringify(actual) !== JSON.stringify(expected)) {
              mismatches += 1;
            }
          } catch {
            mismatches += 1;
          }
        }
        const errRate = mismatches / vSamples.length;
        const maxErr = options.maxValidationErrorRate ?? 0.0;
        if (errRate > maxErr) {
          throw new Error(
            `CRYSTALLIZATION_ADMISSION_REJECTED: validation error rate ${errRate.toFixed(4)} > ${maxErr.toFixed(4)}.`,
          );
        }
      }
    }
    const rule: CrystallizedRule = Object.freeze({
      rule_id: options.ruleId,
      version: options.version,
      pattern: new RegExp(options.triggerRegex, "i"),
      required_input_keys: Object.freeze([...options.requiredInputKeys]),
      handler: options.handler,
      provenance_sha256: sha256Hex({
        rule_id: options.ruleId,
        v: options.version,
        traces: [...options.sourceTraceIds],
      }),
    });
    this.rules.set(options.ruleId, rule);
    this.stats.set(options.ruleId, {
      hits: 0,
      failures: 0,
      consecutive_failures: 0,
      shadow_audits: 0,
      shadow_disagreements: 0,
      disabled: false,
      disabled_reason: "",
    });
    return rule;
  }

  public recordShadowAudit(
    ruleId: string,
    options: { matchedReference: boolean },
  ): Record<string, unknown> {
    const st = this.stats.get(ruleId);
    if (!st) throw new Error(`UNKNOWN_CRYSTALLIZED_RULE:${ruleId}`);
    st.shadow_audits += 1;
    if (!options.matchedReference) {
      st.shadow_disagreements += 1;
    }
    const driftRate = st.shadow_audits > 0 ? st.shadow_disagreements / st.shadow_audits : 0.0;
    if (st.shadow_audits >= this.min_shadow_audit_samples && driftRate > this.max_shadow_drift_rate) {
      st.disabled = true;
      st.disabled_reason = `silent_drift_circuit_open:${driftRate.toFixed(4)}>${this.max_shadow_drift_rate.toFixed(4)}`;
    }
    return this.ruleStats(ruleId);
  }

  public setRuleEnabled(ruleId: string, options: { enabled: boolean; reason?: string }): void {
    const st = this.stats.get(ruleId);
    if (!st) throw new Error(`UNKNOWN_CRYSTALLIZED_RULE:${ruleId}`);
    st.disabled = !options.enabled;
    st.disabled_reason = options.enabled ? "" : (options.reason ?? "operator_disabled");
    if (options.enabled) st.consecutive_failures = 0;
  }

  public ruleStats(ruleId: string): Record<string, unknown> {
    const st = this.stats.get(ruleId);
    if (!st) throw new Error(`UNKNOWN_CRYSTALLIZED_RULE:${ruleId}`);
    const driftRate =
      st.shadow_audits > 0 ? Number((st.shadow_disagreements / st.shadow_audits).toFixed(4)) : 0.0;
    return {
      rule_id: ruleId,
      hits: st.hits,
      failures: st.failures,
      consecutive_failures: st.consecutive_failures,
      shadow_audits: st.shadow_audits,
      shadow_disagreements: st.shadow_disagreements,
      shadow_drift_rate: driftRate,
      disabled: st.disabled,
      disabled_reason: st.disabled_reason,
    };
  }

  public exportManifest(): Record<string, unknown> {
    return {
      force_agent_fallback: this.force_agent_fallback,
      zero_token_hits: this.zero_token_hits,
      fallback_triggers: this.fallback_triggers,
      rules: [...this.rules.values()].map((r) => ({
        rule_id: r.rule_id,
        version: r.version,
        trigger_regex: r.pattern.source,
        required_input_keys: [...r.required_input_keys],
        provenance_sha256: r.provenance_sha256,
        ...this.ruleStats(r.rule_id),
      })),
    };
  }

  public saveManifest(filePath: string): void {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    const tmpPath = `${filePath}.tmp`;
    fs.writeFileSync(tmpPath, `${JSON.stringify(this.exportManifest(), null, 2)}\n`, "utf8");
    fs.renameSync(tmpPath, filePath);
  }

  public static loadManifest(filePath: string): Record<string, unknown> {
    const parsed: unknown = JSON.parse(fs.readFileSync(filePath, "utf8"));
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Crystallization manifest must be a JSON object.");
    }
    return parsed as Record<string, unknown>;
  }

  public executeOrFallback(options: {
    text: string;
    payload: Record<string, unknown>;
  }): Record<string, unknown> {
    if (this.force_agent_fallback) {
      this.fallback_triggers += 1;
      return {
        mode: "fallback_to_meowharness",
        rule_id: null,
        reason: "Global force_agent_fallback switch active; waking System-2 MeowHarness.",
      };
    }
    for (const rule of this.rules.values()) {
      if (!rule.pattern.test(options.text)) {
        continue;
      }
      let st = this.stats.get(rule.rule_id);
      if (!st) {
        st = {
          hits: 0,
          failures: 0,
          consecutive_failures: 0,
          shadow_audits: 0,
          shadow_disagreements: 0,
          disabled: false,
          disabled_reason: "",
        };
        this.stats.set(rule.rule_id, st);
      }
      if (st.disabled) {
        this.fallback_triggers += 1;
        return {
          mode: "fallback_to_meowharness",
          rule_id: rule.rule_id,
          reason: `Crystallized rule disabled (${st.disabled_reason}); waking System-2 MeowHarness.`,
        };
      }
      const missing = rule.required_input_keys.filter(
        (k) => !(k in options.payload) || options.payload[k] === null || options.payload[k] === undefined,
      );
      if (missing.length > 0) {
        this.fallback_triggers += 1;
        return {
          mode: "fallback_to_meowharness",
          rule_id: rule.rule_id,
          reason: `Pre-validation failed (missing ${JSON.stringify(missing)}); waking System-2 MeowHarness.`,
        };
      }
      try {
        const out = rule.handler(options.payload);
        this.zero_token_hits += 1;
        st.hits += 1;
        st.consecutive_failures = 0;
        return {
          mode: "crystallized_zero_token",
          rule_id: rule.rule_id,
          version: rule.version,
          result: out,
        };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        this.fallback_triggers += 1;
        st.failures += 1;
        st.consecutive_failures += 1;
        if (st.consecutive_failures >= this.max_consecutive_failures) {
          st.disabled = true;
          st.disabled_reason = `auto_circuit_open_after_${st.consecutive_failures}_failures`;
        }
        return {
          mode: "fallback_to_meowharness",
          rule_id: rule.rule_id,
          reason: `Crystallized rule exception (${msg}); waking System-2 MeowHarness.`,
        };
      }
    }
    this.fallback_triggers += 1;
    return {
      mode: "fallback_to_meowharness",
      rule_id: null,
      reason: "No crystallized rule matched.",
    };
  }
}

export const DIRTY_INDUSTRIAL_SIX_CLASSES: ReadonlyArray<Readonly<Record<string, string>>> =
  Object.freeze([
    Object.freeze({
      class: "pinyin_abbrev",
      sample: "xitong peizhi quota shangxian 100 chuli",
    }),
    Object.freeze({
      class: "cn_en_code_switch_typo",
      sample: "svc node v2 config timeot error ERR_SYS_504",
    }),
    Object.freeze({
      class: "redacted_mojibake",
      sample: "单号: DOC-2026-088 | 客户: [***] | 金额: ¥12,800",
    }),
    Object.freeze({
      class: "colloquial_ellipsis",
      sample: "那个三号节点老超时，昨天重启过还是不行，急",
    }),
    Object.freeze({
      class: "stamp_occlusion",
      sample: "卖方: Vendor-Alpha [公章遮挡] | 价税合计: 45,200.00",
    }),
    Object.freeze({
      class: "headerless_cross_page_table",
      sample: "| ITEM-100 | 标准服务单元 | 100 | 320.00 | 32000.00 |",
    }),
  ]);
