/**
 * Eval Flywheel: Exploration-to-Crystallization compiler & 6-class dirty industrial adversarial dataset.
 */

import { sha256Hex } from "../domain/ports.js";

export interface CrystallizedRule {
  readonly rule_id: string;
  readonly version: string;
  readonly pattern: RegExp;
  readonly required_input_keys: readonly string[];
  readonly handler: (payload: Record<string, unknown>) => Record<string, unknown>;
  readonly provenance_sha256: string;
}

export class ExplorationCrystallizer {
  private readonly rules = new Map<string, CrystallizedRule>();
  public fallback_triggers = 0;
  public zero_token_hits = 0;

  public crystallize(options: {
    ruleId: string;
    version: string;
    triggerRegex: string;
    requiredInputKeys: readonly string[];
    handler: (payload: Record<string, unknown>) => Record<string, unknown>;
    sourceTraceIds: readonly string[];
  }): CrystallizedRule {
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
    return rule;
  }

  public executeOrFallback(options: {
    text: string;
    payload: Record<string, unknown>;
  }): Record<string, unknown> {
    for (const rule of this.rules.values()) {
      if (!rule.pattern.test(options.text)) {
        continue;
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
        return {
          mode: "crystallized_zero_token",
          rule_id: rule.rule_id,
          version: rule.version,
          result: out,
        };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        this.fallback_triggers += 1;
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
