/**
 * Domain-agnostic injectable configuration contract for MeowVoice.
 */

export interface VoiceDomainConfigInput {
  brand_name?: string;
  default_tenant_id?: string;
  watermark_label?: string;
  opening_disclosure?: string;
  default_fault_code?: string;
  default_sku_code?: string;
  default_site_label?: string;
  complex_troubleshoot_hints?: readonly string[];
  delegation_action_triggers?: readonly string[];
  speaking_rate_hint?: string;
  emotion_tone_hint?: string;
  reference_pronunciations?: Readonly<Record<string, string>>;
  asr_alias_map?: Readonly<Record<string, string>>;
  exact_speech_allowlist?: Iterable<string>;
}

export class VoiceDomainConfig {
  public readonly brand_name: string;
  public readonly default_tenant_id: string;
  public readonly watermark_label: string;
  public readonly opening_disclosure: string;
  public readonly default_fault_code: string;
  public readonly default_sku_code: string;
  public readonly default_site_label: string;
  public readonly complex_troubleshoot_hints: readonly string[];
  public readonly delegation_action_triggers: readonly string[];
  public readonly speaking_rate_hint: string;
  public readonly emotion_tone_hint: string;
  public readonly reference_pronunciations: Readonly<Record<string, string>>;
  public readonly asr_alias_map: Readonly<Record<string, string>>;
  public readonly exact_speech_allowlist: ReadonlySet<string>;

  public constructor(input: VoiceDomainConfigInput = {}) {
    this.brand_name = input.brand_name ?? "MeowVoice";
    this.default_tenant_id = input.default_tenant_id ?? "tenant_default";
    this.watermark_label = input.watermark_label ?? "AI生成语音/MeowVoice";
    this.opening_disclosure =
      input.opening_disclosure ??
      "您好，这里是 MeowVoice AI 语音助手，本次通话为保障服务质量将会录音，如需转人工请随时告知。";
    this.default_fault_code = input.default_fault_code ?? "";
    this.default_sku_code = input.default_sku_code ?? "";
    this.default_site_label = input.default_site_label ?? "";
    this.complex_troubleshoot_hints = Object.freeze([
      ...(input.complex_troubleshoot_hints ?? [
        "err-sys",
        "402",
        "故障",
        "异常",
        "审批",
        "政策",
        "赔偿",
        "合同",
        "方案",
        "预算",
      ]),
    ]);
    this.delegation_action_triggers = Object.freeze([
      ...(input.delegation_action_triggers ?? []),
    ]);
    this.speaking_rate_hint = input.speaking_rate_hint ?? "moderate_natural";
    this.emotion_tone_hint = input.emotion_tone_hint ?? "warm_calm_professional";
    this.reference_pronunciations = Object.freeze({
      ...(input.reference_pronunciations ?? {
        SKU: "S-K-U",
        SLA: "S-L-A",
        API: "A-P-I",
        MeowVoice: "Miao Voice",
      }),
    });
    this.asr_alias_map = Object.freeze({
      ...(input.asr_alias_map ?? {
        审皮: "审批",
        公单: "工单",
        退狂: "退款",
      }),
    });
    this.exact_speech_allowlist = new Set(
      input.exact_speech_allowlist ?? [
        "您好，这里是 MeowVoice AI 语音助手，本次通话将会录音，如需转人工请随时告知。",
        "系统已暂停通话录音以保护您的敏感信息。",
        "该高危操作已提交值班主管加密审批，请稍候。",
        "当前语音服务已进入应急保护模式，正在为您转接人工坐席。",
      ],
    );
    Object.freeze(this);
  }
}
