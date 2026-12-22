/**
 * High-Throughput Outbound Calling Hybrid Funnel & Legal Compliance Speech Store.
 */

export enum OutboundFsmState {
  OPENING_DISCLOSURE = "opening_disclosure",
  RECORDING_CONSENT = "recording_consent",
  QUALIFICATION = "qualification",
  LLM_OBJECTION_HANDOFF = "llm_objection_handoff",
  PCI_SENSITIVE_CAPTURE = "pci_sensitive_capture",
  CLOSED_BOOKED = "closed_booked",
  CLOSED_DNC = "closed_dnc",
}

export interface FastIntentClassification {
  readonly intent: string;
  readonly confidence: number;
  readonly latency_ms: number;
}

export class FastOutboundIntentClassifier {
  public static readonly RULES: ReadonlyArray<readonly [string, readonly string[], number]> = [
    ["do_not_call", ["不需要", "别打了", "挂了", "退订", "骚扰", "没兴趣"], 0.96],
    ["consent_yes", ["可以录音", "同意", "好的", "没问题", "行", "继续说"], 0.94],
    ["pci_payment", ["银行卡", "卡号", "对公账号", "验证码", "密码", "身份证"], 0.97],
    ["complex_objection", ["折扣", "优惠", "便宜", "方案", "对比", "预算", "条款", "承诺"], 0.92],
    ["book_callback", ["预约", "发资料", "安排顾问", "回访", "发邮件"], 0.93],
  ];

  public classify(utterance: string): FastIntentClassification {
    const text = utterance.trim().toLowerCase();
    for (const [intent, keywords, conf] of FastOutboundIntentClassifier.RULES) {
      if (keywords.some((kw) => text.includes(kw))) {
        return Object.freeze({ intent, confidence: conf, latency_ms: 12.0 });
      }
    }
    return Object.freeze({ intent: "ambiguous", confidence: 0.55, latency_ms: 12.0 });
  }
}

export interface LegalScriptCheckResult {
  readonly replaced: boolean;
  readonly original_text: string;
  readonly final_text: string;
  readonly matched_script_id: string | null;
  readonly similarity_score: number;
  readonly reason: string;
}

export class LegalComplianceSpeechStore {
  public static readonly RISKY_PROMISE_PATTERNS: readonly RegExp[] = [
    /(?:私下返点|免审批|口头承诺|无条件退款|包过|保本|100%保证|绝对收益)/,
    /(?:[一二三四五六七八九十\d.]+折|免费赠送|私下优惠)/,
  ];

  public static readonly STATIC_SAFE_FALLBACK =
    "关于具体商务折扣与服务条款，需以正式书面报价单及合同约定为准，" +
    "我可安排专属客户经理为您出具正式说明。";

  public readonly scripts: Record<string, string>;
  private readonly scriptIndexTerms: Record<string, string>;

  public constructor(
    options: {
      scripts?: Record<string, string> | null;
      scriptIndexTerms?: Record<string, string> | null;
    } = {},
  ) {
    this.scripts = options.scripts
      ? { ...options.scripts }
      : {
          "LEGAL-POLICY-001":
            "所有商务价格与服务条款均以正式书面报价单及合同为准，" +
            "具体方案将由客户经理按流程核算后正式确认。",
          "LEGAL-DISCLOSURE-001":
            "您好，这里是 MeowVoice AI 智能语音助手，本次通话为保障服务质量将会录音，" +
            "如您同意请回复“好的”，随时可要求转接人工坐席。",
        };
    this.scriptIndexTerms = options.scriptIndexTerms
      ? { ...options.scriptIndexTerms }
      : {
          "LEGAL-POLICY-001": "折扣 优惠 价格 条款 合同 报价 返点 口头承诺 退款 免审批",
          "LEGAL-DISCLOSURE-001": "AI 人工智能 录音 告知 同意 隐私",
        };
  }

  private static charBigramVector(text: string): Map<string, number> {
    const cleaned = text.toLowerCase().replace(/[\s，。！？、,.!?]+/g, "");
    const vec = new Map<string, number>();
    const chars = Array.from(cleaned);
    for (const ch of chars) {
      const k = `u:${ch}`;
      vec.set(k, (vec.get(k) ?? 0) + 1.0);
    }
    for (let i = 0; i < chars.length - 1; i += 1) {
      const k = `b:${chars[i]!}${chars[i + 1]!}`;
      vec.set(k, (vec.get(k) ?? 0) + 1.5);
    }
    return vec;
  }

  private static cosine(a: string, b: string): number {
    const va = LegalComplianceSpeechStore.charBigramVector(a);
    const vb = LegalComplianceSpeechStore.charBigramVector(b);
    if (va.size === 0 || vb.size === 0) return 0.0;
    let dot = 0;
    let normASq = 0;
    let normBSq = 0;
    for (const [k, v] of va.entries()) {
      normASq += v * v;
      const bv = vb.get(k);
      if (bv !== undefined) dot += v * bv;
    }
    for (const v of vb.values()) normBSq += v * v;
    return dot / Math.max(1e-9, Math.sqrt(normASq) * Math.sqrt(normBSq));
  }

  public enforceCompliance(
    candidateText: string,
    options: { minSimilarity?: number } = {},
  ): LegalScriptCheckResult {
    const triggered = LegalComplianceSpeechStore.RISKY_PROMISE_PATTERNS.some((p) =>
      p.test(candidateText),
    );
    if (!triggered) {
      return Object.freeze({
        replaced: false,
        original_text: candidateText,
        final_text: candidateText,
        matched_script_id: null,
        similarity_score: 1.0,
        reason: "clean_non_regulated_utterance",
      });
    }

    const minSimilarity = options.minSimilarity ?? 0.08;
    let bestId: string | null = null;
    let bestScore = -1.0;
    for (const [sid, scriptText] of Object.entries(this.scripts)) {
      const indexedDoc = `${scriptText} ${this.scriptIndexTerms[sid] ?? ""}`;
      const score = LegalComplianceSpeechStore.cosine(candidateText, indexedDoc);
      if (score > bestScore) {
        bestScore = score;
        bestId = sid;
      }
    }

    if (bestId !== null && bestScore >= minSimilarity) {
      return Object.freeze({
        replaced: true,
        original_text: candidateText,
        final_text: this.scripts[bestId]!,
        matched_script_id: bestId,
        similarity_score: Number(bestScore.toFixed(4)),
        reason: "verbatim_top1_legal_replacement",
      });
    }
    return Object.freeze({
      replaced: true,
      original_text: candidateText,
      final_text: LegalComplianceSpeechStore.STATIC_SAFE_FALLBACK,
      matched_script_id: "STATIC_SAFE_FALLBACK",
      similarity_score: Number(Math.max(0.0, bestScore).toFixed(4)),
      reason: "static_safe_fallback_replacement",
    });
  }
}

export interface OutboundStepResult {
  readonly state: OutboundFsmState;
  readonly handled_by: string;
  readonly spoken_text: string;
  readonly pci_pause_recording: boolean;
  readonly compliance_replaced: boolean;
  readonly matched_legal_script_id: string | null;
}

export class OutboundHybridFunnel {
  public readonly classifier: FastOutboundIntentClassifier;
  public readonly legal_store: LegalComplianceSpeechStore;
  public state: OutboundFsmState = OutboundFsmState.OPENING_DISCLOSURE;

  public constructor(
    options: {
      classifier?: FastOutboundIntentClassifier | null;
      legalStore?: LegalComplianceSpeechStore | null;
    } = {},
  ) {
    this.classifier = options.classifier ?? new FastOutboundIntentClassifier();
    this.legal_store = options.legalStore ?? new LegalComplianceSpeechStore();
  }

  public openingPrompt(): OutboundStepResult {
    this.state = OutboundFsmState.RECORDING_CONSENT;
    const text =
      this.legal_store.scripts["LEGAL-DISCLOSURE-001"] ??
      "您好，这里是 MeowVoice AI 语音助手，本次通话将会录音，如需转人工请随时告知。";
    return Object.freeze({
      state: this.state,
      handled_by: "fsm_fast_path",
      spoken_text: text,
      pci_pause_recording: false,
      compliance_replaced: false,
      matched_legal_script_id: null,
    });
  }

  public step(
    userUtterance: string,
    options: { llmCandidateReply?: string | null } = {},
  ): OutboundStepResult {
    const clsRes = this.classifier.classify(userUtterance);

    if (clsRes.intent === "do_not_call") {
      this.state = OutboundFsmState.CLOSED_DNC;
      return Object.freeze({
        state: this.state,
        handled_by: "fsm_fast_path",
        spoken_text: "非常抱歉打扰您，已立即为您登记免打扰名单，祝您工作顺利，再见。",
        pci_pause_recording: false,
        compliance_replaced: false,
        matched_legal_script_id: null,
      });
    }

    if (clsRes.intent === "pci_payment") {
      this.state = OutboundFsmState.PCI_SENSITIVE_CAPTURE;
      return Object.freeze({
        state: this.state,
        handled_by: "pci_gate",
        spoken_text:
          "为保护您的财务安全，系统已自动暂停通话录音与音频留存，请通过加密通道核验信息。",
        pci_pause_recording: true,
        compliance_replaced: false,
        matched_legal_script_id: null,
      });
    }

    if (
      this.state === OutboundFsmState.RECORDING_CONSENT &&
      clsRes.intent === "consent_yes"
    ) {
      this.state = OutboundFsmState.QUALIFICATION;
      return Object.freeze({
        state: this.state,
        handled_by: "fsm_fast_path",
        spoken_text: "感谢您的同意！请问您本次需要了解服务方案、合同续签还是预约顾问回访？",
        pci_pause_recording: false,
        compliance_replaced: false,
        matched_legal_script_id: null,
      });
    }

    if (clsRes.intent === "book_callback") {
      this.state = OutboundFsmState.CLOSED_BOOKED;
      return Object.freeze({
        state: this.state,
        handled_by: "fsm_fast_path",
        spoken_text: "好的，已为您预约专属顾问回访，并同步发送正式服务资料至贵司邮箱。",
        pci_pause_recording: false,
        compliance_replaced: false,
        matched_legal_script_id: null,
      });
    }

    if (clsRes.intent === "complex_objection" || clsRes.confidence < 0.75) {
      this.state = OutboundFsmState.LLM_OBJECTION_HANDOFF;
      const rawReply =
        options.llmCandidateReply ||
        "我们可以根据贵司具体需求安排专属顾问进一步沟通并出具正式方案。";
      const checked = this.legal_store.enforceCompliance(rawReply);
      return Object.freeze({
        state: this.state,
        handled_by: "llm_objection_handoff",
        spoken_text: checked.final_text,
        pci_pause_recording: false,
        compliance_replaced: checked.replaced,
        matched_legal_script_id: checked.matched_script_id,
      });
    }

    return Object.freeze({
      state: this.state,
      handled_by: "fsm_fast_path",
      spoken_text: "收到，请问您希望优先了解哪项服务细节或 SLA 响应标准？",
      pci_pause_recording: false,
      compliance_replaced: false,
      matched_legal_script_id: null,
    });
  }
}
