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

export type FastClassifierFn = (utterance: string) => FastIntentClassification;

const OUTBOUND_CONSENT_NEGATION_RE =
  /(?:不同意|不行|不可以|不能|不允许|别录音|不要录音|拒绝录音|没同意|不要|不用|拒绝|\b(?:no|not|never|don'?t|do\s+not|refuse|decline)\b)/i;
const OUTBOUND_PCI_DIGIT_RE = /(?:\d[\s-]?){13,19}|\b\d{17}[\dXx]\b/;
const OUTBOUND_PCI_EXIT_RE = /(?:已完成|输入好了|核验完成|支付完成|done|finished)/i;

export class FastOutboundIntentClassifier {
  public static readonly RULES: ReadonlyArray<readonly [string, readonly string[], number]> = [
    [
      "pci_payment",
      [
        "银行卡",
        "信用卡",
        "卡号",
        "对公账号",
        "对公账户",
        "验证码",
        "支付密码",
        "密码",
        "安全码",
        "cvv",
        "cvc",
        "身份证",
        "card number",
        "pin code",
      ],
      0.97,
    ],
    ["do_not_call", ["不需要", "别打了", "挂了", "退订", "骚扰", "没兴趣", "免打扰"], 0.96],
    ["consent_yes", ["可以录音", "同意录音", "同意", "好的", "没问题", "继续说"], 0.94],
    ["complex_objection", ["折扣", "优惠", "便宜", "方案", "对比", "预算", "条款", "承诺"], 0.92],
    ["book_callback", ["预约", "发资料", "安排顾问", "回访", "发邮件"], 0.93],
  ];

  private readonly externalClassifier: FastClassifierFn | null;

  public constructor(options: { externalClassifier?: FastClassifierFn | null } = {}) {
    this.externalClassifier = options.externalClassifier ?? null;
  }

  public classify(utterance: string): FastIntentClassification {
    if (this.externalClassifier) {
      return this.externalClassifier(utterance);
    }
    const text = utterance.normalize("NFKC").trim().toLowerCase();
    if (OUTBOUND_PCI_DIGIT_RE.test(text)) {
      return Object.freeze({ intent: "pci_payment", confidence: 0.97, latency_ms: 12.0 });
    }
    for (const [intent, keywords, conf] of FastOutboundIntentClassifier.RULES) {
      if (intent === "consent_yes" && OUTBOUND_CONSENT_NEGATION_RE.test(text)) {
        continue;
      }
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
  public fast_path_turns = 0;
  public llm_handoff_turns = 0;

  public constructor(
    options: {
      classifier?: FastOutboundIntentClassifier | null;
      legalStore?: LegalComplianceSpeechStore | null;
    } = {},
  ) {
    this.classifier = options.classifier ?? new FastOutboundIntentClassifier();
    this.legal_store = options.legalStore ?? new LegalComplianceSpeechStore();
  }

  public get fast_path_hit_ratio(): number {
    const total = this.fast_path_turns + this.llm_handoff_turns;
    if (total === 0) return 0.0;
    return Math.round((this.fast_path_turns / total) * 10000) / 10000;
  }

  public needsLlmHandoff(userUtterance: string): boolean {
    const clsRes = this.classifier.classify(userUtterance);
    return clsRes.intent === "complex_objection" || clsRes.confidence < 0.75;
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
    // Hard-lock irreversible terminal state CLOSED_DNC (and CLOSED_BOOKED except explicit DNC)
    if (this.state === OutboundFsmState.CLOSED_DNC) {
      this.fast_path_turns += 1;
      return Object.freeze({
        state: OutboundFsmState.CLOSED_DNC,
        handled_by: "fsm_terminal_dnc_lock",
        spoken_text: "您已在免打扰名单中，本次通话已结束，不再进行任何外呼打扰，再见。",
        pci_pause_recording: false,
        compliance_replaced: false,
        matched_legal_script_id: null,
      });
    }

    const clsRes = this.classifier.classify(userUtterance);

    if (clsRes.intent === "do_not_call") {
      this.state = OutboundFsmState.CLOSED_DNC;
      this.fast_path_turns += 1;
      return Object.freeze({
        state: this.state,
        handled_by: "fsm_fast_path",
        spoken_text: "非常抱歉打扰您，已立即为您登记免打扰名单，祝您工作顺利，再见。",
        pci_pause_recording: false,
        compliance_replaced: false,
        matched_legal_script_id: null,
      });
    }

    if (this.state === OutboundFsmState.CLOSED_BOOKED) {
      this.fast_path_turns += 1;
      return Object.freeze({
        state: OutboundFsmState.CLOSED_BOOKED,
        handled_by: "fsm_terminal_booked_lock",
        spoken_text: "您的顾问回访已预约完成，如需其他帮助请随时联系官方客服。",
        pci_pause_recording: false,
        compliance_replaced: false,
        matched_legal_script_id: null,
      });
    }

    if (clsRes.intent === "pci_payment") {
      this.state = OutboundFsmState.PCI_SENSITIVE_CAPTURE;
      this.fast_path_turns += 1;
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

    // Stay in PCI_SENSITIVE_CAPTURE with recording paused until explicit exit signal
    if (this.state === OutboundFsmState.PCI_SENSITIVE_CAPTURE) {
      if (OUTBOUND_PCI_EXIT_RE.test(userUtterance)) {
        this.state = OutboundFsmState.QUALIFICATION;
        this.fast_path_turns += 1;
        return Object.freeze({
          state: this.state,
          handled_by: "pci_gate_exit",
          spoken_text: "已确认加密核验完成，我们继续为您办理后续服务。",
          pci_pause_recording: false,
          compliance_replaced: false,
          matched_legal_script_id: null,
        });
      }
      this.fast_path_turns += 1;
      return Object.freeze({
        state: OutboundFsmState.PCI_SENSITIVE_CAPTURE,
        handled_by: "pci_gate",
        spoken_text: "当前仍处于财务信息加密保护阶段，录音保持暂停，请完成后告知“已完成”。",
        pci_pause_recording: true,
        compliance_replaced: false,
        matched_legal_script_id: null,
      });
    }

    if (
      this.state === OutboundFsmState.OPENING_DISCLOSURE ||
      this.state === OutboundFsmState.RECORDING_CONSENT
    ) {
      if (clsRes.intent === "consent_yes") {
        this.state = OutboundFsmState.QUALIFICATION;
        this.fast_path_turns += 1;
        return Object.freeze({
          state: this.state,
          handled_by: "fsm_fast_path",
          spoken_text: "感谢您的同意！请问您本次需要了解服务方案、合同续签还是预约顾问回访？",
          pci_pause_recording: false,
          compliance_replaced: false,
          matched_legal_script_id: null,
        });
      }
      this.state = OutboundFsmState.RECORDING_CONSENT;
      this.fast_path_turns += 1;
      return Object.freeze({
        state: this.state,
        handled_by: "fsm_consent_gate",
        spoken_text:
          "为保障服务合规，需先征得您的录音同意后方可继续介绍，如您同意请说“好的”或“同意录音”，如需结束请告知。",
        pci_pause_recording: false,
        compliance_replaced: false,
        matched_legal_script_id: null,
      });
    }

    if (clsRes.intent === "book_callback") {
      this.state = OutboundFsmState.CLOSED_BOOKED;
      this.fast_path_turns += 1;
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
      this.llm_handoff_turns += 1;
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

    this.fast_path_turns += 1;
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
