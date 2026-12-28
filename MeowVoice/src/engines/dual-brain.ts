/**
 * 2026 Production Paradigm A: Dual-Brain Client Delegation (3-Level Anti-Miss + Persist-First Revision).
 */

import crypto from "node:crypto";

import type { ExternalDstStore } from "../context/dst-store.js";
import { DelegationFallbackLevel, type EchoBrief } from "../models.js";

export type BackendDelegateFn = (
  sessionId: string,
  transcript: string,
  revision: number,
  extraContext: Record<string, unknown>,
) => Promise<Record<string, unknown>>;

export type DecisionsClassifierFn = (transcript: string) => Promise<boolean>;

export interface DelegationOutcome {
  readonly delegated: boolean;
  readonly fallback_level: DelegationFallbackLevel | null;
  readonly revision: number;
  readonly stale_discarded: boolean;
  readonly backend_result: Record<string, unknown> | null;
  readonly echo_brief: EchoBrief | null;
  readonly request_id?: string | null;
}

export class DualBrainDelegator {
  public static readonly ACTION_TRIGGERS = [
    "err-bus",
    "402",
    "故障",
    "报修",
    "审批",
    "退款",
    "赔偿",
    "维保",
    "合同",
    "工单",
    "异常",
    "重启",
    "订单",
  ] as const;

  public static readonly CONDITIONAL_REPLY_MARKERS = [
    "前提",
    "除非",
    "只要",
    "但是",
    "不过",
    "如果",
    "要是",
    "provided",
    "unless",
    "as long as",
    "before ",
    "if ",
  ] as const;

  public readonly dst_store: ExternalDstStore;
  public readonly unclassified_silence_settle_ms: number;
  private readonly _action_triggers: readonly string[];
  private readonly _decisions_classifier: DecisionsClassifierFn | null;

  public constructor(
    dstStore: ExternalDstStore,
    options: {
      unclassifiedSilenceSettleMs?: number;
      extraActionTriggers?: readonly string[];
      decisionsClassifier?: DecisionsClassifierFn | null;
    } = {},
  ) {
    this.dst_store = dstStore;
    this.unclassified_silence_settle_ms = options.unclassifiedSilenceSettleMs ?? 1800;
    this._action_triggers = Array.from(
      new Set([
        ...DualBrainDelegator.ACTION_TRIGGERS.map((k) => k.toLowerCase()),
        ...(options.extraActionTriggers ?? []).map((k) => k.toLowerCase()),
      ]),
    );
    this._decisions_classifier = options.decisionsClassifier ?? null;
  }

  public determineFallbackLevel(options: {
    frontBrainDelegated: boolean;
    transcript: string;
    silenceElapsedMs: number;
  }): DelegationFallbackLevel | null {
    if (options.frontBrainDelegated) {
      return DelegationFallbackLevel.NATIVE_DELEGATION;
    }
    const lower = options.transcript.toLowerCase();
    if (
      this._action_triggers.some((kw) => lower.includes(kw)) ||
      DualBrainDelegator.CONDITIONAL_REPLY_MARKERS.some((mk) => lower.includes(mk))
    ) {
      return DelegationFallbackLevel.TRANSCRIPT_RECOVERY;
    }
    if (
      options.silenceElapsedMs >= this.unclassified_silence_settle_ms &&
      options.transcript.trim().length > 0
    ) {
      return DelegationFallbackLevel.SETTLED_UNCLASSIFIED;
    }
    return null;
  }

  public async determineFallbackLevelAsync(options: {
    frontBrainDelegated: boolean;
    transcript: string;
    silenceElapsedMs: number;
  }): Promise<DelegationFallbackLevel | null> {
    const syncLevel = this.determineFallbackLevel(options);
    if (
      syncLevel === DelegationFallbackLevel.NATIVE_DELEGATION ||
      syncLevel === DelegationFallbackLevel.TRANSCRIPT_RECOVERY
    ) {
      return syncLevel;
    }
    if (this._decisions_classifier && options.transcript.trim().length > 0) {
      try {
        if (await this._decisions_classifier(options.transcript)) {
          return DelegationFallbackLevel.TRANSCRIPT_RECOVERY;
        }
      } catch {
        // Fail open to sync fallback level on side-channel classifier error
      }
    }
    return syncLevel;
  }

  public static buildIdempotentRequestId(
    sessionId: string,
    revision: number,
    transcript: string,
  ): string {
    const digest = crypto
      .createHash("sha256")
      .update(`${sessionId}:${revision}:${transcript.trim()}`, "utf8")
      .digest("hex")
      .slice(0, 12);
    return `req_${sessionId}_r${revision}_${digest}`;
  }

  public async delegateWithRevisionGuard(options: {
    sessionId: string;
    transcript: string;
    frontBrainDelegated: boolean;
    silenceElapsedMs: number;
    backendFn: BackendDelegateFn;
    extraContext?: Record<string, unknown> | null;
    requireEchoBrief?: boolean;
    existingRevision?: number | null;
  }): Promise<DelegationOutcome> {
    const level = await this.determineFallbackLevelAsync({
      frontBrainDelegated: options.frontBrainDelegated,
      transcript: options.transcript,
      silenceElapsedMs: options.silenceElapsedMs,
    });
    if (level === null) {
      const curRev =
        options.existingRevision ?? (await this.dst_store.currentRevision(options.sessionId));
      return Object.freeze({
        delegated: false,
        fallback_level: null,
        revision: curRev,
        stale_discarded: false,
        backend_result: null,
        echo_brief: null,
        request_id: null,
      });
    }

    // HARD INVARIANT: monotonic revision MUST already be persisted BEFORE calling slow backend!
    const persistedRev =
      options.existingRevision != null
        ? options.existingRevision
        : await this.dst_store.persistRevisionBump(options.sessionId);
    const requestId = DualBrainDelegator.buildIdempotentRequestId(
      options.sessionId,
      persistedRev,
      options.transcript,
    );
    const echo = options.requireEchoBrief
      ? DualBrainDelegator.buildEchoBrief(options.transcript)
      : null;

    const result = await options.backendFn(options.sessionId, options.transcript, persistedRev, {
      fallback_level: level,
      request_id: requestId,
      ...(options.extraContext ?? {}),
    });

    const latestRev = await this.dst_store.currentRevision(options.sessionId);
    if (latestRev > persistedRev) {
      return Object.freeze({
        delegated: true,
        fallback_level: level,
        revision: persistedRev,
        stale_discarded: true,
        backend_result: null,
        echo_brief: echo,
        request_id: requestId,
      });
    }

    if (echo) {
      const entityVal = String(echo.extracted_fields["item_or_code"] ?? "");
      await this.dst_store.updateSlots(options.sessionId, {
        currentIntent: level,
        entityId: entityVal && entityVal !== "UNSPECIFIED" ? entityVal : null,
        slots: { ...echo.extracted_fields },
      });
    } else {
      const match = /(?:订单|工单|ERR-[A-Z0-9-]+|ITEM-[A-Z0-9-]+)\s*([A-Z0-9-]*)/i.exec(
        options.transcript,
      );
      if (match) {
        await this.dst_store.updateSlots(options.sessionId, {
          currentIntent: level,
          entityId: match[0].trim(),
        });
      }
    }

    return Object.freeze({
      delegated: true,
      fallback_level: level,
      revision: persistedRev,
      stale_discarded: false,
      backend_result: result,
      echo_brief: echo,
      request_id: requestId,
    });
  }

  public static detectMessyDictation(utterance: string): boolean {
    const text = utterance.trim();
    if (text.length >= 45) return true;
    const lower = text.toLowerCase();
    const markers = [
      "不对",
      "算了",
      "改成",
      "换成",
      "更正",
      "重新说",
      "不是那个",
      "actually",
      "wait no",
      "instead",
    ];
    return markers.some((m) => lower.includes(m));
  }

  public static buildEchoBrief(messyDictation: string): EchoBrief {
    const skuMatch = /([A-Z]{2,5}-[A-Z0-9-]+|ERR-[A-Z0-9-]+)/i.exec(messyDictation);
    const qtyMatch = /(\d+|一|两|二|三|四|五)\s*(?:台|套|个|件)/.exec(messyDictation);
    const siteMatch = /(?:发往|送到|寄到|到|至)([\u4e00-\u9fa5A-Za-z0-9_-]{2,20})/.exec(
      messyDictation,
    );

    const cnMap: Record<string, number> = { 一: 1, 两: 2, 二: 2, 三: 3, 四: 4, 五: 5 };
    let qtyVal: number | string = 1;
    if (qtyMatch && qtyMatch[1]) {
      const rawQty = qtyMatch[1];
      qtyVal = /^\d+$/.test(rawQty) ? Number.parseInt(rawQty, 10) : (cnMap[rawQty] ?? rawQty);
    }

    const extracted: Record<string, unknown> = {
      item_or_code: skuMatch?.[1] ? skuMatch[1].toUpperCase() : "UNSPECIFIED",
      quantity: qtyVal,
      destination: siteMatch?.[1] ?? "UNSPECIFIED",
      priority:
        messyDictation.includes("加急") || messyDictation.includes("紧急")
          ? "urgent"
          : "standard",
    };

    return {
      brief_id: `eb_${crypto.randomUUID().replace(/-/g, "").slice(0, 8)}`,
      verbatim_quotes: [messyDictation.trim().slice(0, 180)],
      extracted_fields: extracted,
      proposed_action:
        `确认信息：对象=${String(extracted["item_or_code"])}，数量=${String(extracted["quantity"])}，` +
        `目标=${String(extracted["destination"])}（优先级=${String(extracted["priority"])}）`,
      confirmed: false,
    };
  }
}
