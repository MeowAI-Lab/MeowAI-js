/**
 * Composable Capability / Processor Pipeline & ProviderHistoryCompat (Ch 9 / PydanticAI / Mastra).
 */

import { TaintLevel, type LLMRequest, type Message } from "../domain/models.js";
import {
  assertNoDirectInjection,
  fenceUntrustedEvidence,
  stripInvisibleControls,
} from "../security/injection.js";
import { DualEndPIIGateway } from "../security/pii.js";

export const VENDOR_PRIVATE_METADATA_KEYS: ReadonlySet<string> = new Set([
  "cache_control",
  "prompt_cache_key",
  "anthropic_beta",
  "openai_reasoning_encrypted",
]);

export interface RequestProcessor {
  readonly name: string;
  processRequest(request: LLMRequest, state: Record<string, unknown>): Promise<LLMRequest>;
}

export class UnicodeAndInjectionProcessor implements RequestProcessor {
  public readonly name = "unicode_and_injection";

  public async processRequest(
    request: LLMRequest,
    _state: Record<string, unknown>,
  ): Promise<LLMRequest> {
    const updated: Message[] = request.messages.map((msg) => {
      if (msg.role === "user") {
        const safe = assertNoDirectInjection(msg.content);
        return { ...msg, content: safe };
      }
      if (msg.role === "tool") {
        const rawTaintMeta = msg.metadata["taint"];
        let taint: TaintLevel;
        if (rawTaintMeta === undefined || rawTaintMeta === null) {
          taint = TaintLevel.TRUSTED;
        } else {
          const rawTaint = String(rawTaintMeta);
          taint = rawTaint === TaintLevel.TRUSTED ? TaintLevel.TRUSTED : TaintLevel.UNTRUSTED;
        }
        const chunkId = String(msg.metadata["chunk_id"] ?? msg.tool_call_id ?? "tool");
        const fenced = fenceUntrustedEvidence(stripInvisibleControls(msg.content), {
          chunkId,
          taintLevel: taint,
        });
        return { ...msg, content: fenced };
      }
      return msg;
    });
    return { ...request, messages: updated };
  }
}

export class FailClosedPIIProcessor implements RequestProcessor {
  public readonly name = "fail_closed_pii";
  private readonly pii: DualEndPIIGateway;

  public constructor(piiGateway?: DualEndPIIGateway | null) {
    this.pii = piiGateway ?? new DualEndPIIGateway();
  }

  public async processRequest(
    request: LLMRequest,
    state: Record<string, unknown>,
  ): Promise<LLMRequest> {
    let placeholderMap: Record<string, string> = {
      ...((state["pii_map"] as Record<string, string> | undefined) ?? {}),
    };
    const updated: Message[] = [];
    for (const msg of request.messages) {
      if ((msg.role === "user" || msg.role === "tool") && msg.content) {
        const res = await this.pii.redactForLlm(msg.content, { existingMap: placeholderMap });
        placeholderMap = res.placeholder_map;
        updated.push({ ...msg, content: res.redacted_text });
      } else {
        updated.push(msg);
      }
    }
    state["pii_map"] = placeholderMap;
    return { ...request, messages: updated };
  }
}

export class ProviderHistoryCompatProcessor implements RequestProcessor {
  public readonly name = "provider_history_compat";

  public async processRequest(
    request: LLMRequest,
    state: Record<string, unknown>,
  ): Promise<LLMRequest> {
    const switched = Boolean(state["provider_switched"]);
    const cleaned: Message[] = [];
    const validCallIds = new Set<string>();

    for (const msg of request.messages) {
      const meta: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(msg.metadata)) {
        if (!(switched && VENDOR_PRIVATE_METADATA_KEYS.has(k))) {
          meta[k] = v;
        }
      }

      if (msg.role === "assistant") {
        for (const tc of msg.tool_calls) {
          validCallIds.add(tc.call_id);
        }
        const thinking = switched ? [] : [...msg.thinking_blocks];
        cleaned.push({ ...msg, thinking_blocks: thinking, metadata: meta });
      } else if (msg.role === "tool") {
        if (msg.tool_call_id && !validCallIds.has(msg.tool_call_id)) {
          continue;
        }
        cleaned.push({ ...msg, metadata: meta });
      } else {
        cleaned.push({ ...msg, metadata: meta });
      }
    }

    return {
      ...request,
      messages: cleaned,
      prompt_cache_key: switched ? null : request.prompt_cache_key,
    };
  }
}

export class ProcessorPipeline {
  public readonly processors: RequestProcessor[];

  public constructor(processors: RequestProcessor[] = []) {
    this.processors = [...processors];
  }

  public async runBeforeModel(
    request: LLMRequest,
    state: Record<string, unknown>,
  ): Promise<LLMRequest> {
    let current = request;
    for (const proc of this.processors) {
      current = await proc.processRequest(current, state);
    }
    return current;
  }
}
