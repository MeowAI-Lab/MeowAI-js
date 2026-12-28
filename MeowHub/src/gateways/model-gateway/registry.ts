/**
 * Stage 3 Model Registry: 5-Slot Physical Isolation, VLM Normalization, Cross-Cloud IDs & Virtual Keys.
 */

import {
  type Aes256GcmVaultCipher,
  type ModelSlotKind,
  Rational,
  resolveModelCapabilities,
} from "@meowai/core";

export type CloudTargetKind =
  | "native"
  | "bedrock_messages"
  | "bedrock_invoke_legacy"
  | "vertex"
  | "azure";

export class ModelSlotMismatchError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "ModelSlotMismatchError";
  }
}

export class VirtualKeyPolicyError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "VirtualKeyPolicyError";
  }
}

export interface RegisteredSlotModel {
  readonly slot: ModelSlotKind;
  readonly provider: string;
  readonly model_id: string;
  readonly supports_vision: boolean;
  readonly is_reasoning_model: boolean;
}

export class FiveSlotModelRegistry {
  private readonly _slots: Record<ModelSlotKind, RegisteredSlotModel[]> = {
    llm: [],
    embedding: [],
    rerank: [],
    stt: [],
    tts: [],
  };

  public register(input: {
    slot: ModelSlotKind;
    provider: string;
    model_id: string;
    supports_vision?: boolean;
  }): RegisteredSlotModel {
    const caps = resolveModelCapabilities(input.provider, input.model_id);
    if (caps.slot !== input.slot) {
      throw new ModelSlotMismatchError(
        `MODEL_SLOT_MISMATCH: model '${input.model_id}' belongs to slot '${caps.slot}', forbidden in isolated slot '${input.slot}'`,
      );
    }
    if (input.slot !== "llm" && (caps.is_reasoning_model || caps.strips_inline_think_tags)) {
      throw new ModelSlotMismatchError(
        `REASONING_MODEL_FORBIDDEN_IN_NON_LLM_SLOT:${input.model_id}->${input.slot}`,
      );
    }
    const rec: RegisteredSlotModel = Object.freeze({
      slot: input.slot,
      provider: input.provider.trim().toLowerCase(),
      model_id: input.model_id.trim(),
      supports_vision: Boolean(input.supports_vision),
      is_reasoning_model: caps.is_reasoning_model || caps.strips_inline_think_tags,
    });
    this._slots[input.slot] = this._slots[input.slot].filter(
      (m) => !(m.provider === rec.provider && m.model_id === rec.model_id),
    );
    this._slots[input.slot].push(rec);
    return rec;
  }

  public assertModelInSlot(input: {
    slot: ModelSlotKind;
    provider: string;
    model_id: string;
  }): RegisteredSlotModel {
    const normP = input.provider.trim().toLowerCase();
    const normM = input.model_id.trim();
    const found = this._slots[input.slot].find(
      (m) => m.provider === normP && m.model_id === normM,
    );
    if (found) return found;
    const caps = resolveModelCapabilities(input.provider, input.model_id);
    if (caps.slot !== input.slot) {
      throw new ModelSlotMismatchError(
        `MODEL_SLOT_MISMATCH: model '${input.model_id}' belongs to slot '${caps.slot}', cannot be called on slot '${input.slot}'`,
      );
    }
    throw new ModelSlotMismatchError(
      `MODEL_NOT_REGISTERED_IN_SLOT:${input.slot}:${input.provider}/${input.model_id}`,
    );
  }

  public snapshot(): Record<ModelSlotKind, RegisteredSlotModel[]> {
    return {
      llm: [...this._slots.llm],
      embedding: [...this._slots.embedding],
      rerank: [...this._slots.rerank],
      stt: [...this._slots.stt],
      tts: [...this._slots.tts],
    };
  }
}

export const DEFAULT_VLM_PLACEHOLDER_INSTRUCTION =
  "Analyze the attached image and answer concisely.";

export function normalizeVlmMessages(
  messages: ReadonlyArray<Record<string, unknown>>,
  options: { supports_vision: boolean; placeholder_text?: string },
): { messages: Array<Record<string, unknown>>; filled_count: number } {
  if (!options.supports_vision) {
    return { messages: messages.map((m) => ({ ...m })), filled_count: 0 };
  }
  const placeholder = options.placeholder_text ?? DEFAULT_VLM_PLACEHOLDER_INSTRUCTION;
  let filled = 0;
  const out = messages.map((raw) => {
    const msg: Record<string, unknown> = { ...raw };
    if (String(msg["role"] ?? "").toLowerCase() === "user" && Array.isArray(msg["content"])) {
      const parts = (msg["content"] as unknown[]).map((p) =>
        p && typeof p === "object" && !Array.isArray(p)
          ? { ...(p as Record<string, unknown>) }
          : p,
      );
      const hasImage = parts.some((p) => {
        if (!p || typeof p !== "object" || Array.isArray(p)) return false;
        const t = String((p as Record<string, unknown>)["type"] ?? "").toLowerCase();
        return t === "image_url" || t === "image" || t === "input_image";
      });
      const hasText = parts.some((p) => {
        if (!p || typeof p !== "object" || Array.isArray(p)) return false;
        const rec = p as Record<string, unknown>;
        const t = String(rec["type"] ?? "").toLowerCase();
        return (t === "text" || t === "input_text") && Boolean(String(rec["text"] ?? "").trim());
      });
      if (hasImage && !hasText) {
        parts.unshift({ type: "text", text: placeholder });
        msg["content"] = parts;
        filled += 1;
      }
    }
    return msg;
  });
  return { messages: out, filled_count: filled };
}

export const DEFAULT_CROSS_CLOUD_MODEL_MAP: Readonly<
  Record<string, Partial<Record<CloudTargetKind, string>>>
> = Object.freeze({
  "claude-sonnet-5-5": {
    native: "claude-sonnet-5-5",
    bedrock_messages: "global.anthropic.claude-sonnet-5-5-v1:0",
    bedrock_invoke_legacy: "anthropic.claude-sonnet-5-5-20260514-v1:0",
    vertex: "claude-sonnet-5-5@20260514",
  },
  "claude-sonnet-4-6": {
    native: "claude-sonnet-4-6",
    bedrock_messages: "global.anthropic.claude-sonnet-4-6-v1:0",
    bedrock_invoke_legacy: "anthropic.claude-sonnet-4-6-20250929-v1:0",
    vertex: "claude-sonnet-4-6@20250929",
  },
  "gpt-5.5": {
    native: "gpt-5.5",
    azure: "gpt-5.5-2026-01",
  },
  "gemini-2.5-pro": {
    native: "gemini-2.5-pro",
    vertex: "publishers/google/models/gemini-2.5-pro",
  },
});

export class CrossCloudModelIdMapper {
  private readonly _mappings = new Map<string, Partial<Record<CloudTargetKind, string>>>();

  public constructor(mappings = DEFAULT_CROSS_CLOUD_MODEL_MAP) {
    for (const [k, v] of Object.entries(mappings)) {
      this._mappings.set(k, { ...v });
    }
  }

  public registerMapping(
    canonicalModelId: string,
    targets: Partial<Record<CloudTargetKind, string>>,
  ): void {
    this._mappings.set(canonicalModelId.trim(), { ...targets });
  }

  public translate(canonicalModelId: string, targetCloud: CloudTargetKind): string {
    const entry = this._mappings.get(canonicalModelId.trim());
    const translated = entry?.[targetCloud];
    if (!translated) {
      throw new Error(`CROSS_CLOUD_MODEL_ID_UNMAPPED:${canonicalModelId}->${targetCloud}`);
    }
    if (targetCloud === "bedrock_messages" && !translated.startsWith("global.")) {
      throw new Error(`BEDROCK_MESSAGES_REQUIRES_GLOBAL_PREFIX:${translated}`);
    }
    if (targetCloud === "bedrock_invoke_legacy" && translated.startsWith("global.")) {
      throw new Error(`BEDROCK_LEGACY_INVOKE_FORBIDS_GLOBAL_PREFIX:${translated}`);
    }
    return translated;
  }
}

export class VirtualKeyModelPolicy {
  public readonly virtual_key_id: string;
  public readonly org_id: string;
  public readonly allowed_models: ReadonlySet<string>;
  public readonly rpm_limit: number;
  public readonly tpm_limit: number;
  public readonly monthly_usd_cap: Rational;

  public constructor(input: {
    virtual_key_id: string;
    org_id: string;
    allowed_models: Iterable<string>;
    rpm_limit?: number;
    tpm_limit?: number;
    monthly_usd_cap?: Rational;
  }) {
    this.virtual_key_id = input.virtual_key_id;
    this.org_id = input.org_id;
    this.allowed_models = new Set(input.allowed_models);
    this.rpm_limit = input.rpm_limit ?? 60;
    this.tpm_limit = input.tpm_limit ?? 120_000;
    this.monthly_usd_cap = input.monthly_usd_cap ?? Rational.of(500n, 1n);
  }

  public assertModelAllowed(modelId: string): void {
    if (!this.allowed_models.has("*") && !this.allowed_models.has(modelId)) {
      throw new VirtualKeyPolicyError(
        `VIRTUAL_KEY_MODEL_NOT_ALLOWED:key=${this.virtual_key_id} model=${modelId}`,
      );
    }
  }
}

export class KmsProviderKeyVault {
  private readonly _cipher: Aes256GcmVaultCipher;
  private readonly _encryptedKeys = new Map<string, { version: number; ciphertext: string }>();
  private readonly _vkPolicies = new Map<string, VirtualKeyModelPolicy>();

  public constructor(vaultCipher: Aes256GcmVaultCipher) {
    this._cipher = vaultCipher;
  }

  public setProviderKey(provider: string, rawApiKey: string): number {
    const norm = provider.trim().toLowerCase();
    if (!norm || !rawApiKey.trim()) {
      throw new Error("PROVIDER_AND_API_KEY_REQUIRED");
    }
    const prev = this._encryptedKeys.get(norm)?.version ?? 0;
    const next = prev + 1;
    const ct = this._cipher.encrypt(rawApiKey.trim(), { aad: `kms_provider:${norm}:v${next}` });
    this._encryptedKeys.set(norm, { version: next, ciphertext: ct });
    return next;
  }

  public rotateProviderKey(provider: string, newApiKey: string): number {
    return this.setProviderKey(provider, newApiKey);
  }

  public resolveProviderKey(provider: string): { version: number; api_key: string } {
    const norm = provider.trim().toLowerCase();
    const item = this._encryptedKeys.get(norm);
    if (!item) {
      throw new Error(`PROVIDER_KEY_NOT_IN_KMS_VAULT:${norm}`);
    }
    return {
      version: item.version,
      api_key: this._cipher.decrypt(item.ciphertext, {
        aad: `kms_provider:${norm}:v${item.version}`,
      }),
    };
  }

  public bindVirtualKeyPolicy(policy: VirtualKeyModelPolicy): void {
    this._vkPolicies.set(policy.virtual_key_id, policy);
  }

  public getVirtualKeyPolicy(virtualKeyId: string): VirtualKeyModelPolicy | null {
    return this._vkPolicies.get(virtualKeyId) ?? null;
  }
}
