/**
 * Stage 5 Special Enterprise Delivery: Data Classification Routing, Pluggable SM4,
 * Domestic 4-Fold Admission + Dual Watermarking, Overseas Physical Split & Xinchuang Model Artifact Guard.
 */

import crypto from "node:crypto";
import path from "node:path";

import { utcNowIso } from "../models.js";

export class ComplianceViolationError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "ComplianceViolationError";
  }
}

export enum DataClassification {
  PUBLIC = "PUBLIC",
  INTERNAL = "INTERNAL",
  CONFIDENTIAL = "CONFIDENTIAL",
  SECRET = "SECRET",
}

export interface DataClassificationRouteDecision {
  readonly classification: DataClassification;
  readonly route_target: "cloud_flagship" | "private_local_model";
  readonly selected_model: string;
  readonly require_sm4_encryption: boolean;
  readonly allow_public_cloud_egress: boolean;
}

export class DataClassificationRouter {
  public readonly cloud_flagship_model: string;
  public readonly private_local_model: string;
  public readonly strict_internal_private: boolean;

  public constructor(
    options: {
      cloud_flagship_model?: string;
      private_local_model?: string;
      strict_internal_private?: boolean;
    } = {},
  ) {
    this.cloud_flagship_model = options.cloud_flagship_model ?? "claude-sonnet-4-6";
    this.private_local_model = options.private_local_model ?? "meowharness-native";
    this.strict_internal_private = Boolean(options.strict_internal_private);
  }

  public decideRoute(classification: DataClassification): DataClassificationRouteDecision {
    if (
      classification === DataClassification.CONFIDENTIAL ||
      classification === DataClassification.SECRET ||
      (classification === DataClassification.INTERNAL && this.strict_internal_private)
    ) {
      return Object.freeze({
        classification,
        route_target: "private_local_model",
        selected_model: this.private_local_model,
        require_sm4_encryption: true,
        allow_public_cloud_egress: false,
      });
    }
    return Object.freeze({
      classification,
      route_target: "cloud_flagship",
      selected_model: this.cloud_flagship_model,
      require_sm4_encryption: false,
      allow_public_cloud_egress: true,
    });
  }

  public assertProviderAllowed(
    classification: DataClassification,
    isPublicCloud: boolean,
  ): DataClassificationRouteDecision {
    const decision = this.decideRoute(classification);
    if (isPublicCloud && !decision.allow_public_cloud_egress) {
      throw new ComplianceViolationError(
        `CLASSIFIED_DATA_PUBLIC_CLOUD_FORBIDDEN:classification=${classification}`,
      );
    }
    return decision;
  }
}

export interface Sm4CipherProtocol {
  readonly backend_name: string;
  readonly is_certified_sm4_backend: boolean;
  encrypt(plaintext: Buffer, key: Buffer, aad?: Buffer): Buffer;
  decrypt(ciphertext: Buffer, key: Buffer, aad?: Buffer): Buffer;
}

export class PluggableSm4Adapter implements Sm4CipherProtocol {
  private static readonly MAGIC_SM4 = 0x01;
  private static readonly MAGIC_AES_GCM = 0x02;
  private readonly _nativeSm4: boolean;

  public constructor(options: { require_certified_backend?: boolean } = {}) {
    this._nativeSm4 = crypto.getCiphers().includes("sm4-cbc");
    if (options.require_certified_backend && !this._nativeSm4) {
      throw new ComplianceViolationError(
        "SM4_CERTIFIED_BACKEND_REQUIRED:OpenSSL sm4-cbc cipher unavailable in current runtime",
      );
    }
  }

  public get backend_name(): string {
    return this._nativeSm4 ? "openssl-sm4-cbc-hmac" : "aes-256-gcm-dev-fallback";
  }

  public get is_certified_sm4_backend(): boolean {
    return this._nativeSm4;
  }

  private static validateKey(key: Buffer): void {
    if (key.length !== 16) throw new Error("SM4_KEY_MUST_BE_16_BYTES");
  }

  private static deriveSubkeys(key: Buffer, context: string, len: number): Buffer {
    return Buffer.from(
      crypto.hkdfSync("sha256", key, Buffer.from("meowhub-sm4-v2", "ascii"), Buffer.from(context, "ascii"), len),
    );
  }

  private static buildDelimitedMacInput(versionByte: number, iv: Buffer, aad: Buffer, ct: Buffer): Buffer {
    const hdr = Buffer.alloc(1 + 4 + 4 + 4);
    hdr.writeUInt8(versionByte, 0);
    hdr.writeUInt32BE(iv.length, 1);
    hdr.writeUInt32BE(aad.length, 5);
    hdr.writeUInt32BE(ct.length, 9);
    return Buffer.concat([hdr, iv, aad, ct]);
  }

  public encrypt(plaintext: Buffer, key: Buffer, aad: Buffer = Buffer.alloc(0)): Buffer {
    PluggableSm4Adapter.validateKey(key);
    if (this._nativeSm4) {
      const encKey = PluggableSm4Adapter.deriveSubkeys(key, "sm4-enc", 16);
      const macKey = PluggableSm4Adapter.deriveSubkeys(key, "sm4-mac", 32);
      const iv = crypto.randomBytes(16);
      const cipher = crypto.createCipheriv("sm4-cbc", encKey, iv);
      const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
      const mac = crypto
        .createHmac("sha256", macKey)
        .update(PluggableSm4Adapter.buildDelimitedMacInput(PluggableSm4Adapter.MAGIC_SM4, iv, aad, ct))
        .digest();
      const ver = Buffer.from([PluggableSm4Adapter.MAGIC_SM4]);
      return Buffer.from(Buffer.concat([ver, iv, mac, ct]).toString("base64"), "ascii");
    }

    // Standard authenticated AES-256-GCM fallback with HKDF-derived key & length-delimited AAD
    const aesKey = PluggableSm4Adapter.deriveSubkeys(key, "aes256gcm-enc", 32);
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", aesKey, iv);
    const aadLen = Buffer.alloc(5);
    aadLen.writeUInt8(PluggableSm4Adapter.MAGIC_AES_GCM, 0);
    aadLen.writeUInt32BE(aad.length, 1);
    cipher.setAAD(Buffer.concat([aadLen, aad]));
    const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    const ver = Buffer.from([PluggableSm4Adapter.MAGIC_AES_GCM]);
    return Buffer.from(Buffer.concat([ver, iv, tag, ct]).toString("base64"), "ascii");
  }

  public decrypt(ciphertext: Buffer, key: Buffer, aad: Buffer = Buffer.alloc(0)): Buffer {
    PluggableSm4Adapter.validateKey(key);
    const raw = Buffer.from(ciphertext.toString("ascii"), "base64");
    if (raw.length < 1) throw new ComplianceViolationError("SM4_CIPHERTEXT_TRUNCATED");
    const ver = raw[0];

    if (ver === PluggableSm4Adapter.MAGIC_SM4) {
      if (!this._nativeSm4) {
        throw new ComplianceViolationError(
          "SM4_BACKEND_UNAVAILABLE_FOR_CIPHERTEXT:OpenSSL sm4-cbc required",
        );
      }
      if (raw.length < 1 + 16 + 32) {
        throw new ComplianceViolationError("SM4_CIPHERTEXT_TRUNCATED");
      }
      const iv = raw.subarray(1, 17);
      const mac = raw.subarray(17, 49);
      const ct = raw.subarray(49);
      const encKey = PluggableSm4Adapter.deriveSubkeys(key, "sm4-enc", 16);
      const macKey = PluggableSm4Adapter.deriveSubkeys(key, "sm4-mac", 32);
      const expected = crypto
        .createHmac("sha256", macKey)
        .update(PluggableSm4Adapter.buildDelimitedMacInput(PluggableSm4Adapter.MAGIC_SM4, iv, aad, ct))
        .digest();
      if (!crypto.timingSafeEqual(mac, expected)) {
        throw new ComplianceViolationError("SM4_AUTH_TAG_VERIFICATION_FAILED");
      }
      const decipher = crypto.createDecipheriv("sm4-cbc", encKey, iv);
      return Buffer.concat([decipher.update(ct), decipher.final()]);
    }

    if (ver === PluggableSm4Adapter.MAGIC_AES_GCM) {
      if (raw.length < 1 + 12 + 16) {
        throw new ComplianceViolationError("SM4_CIPHERTEXT_TRUNCATED");
      }
      const iv = raw.subarray(1, 13);
      const tag = raw.subarray(13, 29);
      const ct = raw.subarray(29);
      const aesKey = PluggableSm4Adapter.deriveSubkeys(key, "aes256gcm-enc", 32);
      const decipher = crypto.createDecipheriv("aes-256-gcm", aesKey, iv);
      const aadLen = Buffer.alloc(5);
      aadLen.writeUInt8(PluggableSm4Adapter.MAGIC_AES_GCM, 0);
      aadLen.writeUInt32BE(aad.length, 1);
      decipher.setAAD(Buffer.concat([aadLen, aad]));
      decipher.setAuthTag(tag);
      try {
        return Buffer.concat([decipher.update(ct), decipher.final()]);
      } catch {
        throw new ComplianceViolationError("SM4_AUTH_TAG_VERIFICATION_FAILED");
      }
    }

    throw new ComplianceViolationError("SM4_AUTH_TAG_VERIFICATION_FAILED");
  }
}

export interface DomesticComplianceChecklist {
  readonly algorithm_filing_id: string;
  readonly llm_filing_id: string;
  readonly mlps_level?: number;
  readonly industry_verification_passed?: boolean;
  readonly watermark_secret?: string;
}

export class DomesticComplianceGate {
  public readonly checklist: Required<DomesticComplianceChecklist>;

  public constructor(checklist: DomesticComplianceChecklist) {
    this.checklist = {
      algorithm_filing_id: checklist.algorithm_filing_id,
      llm_filing_id: checklist.llm_filing_id,
      mlps_level: checklist.mlps_level ?? 3,
      industry_verification_passed: checklist.industry_verification_passed ?? true,
      watermark_secret: checklist.watermark_secret ?? "meowhub-watermark-signing-key",
    };
  }

  public validateFourFoldAdmission(): Record<string, unknown> {
    const errors: string[] = [];
    if (!this.checklist.algorithm_filing_id.trim()) errors.push("MISSING_ALGORITHM_FILING_ID");
    if (!this.checklist.llm_filing_id.trim()) errors.push("MISSING_LLM_FILING_ID");
    if (this.checklist.mlps_level < 3) {
      errors.push(`MLPS_LEVEL_BELOW_3:${this.checklist.mlps_level}`);
    }
    if (!this.checklist.industry_verification_passed) {
      errors.push("INDUSTRY_STRONG_VERIFICATION_FAILED");
    }
    if (errors.length > 0) {
      throw new ComplianceViolationError(`DOMESTIC_FOUR_FOLD_ADMISSION_FAILED:${errors.join(",")}`);
    }
    return {
      passed: true,
      algorithm_filing_id: this.checklist.algorithm_filing_id,
      llm_filing_id: this.checklist.llm_filing_id,
      mlps_level: this.checklist.mlps_level,
      industry_verification_passed: true,
    };
  }

  public injectDualWatermark(
    content: string,
    input: { model_id: string; org_id: string; trace_id: string },
  ): Record<string, unknown> {
    const ts = utcNowIso();
    const explicitPrefix = `[AI生成内容标识 | 备案:${this.checklist.llm_filing_id}] `;
    const markedText = content.startsWith("[AI生成内容标识") ? content : `${explicitPrefix}${content}`;
    const payload = `${input.org_id}|${input.model_id}|${input.trace_id}|${this.checklist.llm_filing_id}|${ts}`;
    const digest = crypto
      .createHmac("sha256", this.checklist.watermark_secret)
      .update(payload, "utf8")
      .digest("hex");
    return {
      content: markedText,
      explicit_label_present: true,
      implicit_metadata: {
        algorithm_filing_id: this.checklist.algorithm_filing_id,
        llm_filing_id: this.checklist.llm_filing_id,
        org_id: input.org_id,
        model_id: input.model_id,
        trace_id: input.trace_id,
        generated_at: ts,
        watermark_hmac_sha256: digest,
      },
    };
  }
}

export class OverseasTopologyValidator {
  public readonly prohibited_cross_border_targets: Set<string>;

  public constructor(prohibited?: Iterable<string>) {
    this.prohibited_cross_border_targets = new Set(
      [...(prohibited ?? ["cn-mainland-onprem"])].map((r) => r.trim().toLowerCase()),
    );
  }

  public validateTopology(input: {
    app_region: string;
    storage_region: string;
    require_physical_separation?: boolean;
    allowed_storage_regions?: Iterable<string> | null;
  }): Record<string, unknown> {
    const appR = input.app_region.trim().toLowerCase();
    const stR = input.storage_region.trim().toLowerCase();
    const requireSep = input.require_physical_separation ?? true;
    if (!appR || !stR) throw new ComplianceViolationError("OVERSEAS_TOPOLOGY_REGIONS_REQUIRED");
    if (this.prohibited_cross_border_targets.has(stR)) {
      throw new ComplianceViolationError(`OVERSEAS_PROHIBITED_CROSS_BORDER_STORAGE:${stR}`);
    }
    if (input.allowed_storage_regions) {
      const allowed = new Set([...input.allowed_storage_regions].map((r) => r.trim().toLowerCase()));
      if (!allowed.has(stR)) {
        throw new ComplianceViolationError(
          `OVERSEAS_STORAGE_REGION_NOT_ALLOWED:${stR}:allowed=${JSON.stringify([...allowed].sort())}`,
        );
      }
    }
    if (requireSep && appR === stR) {
      throw new ComplianceViolationError(
        `OVERSEAS_PHYSICAL_SEPARATION_REQUIRED:app_region==storage_region==${appR}`,
      );
    }
    return {
      valid: true,
      app_region: appR,
      storage_region: stR,
      physically_separated: appR !== stR,
    };
  }
}

export interface ApprovedModelArtifact {
  readonly artifact_name: string;
  readonly extension: string;
  readonly accelerator_vendor: string;
  readonly sha256_digest: string;
  readonly approved_at: string;
}

export class XinchuangModelArtifactGuard {
  public static readonly ALLOWED_EXTENSIONS = new Set<string>([".safetensors", ".gguf"]);
  public static readonly FORBIDDEN_EXTENSIONS = new Set<string>([
    ".bin",
    ".pt",
    ".pth",
    ".pkl",
    ".pickle",
    ".ckpt",
  ]);
  public static readonly ALLOWED_ACCELERATORS = new Set<string>([
    "nvidia_cuda",
    "ascend_npu",
    "hygon_dcu",
    "cambricon_mlu",
    "cpu_only",
  ]);

  public validateModelArtifact(
    artifactPathOrUri: string,
    input: { accelerator_vendor: string; sha256_digest: string },
  ): ApprovedModelArtifact {
    const ext = path.extname(artifactPathOrUri.trim()).toLowerCase();
    if (
      XinchuangModelArtifactGuard.FORBIDDEN_EXTENSIONS.has(ext) ||
      !XinchuangModelArtifactGuard.ALLOWED_EXTENSIONS.has(ext)
    ) {
      throw new ComplianceViolationError(
        `UNSAFE_MODEL_ARTIFACT_FORMAT_FORBIDDEN:${ext || "none"} (only .safetensors and .gguf permitted)`,
      );
    }
    const vendor = input.accelerator_vendor.trim().toLowerCase();
    if (!XinchuangModelArtifactGuard.ALLOWED_ACCELERATORS.has(vendor)) {
      throw new ComplianceViolationError(`UNSUPPORTED_ACCELERATOR_VENDOR:${vendor}`);
    }
    if (input.sha256_digest.trim().length !== 64) {
      throw new ComplianceViolationError("MODEL_ARTIFACT_SHA256_64HEX_REQUIRED");
    }
    return Object.freeze({
      artifact_name: path.basename(artifactPathOrUri.trim()),
      extension: ext,
      accelerator_vendor: vendor,
      sha256_digest: input.sha256_digest.trim().toLowerCase(),
      approved_at: utcNowIso(),
    });
  }
}
