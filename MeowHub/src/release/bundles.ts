/**
 * Stage 7 Immutable Release Bundle Registry, No-Bare-AGENT_ID Version Guard & 5-Dim Fine-Tuned Repro Manifest.
 */

import path from "node:path";
import {
  type ReleaseBundle,
  verifyReleaseBundlePinnedForProduction,
} from "@meowai/core";

import { utcNowIso } from "../models.js";
import type { DualTrackAuditTrail } from "../observability/audit-trail.js";

const HEX40_RE = /^[0-9a-f]{40}$/i;
const SHA256_DIGEST_RE = /@sha256:[0-9a-f]{64}$/i;

export const FORBIDDEN_MUTABLE_VERSION_ALIASES = new Set<string>([
  "latest",
  "main",
  "master",
  "prod",
  "production",
  "head",
  "current",
  "default",
  "staging",
]);
export const ALLOWED_SAFE_WEIGHT_EXTS = new Set<string>([".safetensors", ".gguf"]);
export const FORBIDDEN_PICKLE_WEIGHT_EXTS = new Set<string>([
  ".bin",
  ".pt",
  ".pth",
  ".pkl",
  ".pickle",
  ".ckpt",
]);

export class UnpinnedAgentVersionError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "UnpinnedAgentVersionError";
  }
}

export class UnsafeModelPickleError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "UnsafeModelPickleError";
  }
}

export interface VersionedReleaseRecord {
  readonly version_tag: string;
  readonly bundle: ReleaseBundle;
  readonly agents_md_sha256: string;
  readonly tool_schemas_sha256: string;
  readonly created_by: string;
  readonly created_at: string;
}

export class ReleaseBundleRegistry {
  private readonly _records = new Map<string, VersionedReleaseRecord>();
  private _activeVersion: string | null = null;
  private readonly _rollbackHistory: Array<Record<string, unknown>> = [];

  public static validateImmutableVersionTag(versionTag: string): string {
    const clean = versionTag.trim();
    if (!clean) throw new UnpinnedAgentVersionError("UNPINNED_AGENT_VERSION:empty_version_tag");
    const low = clean.toLowerCase();
    const tail = low.includes("@") ? low.slice(low.lastIndexOf("@") + 1) : low;
    if (FORBIDDEN_MUTABLE_VERSION_ALIASES.has(low) || FORBIDDEN_MUTABLE_VERSION_ALIASES.has(tail)) {
      throw new UnpinnedAgentVersionError(
        `UNPINNED_AGENT_VERSION:mutable_alias_forbidden:${versionTag}`,
      );
    }
    return clean;
  }

  public registerBundle(input: {
    version_tag: string;
    bundle: ReleaseBundle;
    agents_md_sha256: string;
    tool_schemas_sha256: string;
    created_by?: string;
    activate?: boolean;
    strict_prod?: boolean;
  }): VersionedReleaseRecord {
    const cleanTag = ReleaseBundleRegistry.validateImmutableVersionTag(input.version_tag);
    if (input.strict_prod) {
      verifyReleaseBundlePinnedForProduction(input.bundle);
    }
    if (this._records.has(cleanTag)) {
      throw new Error(`RELEASE_BUNDLE_ALREADY_IMMUTABLE:${cleanTag}`);
    }
    const rec: VersionedReleaseRecord = Object.freeze({
      version_tag: cleanTag,
      bundle: input.bundle,
      agents_md_sha256: input.agents_md_sha256,
      tool_schemas_sha256: input.tool_schemas_sha256,
      created_by: input.created_by ?? "ci",
      created_at: utcNowIso(),
    });
    this._records.set(cleanTag, rec);
    if ((input.activate ?? true) || this._activeVersion === null) {
      this._activeVersion = cleanTag;
    }
    return rec;
  }

  public resolveAgentInvocation(input: {
    agent_id: string;
    version?: string | null;
    is_non_dev?: boolean;
  }): [string, VersionedReleaseRecord] {
    if (!input.agent_id.trim()) throw new Error("AGENT_ID_REQUIRED");
    const nonDev = input.is_non_dev ?? true;
    if (!input.version || !input.version.trim()) {
      if (nonDev) {
        throw new UnpinnedAgentVersionError(
          `UNPINNED_AGENT_VERSION:bare_agent_id_forbidden_in_production:${input.agent_id}`,
        );
      }
      if (!this._activeVersion) throw new Error("NO_ACTIVE_RELEASE_BUNDLE");
      return [input.agent_id.trim(), this._records.get(this._activeVersion)!];
    }
    const cleanVer = ReleaseBundleRegistry.validateImmutableVersionTag(input.version);
    const rec = this._records.get(cleanVer);
    if (!rec) throw new Error(`UNKNOWN_RELEASE_BUNDLE_VERSION:${cleanVer}`);
    return [input.agent_id.trim(), rec];
  }

  public rollbackTo(
    targetVersion: string,
    options: {
      operator_id: string;
      reason: string;
      audit_trail?: DualTrackAuditTrail | null;
      org_id?: string;
    },
  ): Record<string, unknown> {
    const cleanVer = ReleaseBundleRegistry.validateImmutableVersionTag(targetVersion);
    if (!this._records.has(cleanVer)) {
      throw new Error(`ROLLBACK_TARGET_VERSION_NOT_FOUND:${cleanVer}`);
    }
    const prev = this._activeVersion;
    this._activeVersion = cleanVer;
    const ev: Record<string, unknown> = {
      from_version: prev,
      to_version: cleanVer,
      operator_id: options.operator_id,
      reason: options.reason,
      redeploy_required: false,
      rolled_back_at: utcNowIso(),
    };
    this._rollbackHistory.push(ev);
    options.audit_trail?.appendPolicyMutation({
      orgId: options.org_id ?? "org-default",
      principalId: options.operator_id,
      action: "release:rollback",
      outcome: "allow",
      detail: `from=${prev} to=${cleanVer} reason=${options.reason}`,
    });
    return ev;
  }

  public get active_version(): string | null {
    return this._activeVersion;
  }

  public listVersions(): Array<Record<string, unknown>> {
    return [...this._records.values()].map((r) => ({
      version_tag: r.version_tag,
      active: r.version_tag === this._activeVersion,
      bundle_digest: r.bundle.bundle_digest,
      agents_md_sha256: r.agents_md_sha256,
      tool_schemas_sha256: r.tool_schemas_sha256,
      model_snapshots: { ...r.bundle.model_snapshots },
      created_by: r.created_by,
      created_at: r.created_at,
    }));
  }

  public get rollback_history(): Array<Record<string, unknown>> {
    return [...this._rollbackHistory];
  }
}

export interface FineTunedModelReproManifestInput {
  readonly git_commit_sha: string;
  readonly dvc_data_hash: string;
  readonly artifact_files: readonly string[];
  readonly hf_revision: string;
  readonly mlflow_model_uri: string;
  readonly docker_image_digest: string;
  readonly os_version: string;
  readonly cuda_version: string;
  readonly cudnn_version: string;
}

export class FineTunedModelReproManifest {
  public readonly input: FineTunedModelReproManifestInput;

  public constructor(input: FineTunedModelReproManifestInput) {
    this.input = input;
  }

  public validate(): Record<string, unknown> {
    const errors: string[] = [];
    if (!HEX40_RE.test(this.input.git_commit_sha.trim())) {
      errors.push("GIT_COMMIT_SHA_MUST_BE_40_HEX");
    }
    if (this.input.dvc_data_hash.trim().length < 16) {
      errors.push("DVC_DATA_HASH_REQUIRED");
    }
    if (this.input.artifact_files.length === 0) {
      errors.push("MODEL_ARTIFACT_FILES_REQUIRED");
    }
    for (const f of this.input.artifact_files) {
      const ext = path.extname(f.trim()).toLowerCase();
      if (FORBIDDEN_PICKLE_WEIGHT_EXTS.has(ext) || !ALLOWED_SAFE_WEIGHT_EXTS.has(ext)) {
        throw new UnsafeModelPickleError(
          `UNSAFE_MODEL_WEIGHT_FORMAT:${f} (only .safetensors/.gguf permitted; pickle .bin/.pt forbidden)`,
        );
      }
    }
    if (!HEX40_RE.test(this.input.hf_revision.trim())) {
      errors.push("HF_REVISION_MUST_BE_40_HEX_COMMIT");
    }
    const uri = this.input.mlflow_model_uri.trim();
    if (
      !uri.startsWith("models:/") ||
      ["/latest", "/production", "/staging", "/none"].some((bad) => uri.toLowerCase().endsWith(bad))
    ) {
      errors.push(`MLFLOW_MODEL_URI_MUST_PIN_NUMERIC_VERSION:${uri}`);
    }
    if (!SHA256_DIGEST_RE.test(this.input.docker_image_digest.trim())) {
      errors.push("DOCKER_IMAGE_MUST_PIN_SHA256_DIGEST");
    }
    if (
      !(
        this.input.os_version.trim() &&
        this.input.cuda_version.trim() &&
        this.input.cudnn_version.trim()
      )
    ) {
      errors.push("OS_CUDA_CUDNN_VERSIONS_REQUIRED");
    }
    if (errors.length > 0) {
      throw new Error(`FINETUNE_REPRO_STACK_INVALID:${errors.join(",")}`);
    }
    return {
      valid: true,
      git_commit_sha: this.input.git_commit_sha.trim().toLowerCase(),
      dvc_data_hash: this.input.dvc_data_hash.trim(),
      hf_revision: this.input.hf_revision.trim().toLowerCase(),
      mlflow_model_uri: uri,
      docker_image_digest: this.input.docker_image_digest.trim(),
      safe_artifacts: [...this.input.artifact_files],
    };
  }
}
