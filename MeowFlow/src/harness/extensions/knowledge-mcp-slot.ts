/**
 * Extension Slot 1: Zero-coupling MeowRAG / Knowledge Evidence Slot + Handles + VerbatimCitationGate.
 */

import { PolicyDeniedError, ToolResultEnvelope } from "../../domain/errors.js";
import {
  type ModelResponse,
  type Principal,
  createMessage,
  createModelResponse,
} from "../../domain/models.js";
import { type ToolProtocol, ToolSpec } from "../../domain/protocols.js";
import { BaseCapability } from "../bus.js";
import type { ModelRequest, RunContext } from "../context.js";

const CITATION_HANDLE_RE = /\[\s*(chunk:\/\/\d+)\s*\]/g;

export interface EvidenceItem {
  readonly evidence_id: string;
  readonly tenant_id: string;
  readonly acl_roles: readonly string[];
  readonly source_uri: string;
  readonly locator: string;
  readonly verbatim_text: string;
  readonly score: number;
}

export function createEvidenceItem(input: {
  evidence_id: string;
  tenant_id: string;
  acl_roles?: readonly string[];
  source_uri: string;
  locator: string;
  verbatim_text: string;
  score: number;
}): EvidenceItem {
  if (input.score < 0) {
    throw new Error("EvidenceItem score must be >= 0.0");
  }
  return Object.freeze({
    evidence_id: input.evidence_id,
    tenant_id: input.tenant_id,
    acl_roles: Object.freeze([...(input.acl_roles ?? ["public"])]),
    source_uri: input.source_uri,
    locator: input.locator,
    verbatim_text: input.verbatim_text,
    score: input.score,
  });
}

export class ModelContextHandleRegistry {
  private readonly handleToReal = new Map<string, EvidenceItem>();
  private readonly realToHandle = new Map<string, string>();
  private readonly revokedEvidenceIds = new Set<string>();
  private readonly revokedSources = new Set<string>();
  private seq = 0;

  public register(item: EvidenceItem): string {
    if (
      this.revokedEvidenceIds.has(item.evidence_id) ||
      this.revokedSources.has(item.source_uri)
    ) {
      throw new PolicyDeniedError(
        `Evidence '${item.evidence_id}' / '${item.source_uri}' ACL has been revoked.`,
        { ruleId: "EVIDENCE_ACL_REVOKED" },
      );
    }
    const existing = this.realToHandle.get(item.evidence_id);
    if (existing !== undefined) return existing;
    this.seq += 1;
    const handle = `chunk://${this.seq}`;
    this.handleToReal.set(handle, item);
    this.realToHandle.set(item.evidence_id, handle);
    return handle;
  }

  public revokeEvidence(evidenceId: string): number {
    this.revokedEvidenceIds.add(evidenceId);
    let removed = 0;
    for (const [h, it] of [...this.handleToReal.entries()]) {
      if (it.evidence_id === evidenceId) {
        this.handleToReal.delete(h);
        this.realToHandle.delete(it.evidence_id);
        removed += 1;
      }
    }
    return removed;
  }

  public revokeSource(sourceUri: string): number {
    this.revokedSources.add(sourceUri);
    let removed = 0;
    for (const [h, it] of [...this.handleToReal.entries()]) {
      if (it.source_uri === sourceUri) {
        this.handleToReal.delete(h);
        this.realToHandle.delete(it.evidence_id);
        removed += 1;
      }
    }
    return removed;
  }

  public resolve(handle: string): EvidenceItem {
    const item = this.handleToReal.get(handle);
    if (!item) {
      throw new PolicyDeniedError(
        `Unknown or unauthorized evidence handle '${handle}' (fail-closed).`,
        { ruleId: "UNKNOWN_EVIDENCE_HANDLE" },
      );
    }
    return item;
  }

  public servedHandles(): ReadonlySet<string> {
    return new Set(this.handleToReal.keys());
  }
}

function cosineSimilarity(a: readonly number[], b: readonly number[]): number {
  if (a.length !== b.length || a.length === 0) return 0.0;
  let dot = 0;
  let na = 0;
  let nb = 0;
  for (let i = 0; i < a.length; i += 1) {
    const x = a[i]!;
    const y = b[i]!;
    if (!Number.isFinite(x) || !Number.isFinite(y)) {
      return Number.NaN;
    }
    dot += x * y;
    na += x * x;
    nb += y * y;
  }
  const denom = Math.sqrt(na) * Math.sqrt(nb);
  if (!Number.isFinite(denom) || !Number.isFinite(dot)) {
    return Number.NaN;
  }
  return denom === 0 ? 0.0 : dot / denom;
}

export class VectorSpaceProvenanceGate {
  public readonly pass_threshold: number;
  public readonly fail_threshold: number;

  public constructor(
    options: { passThreshold?: number; failThreshold?: number } = {},
  ) {
    const pass = options.passThreshold ?? 0.95;
    const fail = options.failThreshold ?? 0.7;
    if (!Number.isFinite(pass) || !Number.isFinite(fail)) {
      throw new Error("VectorSpaceProvenanceGate thresholds must be finite numbers");
    }
    this.pass_threshold = pass;
    this.fail_threshold = fail;
  }

  public verifyProbe(options: {
    expectedVectors: readonly (readonly number[])[];
    actualVectors: readonly (readonly number[])[];
  }): readonly [string, number] {
    const { expectedVectors, actualVectors } = options;
    if (
      expectedVectors.length !== actualVectors.length ||
      expectedVectors.length === 0
    ) {
      throw new Error(
        "Vector provenance probe requires non-empty equal-length sample sets",
      );
    }
    let sum = 0;
    for (let i = 0; i < expectedVectors.length; i += 1) {
      const cos = cosineSimilarity(expectedVectors[i]!, actualVectors[i]!);
      if (!Number.isFinite(cos)) {
        throw new PolicyDeniedError(
          "Vector space provenance mismatch (non-finite vector component detected); refusing mount.",
          { ruleId: "VECTOR_SPACE_MISMATCH" },
        );
      }
      sum += cos;
    }
    const avgCos = sum / expectedVectors.length;
    if (!Number.isFinite(avgCos) || avgCos < this.fail_threshold) {
      throw new PolicyDeniedError(
        `Vector space provenance mismatch (avg cosine=${Number.isFinite(avgCos) ? avgCos.toFixed(3) : "NaN"} < ${this.fail_threshold}); refusing mount.`,
        { ruleId: "VECTOR_SPACE_MISMATCH" },
      );
    }
    if (avgCos < this.pass_threshold) {
      return ["warn_drift", avgCos];
    }
    return ["pass", avgCos];
  }
}

function normalizeNfkc(text: string): string {
  return text.normalize("NFKC").replace(/\s+/g, " ").trim().toLowerCase();
}

export class VerbatimCitationGate {
  public static verifyResponse(options: {
    text: string;
    registry: ModelContextHandleRegistry;
    requiredQuotes?: readonly string[];
  }): readonly [string, string[]] {
    const violations: string[] = [];
    const served = options.registry.servedHandles();

    const sanitized = options.text.replace(
      CITATION_HANDLE_RE,
      (fullMatch, handle: string) => {
        if (!served.has(handle)) {
          violations.push(`Fabricated citation handle: ${handle}`);
          return "[UNVERIFIED_CITATION_STRIPPED]";
        }
        return fullMatch;
      },
    );

    const requiredQuotes = options.requiredQuotes ?? [];
    if (requiredQuotes.length > 0) {
      const corpus = [...served]
        .sort()
        .map((h) => normalizeNfkc(options.registry.resolve(h).verbatim_text))
        .join("\n");
      for (const quote of requiredQuotes) {
        if (!corpus.includes(normalizeNfkc(quote))) {
          violations.push(`Unverified verbatim quote: ${quote.slice(0, 60)}`);
        }
      }
    }

    return [sanitized, violations];
  }
}

export type EvidenceBackendFn = (
  query: string,
  principal: Principal,
  topK: number,
) => Promise<EvidenceItem[]>;

export class MeowRagEvidenceConnector {
  private readonly backendFn: EvidenceBackendFn;
  public readonly endpoint_url: string;
  public readonly read_only: boolean;
  public session_rebuilds = 0;

  public constructor(options: {
    backendFn: EvidenceBackendFn;
    endpointUrl?: string;
    readOnly?: boolean;
  }) {
    this.backendFn = options.backendFn;
    this.endpoint_url = options.endpointUrl ?? "http://127.0.0.1:8000/v1/retrieval";
    this.read_only = options.readOnly ?? true;
  }

  public async retrieveEvidence(options: {
    query: string;
    principal: Principal;
    topK?: number;
  }): Promise<EvidenceItem[]> {
    const topK = options.topK ?? 5;
    const rawItems = await this.backendFn(options.query, options.principal, topK);
    const principalRoles = new Set<string>([...options.principal.roles, "public"]);
    const filtered = rawItems.filter(
      (item) =>
        item.tenant_id === options.principal.tenant_id &&
        item.acl_roles.some((r) => principalRoles.has(r)),
    );
    return filtered.sort((a, b) => b.score - a.score).slice(0, topK);
  }
}

export class MeowRagSearchTool implements ToolProtocol {
  private readonly connector: MeowRagEvidenceConnector;
  private readonly registry: ModelContextHandleRegistry;
  private readonly _spec: ToolSpec;

  public constructor(options: {
    connector: MeowRagEvidenceConnector;
    registry: ModelContextHandleRegistry;
  }) {
    this.connector = options.connector;
    this.registry = options.registry;
    this._spec = new ToolSpec({
      name: "kb_search_evidence",
      description:
        "Search external MeowRAG/Wiki knowledge base and return raw verbatim evidence handles.",
      input_schema: {
        type: "object",
        properties: {
          query: { type: "string" },
          top_k: { type: "integer" },
        },
        required: ["query", "top_k"],
        additionalProperties: false,
      },
      strict: true,
    });
  }

  public get spec(): ToolSpec {
    return this._spec;
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const query = String(options.arguments["query"] ?? "");
    const rawTopK = Number(options.arguments["top_k"] ?? 5);
    const topK = Math.max(1, Math.min(20, Math.trunc(Number.isFinite(rawTopK) ? rawTopK : 5)));
    const items = await this.connector.retrieveEvidence({
      query,
      principal: options.principal,
      topK,
    });
    const payload = items.map((item) => ({
      handle: this.registry.register(item),
      locator: item.locator,
      score: Number(item.score.toFixed(4)),
      verbatim_text: item.verbatim_text,
    }));
    return ToolResultEnvelope.success(
      { evidence: payload },
      { idempotencyKey: options.idempotencyKey ?? null },
    );
  }
}

export class KnowledgeEvidenceCapability extends BaseCapability {
  public override readonly capability_id = "knowledge_evidence";
  public override readonly runs_after = ["security_guardrails"] as const;
  public readonly registry: ModelContextHandleRegistry;

  public constructor(options: { registry: ModelContextHandleRegistry }) {
    super();
    this.registry = options.registry;
  }

  public override async onAfterModelResponse(
    ctx: RunContext<unknown>,
    _request: ModelRequest,
    response: ModelResponse,
  ): Promise<ModelResponse> {
    const [sanitized, violations] = VerbatimCitationGate.verifyResponse({
      text: response.message.content,
      registry: this.registry,
    });
    if (violations.length > 0) {
      ctx.emitEvent("citation_gate_violations", { violations });
      return createModelResponse({
        ...response,
        message: createMessage({ ...response.message, content: sanitized }),
      });
    }
    return response;
  }
}
