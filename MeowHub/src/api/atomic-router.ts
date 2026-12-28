/**
 * Stage 1.1: Single-Component Atomic API Router gated behind `ENABLE_ATOMIC_APIS=false`.
 */

import { normalizeUntrustedText } from "@meowai/core";
import type { FastifyInstance } from "fastify";
import { z } from "zod";

import type { MeowHubRuntime } from "../runtime.js";
import type { NorthboundAuthContext } from "./northbound-guards.js";

const TOKEN_RE = /[a-z0-9]+|[\u4e00-\u9fff]+/gi;
const NUM_RE = /(?<![A-Za-z0-9_])-\d+(?:\.\d+)?|\d+(?:\.\d+)?/g;

function tokenize(text: string): string[] {
  return (text.match(TOKEN_RE) ?? []).map((t) => t.toLowerCase());
}

function lexicalOverlapScore(query: string, candidate: string): number {
  const qToks = new Set(tokenize(query));
  const cToks = tokenize(candidate);
  if (qToks.size === 0 || cToks.length === 0) return 0;
  const cSet = new Set(cToks);
  let overlap = 0;
  for (const t of qToks) {
    if (cSet.has(t)) overlap += 1;
  }
  const idfBonus = Math.log1p(overlap) / Math.log1p(qToks.size);
  return Number(Math.min(1, (overlap / qToks.size) * 0.7 + idfBonus * 0.3).toFixed(4));
}

const AtomicRetrievalSchema = z
  .object({
    query: z.string().min(1).max(4000),
    top_k: z.number().int().min(1).max(50).default(5),
    org_id: z.string().optional(),
  })
  .strict();

const AtomicRerankSchema = z
  .object({
    query: z.string().min(1).max(4000),
    documents: z.array(z.string()).min(1).max(200),
    top_n: z.number().int().min(1).max(200).default(5),
  })
  .strict();

const AtomicVerifySchema = z
  .object({
    claim: z.string().min(1).max(4000),
    evidence: z.array(z.string()).min(1).max(50),
    quote: z.string().nullable().optional(),
  })
  .strict();

const AtomicDecisionsSchema = z
  .object({
    mode: z.enum(["choice", "predicate", "score"]).default("choice"),
    input: z.string().min(1).max(8000),
    choices: z.array(z.string()).max(50).default([]),
    criteria: z.string().default(""),
  })
  .strict();

export function registerAtomicRoutes(
  app: FastifyInstance,
  rt: MeowHubRuntime,
  auth: NorthboundAuthContext,
): void {
  app.post("/v1/retrieval", { preHandler: [auth.requireApiAuth] }, async (request, reply) => {
    const parsed = AtomicRetrievalSchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    const caller = auth.getCaller(request);
    const targetOrg = parsed.data.org_id ?? caller.org_id;
    if (!caller.is_admin && targetOrg !== caller.org_id) {
      return reply.code(403).send({ detail: `CROSS_ORG_ACCESS_DENIED:${caller.org_id}!=${targetOrg}` });
    }
    const cleanQ = normalizeUntrustedText(parsed.data.query);
    const hits = rt.mcp_gateway.stripRevokedHistoricalEvidence(
      rt.mcp_gateway.queryEnterpriseKnowledge({ tenant_id: targetOrg, question: cleanQ }),
    );
    const scored = hits
      .map((h) => ({
        doc_id: h.doc_id,
        source: h.source,
        text: h.text,
        score: Math.max(0.25, lexicalOverlapScore(cleanQ, `${h.doc_id} ${h.text}`)),
      }))
      .sort((a, b) => b.score - a.score);
    return {
      org_id: targetOrg,
      query: cleanQ,
      hits: scored.slice(0, parsed.data.top_k),
      atomic: true,
    };
  });

  app.post("/v1/rerank", { preHandler: [auth.requireApiAuth] }, async (request, reply) => {
    const parsed = AtomicRerankSchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    const cleanQ = normalizeUntrustedText(parsed.data.query);
    const ranked = parsed.data.documents
      .map((doc, index) => {
        const cleanDoc = normalizeUntrustedText(doc);
        return {
          index,
          document: cleanDoc,
          relevance_score: lexicalOverlapScore(cleanQ, cleanDoc),
        };
      })
      .sort((a, b) => b.relevance_score - a.relevance_score || a.index - b.index);
    return {
      query: cleanQ,
      results: ranked.slice(0, parsed.data.top_n),
      atomic: true,
    };
  });

  app.post("/v1/verify", { preHandler: [auth.requireApiAuth] }, async (request, reply) => {
    const parsed = AtomicVerifySchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    const cleanClaim = normalizeUntrustedText(parsed.data.claim);
    const cleanEvidence = parsed.data.evidence.map((e) => normalizeUntrustedText(e));
    const joined = cleanEvidence.join("\n");
    const reasons: string[] = [];

    if (parsed.data.quote) {
      const cleanQuote = normalizeUntrustedText(parsed.data.quote).trim();
      if (cleanQuote && !joined.includes(cleanQuote)) {
        reasons.push("FORGED_QUOTE_NOT_FOUND_IN_EVIDENCE");
      }
    }
    const claimNums = new Set(cleanClaim.match(NUM_RE) ?? []);
    const evidenceNums = new Set(joined.match(NUM_RE) ?? []);
    for (const num of claimNums) {
      if (!evidenceNums.has(num)) {
        reasons.push("NUMERIC_CONTRADICTION_OR_UNSUPPORTED_NUMBER");
        break;
      }
    }
    const supportScore = cleanEvidence.reduce(
      (best, ev) => Math.max(best, lexicalOverlapScore(cleanClaim, ev)),
      0,
    );
    if (supportScore < 0.2) {
      reasons.push("INSUFFICIENT_LEXICAL_SUPPORT");
    }
    return {
      verified: reasons.length === 0,
      support_score: supportScore,
      reasons,
      atomic: true,
    };
  });

  app.post("/v1/decisions", { preHandler: [auth.requireApiAuth] }, async (request, reply) => {
    const parsed = AtomicDecisionsSchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    const cleanIn = normalizeUntrustedText(parsed.data.input);
    const cleanCriteria = normalizeUntrustedText(parsed.data.criteria);
    if (parsed.data.mode === "choice") {
      if (parsed.data.choices.length === 0) {
        return reply.code(422).send({ detail: "CHOICES_REQUIRED_FOR_CHOICE_MODE" });
      }
      const scored = parsed.data.choices
        .map((c) => [c, lexicalOverlapScore(`${cleanIn} ${cleanCriteria}`, c)] as const)
        .sort((a, b) => b[1] - a[1]);
      const [bestChoice, bestScore] = scored[0]!;
      return {
        mode: "choice",
        decision: bestChoice,
        confidence: Number(Math.max(0.5, bestScore).toFixed(4)),
        scores: Object.fromEntries(scored),
        atomic: true,
      };
    }
    const score = lexicalOverlapScore(cleanCriteria || cleanIn, cleanIn);
    if (parsed.data.mode === "predicate") {
      const passed = score >= 0.35;
      return {
        mode: "predicate",
        decision: passed,
        confidence: Number((passed ? score : Math.max(score, 1 - score)).toFixed(4)),
        atomic: true,
      };
    }
    return {
      mode: "score",
      decision: score,
      confidence: score,
      atomic: true,
    };
  });
}
