/**
 * Low-Recall 3-Step Troubleshooting Funnel & 12-Class RAG Fault Matrix (P01-P12) (Stage 7B.2).
 */

import type { RootCauseLayer } from "./metrics.js";

export type FaultCode =
  | "P01"
  | "P02"
  | "P03"
  | "P04"
  | "P05"
  | "P06"
  | "P07"
  | "P08"
  | "P09"
  | "P10"
  | "P11"
  | "P12";

export type FunnelStep =
  | "step1_coverage"
  | "step2_chunk_fracture"
  | "step3_lexical_semantic_ratio"
  | "healthy";

export type FaultSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

const EXACT_CODE_RE = /\b[A-Z]{2,}(?:-[A-Z0-9]+)+\b/;

function finiteNumberOrNull(val: unknown): number | null {
  return typeof val === "number" && Number.isFinite(val) ? val : null;
}

export interface FaultSpec {
  readonly code: FaultCode;
  readonly title: string;
  readonly severity: FaultSeverity;
  readonly engineering_layer: RootCauseLayer;
  readonly minimal_structural_fix: string;
}

export const FAULT_CATALOG: Readonly<Record<FaultCode, FaultSpec>> = {
  P01: {
    code: "P01",
    title: "幻觉漂移 (Hallucination / Grounding Drift)",
    severity: "HIGH",
    engineering_layer: "harness_and_tools",
    minimal_structural_fix: "收紧 VerbatimCitationGate / HeuristicNLIGate 与 score_floor，禁止无引用断言放行。",
  },
  P02: {
    code: "P02",
    title: "切块断裂 (Chunking Fracture)",
    severity: "MEDIUM",
    engineering_layer: "knowledge_base",
    minimal_structural_fix: "改用 parent_child 或 sentence_window 切块，并在预处理埋入 ### 标题锚点与表头复制。",
  },
  P03: {
    code: "P03",
    title: "向量错配 (Vector / Lexical-Semantic Mismatch)",
    severity: "MEDIUM",
    engineering_layer: "knowledge_base",
    minimal_structural_fix: "核查非对称 document/query 前缀与 task_type，调优 BM25/Dense RRF 配比或开启 Query Expansion。",
  },
  P04: {
    code: "P04",
    title: "索引陈旧 (Stale Index / Sync Lag)",
    severity: "HIGH",
    engineering_layer: "knowledge_base",
    minimal_structural_fix: "检查入库 DLQ 队列与 content_hash 增量删旧插新，重放失败任务并失效租户 FAQ 缓存。",
  },
  P05: {
    code: "P05",
    title: "路由偏移 (Router Misclassification)",
    severity: "MEDIUM",
    engineering_layer: "harness_and_tools",
    minimal_structural_fix: "校准 System1Router 意图词表、冲突门限（0.15）与 FAQ 缓存红线，避免错走快路径。",
  },
  P06: {
    code: "P06",
    title: "长链漂移 (Long-Context / Multi-Turn Drift)",
    severity: "MEDIUM",
    engineering_layer: "harness_and_tools",
    minimal_structural_fix: "启用 Step 3 micro_compact / RSE / ResponseSynthesizer (compact/tree_summarize) 抑制长上下文迷失。",
  },
  P07: {
    code: "P07",
    title: "工具误用 (Tool Misuse / Loop / Circuit Breaker)",
    severity: "MEDIUM",
    engineering_layer: "harness_and_tools",
    minimal_structural_fix: "精简工具描述并检查 tool_strike / loop_detected 触发参数，强化精确码优先 kb_grep 引导。",
  },
  P08: {
    code: "P08",
    title: "记忆串会话 (Cross-Session Memory Contamination)",
    severity: "HIGH",
    engineering_layer: "harness_and_tools",
    minimal_structural_fix: "校验 MemoryWriteGate 临时口语拦截与 scrubRevokedEvidence 跨轮权限擦除。",
  },
  P09: {
    code: "P09",
    title: "评测盲区 (Evaluation Blind Spot)",
    severity: "LOW",
    engineering_layer: "golden_regression_set",
    minimal_structural_fix: "将该 bad case 脱敏加入黄金回归 JSONL 集，补充 Verifier 四探针与 Keep/Revert 门禁。",
  },
  P10: {
    code: "P10",
    title: "启动依赖故障 (Startup Dependency Failure)",
    severity: "CRITICAL",
    engineering_layer: "harness_and_tools",
    minimal_structural_fix: "检查 PostgreSQL/Redis/Embedding 连通性与启动探活日志，确认 Fail-Fast 配置。",
  },
  P11: {
    code: "P11",
    title: "环境维度漂移 (Embedding Dimension / Space Drift)",
    severity: "CRITICAL",
    engineering_layer: "knowledge_base",
    minimal_structural_fix: "核对 VectorSpaceProvenanceGate 8 探针指纹与维度配置，使用 `meowrag reindex` 蓝绿重建索引。",
  },
  P12: {
    code: "P12",
    title: "多租户串扰 (Multi-Tenant / ACL Leakage)",
    severity: "CRITICAL",
    engineering_layer: "harness_and_tools",
    minimal_structural_fix: "立即核查索引层 Pre-Filtering、JWT 验签 tenant_id 注入与两阶段离线安全审计。",
  },
};

export interface FunnelDiagnosis {
  readonly step: FunnelStep;
  readonly fault_code: FaultCode | null;
  readonly summary: string;
  readonly evidence: Record<string, unknown>;
  readonly minimal_structural_fix: string;
}

export interface FaultDiagnosis {
  readonly code: FaultCode;
  readonly title: string;
  readonly severity: FaultSeverity;
  readonly engineering_layer: RootCauseLayer;
  readonly minimal_structural_fix: string;
  readonly signals: readonly string[];
}

export function diagnoseLowRecallFunnel(trace: Record<string, unknown>): FunnelDiagnosis {
  const rawLedger = trace["retrieval_ledger"];
  const ledger =
    rawLedger && typeof rawLedger === "object" && !Array.isArray(rawLedger)
      ? (rawLedger as Record<string, unknown>)
      : {};
  const candidates = Array.isArray(ledger["candidates"]) ? ledger["candidates"] : [];
  const reranked = Array.isArray(ledger["reranked"]) ? ledger["reranked"] : [];
  const rawDropped = ledger["dropped_summary"];
  const dropped =
    rawDropped && typeof rawDropped === "object" && !Array.isArray(rawDropped)
      ? (rawDropped as Record<string, unknown>)
      : {};
  const rawPlan = ledger["plan"];
  const plan =
    rawPlan && typeof rawPlan === "object" && !Array.isArray(rawPlan)
      ? (rawPlan as Record<string, unknown>)
      : {};

  const expectedDocs = new Set(
    Array.isArray(trace["expected_doc_ids"])
      ? trace["expected_doc_ids"].map((d) => String(d)).filter(Boolean)
      : [],
  );
  const dlqDocs = new Set(
    Array.isArray(trace["dlq_doc_ids"])
      ? trace["dlq_doc_ids"].map((d) => String(d)).filter(Boolean)
      : [],
  );
  const candDocs = new Set(
    candidates
      .filter((c): c is Record<string, unknown> => Boolean(c) && typeof c === "object")
      .map((c) => String(c["doc_id"] ?? "")),
  );
  const rerankedDocs = new Set(
    reranked
      .filter((r): r is Record<string, unknown> => Boolean(r) && typeof r === "object")
      .map((r) => String(r["doc_id"] ?? "")),
  );

  // Step 1: Coverage
  const dlqOverlap = [...expectedDocs].filter((d) => dlqDocs.has(d));
  if (dlqOverlap.length > 0) {
    return {
      step: "step1_coverage",
      fault_code: "P04",
      summary: "目标文档存在入库 DLQ 失败任务，尚未同步进向量索引。",
      evidence: { dlq_overlap: dlqOverlap.sort() },
      minimal_structural_fix: FAULT_CATALOG.P04.minimal_structural_fix,
    };
  }

  if (candidates.length === 0) {
    const droppedFilter = finiteNumberOrNull(dropped["dropped_by_filter"]) ?? 0;
    return {
      step: "step1_coverage",
      fault_code: droppedFilter <= 0 ? "P04" : "P05",
      summary:
        droppedFilter > 0
          ? "前置元数据过滤或权限过滤剔除了全部候选文档。"
          : "原始召回候选集为空（文档未入库、已删除或当前租户/ACL 无权限）。",
      evidence: {
        candidate_count: 0,
        dropped_by_filter: droppedFilter,
        category_filter: plan["category_filter"] ?? null,
        metadata_filter_applied: plan["metadata_filter_applied"] ?? false,
      },
      minimal_structural_fix:
        droppedFilter > 0
          ? "核查 Self-Query / metadata_filter 提取条件是否过严，以及目标文档的 tenant_id/acl_roles。"
          : "确认目标文档已完成入库且状态为 READY，核查租户与 ACL 角色授权。",
    };
  }

  const candHitExpected = [...expectedDocs].some((d) => candDocs.has(d));
  if (expectedDocs.size > 0 && !candHitExpected) {
    const question = String(trace["question"] ?? "");
    const hasExactCode = EXACT_CODE_RE.test(question);
    return {
      step: hasExactCode ? "step3_lexical_semantic_ratio" : "step1_coverage",
      fault_code: hasExactCode ? "P03" : "P04",
      summary: hasExactCode
        ? "提问含精确代码/型号但粗排未命中目标文档，疑似词法 BM25/精确匹配权重不足。"
        : "目标文档未进入粗排候选集，疑似文档未同步/权限不可见或表述差异过大。",
      evidence: {
        expected_doc_ids: [...expectedDocs].sort(),
        recalled_doc_ids: [...candDocs].sort().slice(0, 10),
      },
      minimal_structural_fix: hasExactCode
        ? FAULT_CATALOG.P03.minimal_structural_fix
        : FAULT_CATALOG.P04.minimal_structural_fix,
    };
  }

  // Step 2: Chunk Fracture
  const rerankedHitExpected = [...expectedDocs].some((d) => rerankedDocs.has(d));
  const chunkFractured = Boolean(trace["chunk_fractured"]);
  const faith = finiteNumberOrNull(trace["faithfulness"]);
  if (
    chunkFractured ||
    (expectedDocs.size > 0 &&
      rerankedHitExpected &&
      (Boolean(trace["refused"]) || (faith !== null && faith < 0.7)))
  ) {
    return {
      step: "step2_chunk_fracture",
      fault_code: "P02",
      summary: "目标文档已召回并过精排，但关键前提/数值疑似在切块处断裂或被预览截断。",
      evidence: { reranked_doc_ids: [...rerankedDocs].sort().slice(0, 10) },
      minimal_structural_fix: FAULT_CATALOG.P02.minimal_structural_fix,
    };
  }

  // Step 3: Lexical vs Semantic Ratio / Rerank Threshold
  const droppedFloor = finiteNumberOrNull(dropped["dropped_below_floor"]) ?? 0;
  const rerankDegraded = reranked.some(
    (r) => Boolean(r) && typeof r === "object" && Boolean((r as Record<string, unknown>)["rerank_degraded"]),
  );
  if (
    reranked.length === 0 ||
    droppedFloor > 0 ||
    rerankDegraded ||
    (expectedDocs.size > 0 && candHitExpected && !rerankedHitExpected)
  ) {
    return {
      step: "step3_lexical_semantic_ratio",
      fault_code: "P03",
      summary: "粗排已召回候选，但在精排阶段被 score_floor 剔除、降级或排序靠后。",
      evidence: {
        candidate_count: candidates.length,
        reranked_count: reranked.length,
        dropped_below_floor: droppedFloor,
        rerank_degraded: rerankDegraded,
      },
      minimal_structural_fix: FAULT_CATALOG.P03.minimal_structural_fix,
    };
  }

  return {
    step: "healthy",
    fault_code: null,
    summary: "三步低召回漏斗检查正常：覆盖度、切块完整性与精排得分均达标。",
    evidence: { candidate_count: candidates.length, reranked_count: reranked.length },
    minimal_structural_fix: "无需调整检索链路。",
  };
}

export function classifyFailureP01P12(trace: Record<string, unknown>): FaultDiagnosis {
  const signals: string[] = [];
  const build = (code: FaultCode): FaultDiagnosis => {
    const spec = FAULT_CATALOG[code];
    return {
      code: spec.code,
      title: spec.title,
      severity: spec.severity,
      engineering_layer: spec.engineering_layer,
      minimal_structural_fix: spec.minimal_structural_fix,
      signals: [...signals],
    };
  };

  if (trace["cross_tenant_violation"] || trace["acl_leakage"]) {
    signals.push("cross_tenant_or_acl_leakage");
    return build("P12");
  }
  if (trace["dimension_mismatch"] || trace["provenance_mismatch"]) {
    signals.push("embedding_dimension_or_provenance_drift");
    return build("P11");
  }
  if (trace["startup_dependency_error"] || trace["db_unavailable"]) {
    signals.push("startup_dependency_unavailable");
    return build("P10");
  }
  if (trace["memory_cross_session"] || trace["revoked_acl_in_history"]) {
    signals.push("memory_contamination");
    return build("P08");
  }
  const refusalReason = String(trace["refusal_reason"] ?? "");
  const faithfulness = finiteNumberOrNull(trace["faithfulness"]);
  const refused = Boolean(trace["refused"]);
  if (
    trace["citation_failed"] ||
    refusalReason === "CITATION_VERIFICATION_FAILED" ||
    refusalReason === "NLI_ENTAILMENT_FAILED" ||
    (!refused && faithfulness !== null && faithfulness < 0.7)
  ) {
    signals.push(refusalReason || "low_faithfulness_or_citation_failed");
    return build("P01");
  }
  if (trace["tool_error"] || trace["loop_detected"] || trace["tool_circuit_open"]) {
    signals.push("tool_loop_or_execution_error");
    return build("P07");
  }
  if (trace["route_mismatch"] || trace["false_faq_cache_hit"]) {
    signals.push("router_misclassification");
    return build("P05");
  }
  if ((finiteNumberOrNull(trace["turns_used"]) ?? 0) >= 5 || trace["context_compacted_heavily"]) {
    signals.push("long_chain_drift");
    return build("P06");
  }

  const funnel = diagnoseLowRecallFunnel(trace);
  if (funnel.fault_code !== null) {
    signals.push(`funnel:${funnel.step}`);
    return build(funnel.fault_code);
  }

  signals.push("uncovered_regression_case");
  return build("P09");
}
