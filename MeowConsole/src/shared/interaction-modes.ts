/**
 * Stage 0 Interaction Mode Router, Copilot Page Context, Output Styles (with `keep-coding-instructions`),
 * Decoupled Canvas/Artifact Contracts, Ambient Inbox Async Tasks, and In-Place UX Conflict Scanner.
 *
 * Pure zero-dependency shared module usable in both Next.js BFF Route Handlers and React Client Components.
 */

import { z } from "zod";
import type { ConflictRecord } from "./citation-types";
import { inspectTrojanSourceBiDi } from "./security-guards";

// ---------------------------------------------------------------------------
// 1. Interaction Mode Routing (Wait Latency + Reversibility + Human Density)
// ---------------------------------------------------------------------------

export const InteractionModeSchema = z.enum([
  "inline",
  "sync_chat",
  "copilot_sidebar",
  "ambient_inbox",
  "canvas_workbench",
  "echo_brief",
]);
export type InteractionMode = z.infer<typeof InteractionModeSchema>;

export const HumanDensitySchema = z.enum(["very_low", "low", "medium", "high"]);
export type HumanDensity = z.infer<typeof HumanDensitySchema>;

export const OutputArtifactHintSchema = z.enum([
  "text",
  "table",
  "report",
  "sql",
  "code",
]);
export type OutputArtifactHint = z.infer<typeof OutputArtifactHintSchema>;

export interface InteractionRoutingSignals {
  /** Expected wall-clock latency in milliseconds */
  readonly estimatedLatencyMs: number;
  /** Whether the operation can be rolled back cleanly */
  readonly reversible: boolean;
  /** Required human-in-the-loop interaction density */
  readonly humanDensity: HumanDensity;
  /** Primary deliverable shape */
  readonly outputKind?: OutputArtifactHint;
  /** True when user is editing inline in a document/form/wiki */
  readonly isInPlaceEditing?: boolean;
  /** True when input comes from voice dictation or unstructured long oral monologue */
  readonly isVoiceOrOralDictation?: boolean;
  /** True when current page route / selected entity context is bound */
  readonly hasPageContext?: boolean;
}

export interface InteractionModeDecision {
  readonly mode: InteractionMode;
  readonly label: string;
  readonly reason: string;
  readonly openCanvasPane: boolean;
  readonly requireConfirmationBeforeExecute: boolean;
}

/**
 * Deterministic Stage-0 Interaction Mode Decision Matrix:
 * - Voice / unstructured oral input -> `echo_brief` (NEVER execute immediately)
 * - < 1s & very_low density -> `inline` (Tab accept / Esc dismiss)
 * - > 15s or irreversible L2 low-touch -> `ambient_inbox` (async task card + L2 inbox)
 * - Structured table / report / SQL / code -> `canvas_workbench` (dual-column artifacts)
 * - 2-15s with bound route/entity context -> `copilot_sidebar`
 * - Default 2-15s -> `sync_chat`
 */
export function decideInteractionMode(
  signals: InteractionRoutingSignals,
): InteractionModeDecision {
  if (signals.isVoiceOrOralDictation) {
    return {
      mode: "echo_brief",
      label: "Echo Brief 回声确认",
      reason: "语音/长篇口述输入须先输出原话与推断严格隔离的回声确认简报，确认后再执行。",
      openCanvasPane: false,
      requireConfirmationBeforeExecute: true,
    };
  }

  if (signals.estimatedLatencyMs < 1000 && signals.humanDensity === "very_low") {
    return {
      mode: "inline",
      label: "行内补全 (Inline)",
      reason: "<1s 极低介入任务在光标处静默触发，Tab 采纳 / Esc 放弃。",
      openCanvasPane: false,
      requireConfirmationBeforeExecute: false,
    };
  }

  if (
    signals.estimatedLatencyMs > 15_000 ||
    (!signals.reversible && signals.humanDensity === "low")
  ) {
    return {
      mode: "ambient_inbox",
      label: "环境收件箱 (Ambient Inbox)",
      reason: ">15s 长耗时或高风险待审批任务应立即切换异步任务卡片（run_id）并收口至收件箱。",
      openCanvasPane: false,
      requireConfirmationBeforeExecute: !signals.reversible,
    };
  }

  if (
    signals.outputKind === "table" ||
    signals.outputKind === "report" ||
    signals.outputKind === "sql" ||
    signals.outputKind === "code"
  ) {
    return {
      mode: "canvas_workbench",
      label: "双栏画布 (Canvas / Artifacts)",
      reason: "多字段表格/报告/SQL/代码产物使用左对话右画布协作，支持局部改写、Diff 回退与校验送审。",
      openCanvasPane: true,
      requireConfirmationBeforeExecute: !signals.reversible,
    };
  }

  if (signals.hasPageContext || signals.isInPlaceEditing) {
    return {
      mode: "copilot_sidebar",
      label: "Copilot 上下文侧边栏",
      reason: "2–15s 高频交互自动注入当前路由、实体 ID 与筛选条件，配合强类型表单降输入熵。",
      openCanvasPane: false,
      requireConfirmationBeforeExecute: false,
    };
  }

  return {
    mode: "sync_chat",
    label: "同步流式对话 (Sync Chat)",
    reason: "2–15s 常规问答采用同步流式对话与实时工具进度反馈。",
    openCanvasPane: false,
    requireConfirmationBeforeExecute: false,
  };
}

// ---------------------------------------------------------------------------
// 2. Copilot Context Injection & Low-Entropy Quick Action Primitives
// ---------------------------------------------------------------------------

export const PageContextSchema = z.object({
  route: z.string().min(1).max(200).default("/"),
  entityType: z.string().max(48).optional(),
  entityId: z.string().max(96).optional(),
  entityLabel: z.string().max(120).optional(),
  activeFilters: z.record(z.string(), z.string().max(160)).default({}),
});
export type PageContext = z.infer<typeof PageContextSchema>;

export const SelectionAnchorSchema = z.object({
  artifactId: z.string().min(1).max(80),
  version: z.number().int().positive(),
  lineStart: z.number().int().positive(),
  lineEnd: z.number().int().positive(),
  selectedText: z.string().max(4000),
});
export type SelectionAnchor = z.infer<typeof SelectionAnchorSchema>;

export interface QuickActionField {
  readonly key: string;
  readonly label: string;
  readonly kind: "text" | "select" | "number";
  readonly required?: boolean;
  readonly placeholder?: string;
  readonly options?: readonly string[];
  readonly defaultValue?: string;
}

export interface QuickActionTemplate {
  readonly id: string;
  readonly label: string;
  readonly description: string;
  readonly suggestedOutputKind: OutputArtifactHint;
  readonly fields: readonly QuickActionField[];
  readonly buildPrompt: (values: Record<string, string>, ctx?: PageContext) => string;
}

export const BUILTIN_QUICK_ACTIONS: readonly QuickActionTemplate[] = [
  {
    id: "entity_risk_diagnose",
    label: "诊断当前实体风险",
    description: "基于当前路由与实体 ID 输出结构化诊断结论与待办动作",
    suggestedOutputKind: "report",
    fields: [
      { key: "scope", label: "诊断维度", kind: "select", options: ["综合风险", "成本与SLA", "合规与审批"], defaultValue: "综合风险" },
      { key: "timeWindow", label: "时间窗口", kind: "select", options: ["近24小时", "近7天", "近30天"], defaultValue: "近7天" },
    ],
    buildPrompt: (v, ctx) =>
      `请针对实体 ${ctx?.entityType ?? "对象"}:${ctx?.entityId || "当前上下文"}（路由 ${ctx?.route ?? "/"}）执行「${v.scope ?? "综合风险"}」诊断，时间窗口：${v.timeWindow ?? "近7天"}，并输出可执行建议。`,
  },
  {
    id: "draft_readonly_sql",
    label: "起草只读 SQL 查询",
    description: "强类型参数生成只读查询，自动在右栏 Canvas 校验与对比",
    suggestedOutputKind: "sql",
    fields: [
      { key: "targetTable", label: "目标表/视图", kind: "text", required: true, placeholder: "如 orders_summary" },
      { key: "metric", label: "指标口径", kind: "text", required: true, placeholder: "如 按日汇总成交额与异常率" },
      { key: "limit", label: "最大行数", kind: "number", defaultValue: "100" },
    ],
    buildPrompt: (v) =>
      `请针对表 ${v.targetTable || "target_table"} 起草一条只读 SELECT SQL，计算「${v.metric || "核心指标"}」，LIMIT ${v.limit || "100"}，并附字段口径说明。`,
  },
  {
    id: "draft_table_plan",
    label: "生成多字段决策表",
    description: "输出 Markdown 多字段结构化表并送入 Canvas 局部改写与审批",
    suggestedOutputKind: "table",
    fields: [
      { key: "topic", label: "变更主题", kind: "text", required: true, placeholder: "如 批量配额/参数调整草案" },
      { key: "columns", label: "必需列", kind: "text", defaultValue: "对象ID, 当前值, 建议值, 影响评估, 风险等级" },
    ],
    buildPrompt: (v) =>
      `请围绕「${v.topic || "结构化方案"}」输出一份 Markdown 多字段表格，必须包含列：${v.columns || "对象ID, 当前值, 建议值, 风险等级"}。`,
  },
];

// ---------------------------------------------------------------------------
// 3. Multi-Audience Output Styles (`Output Styles` + `keep-coding-instructions`)
// ---------------------------------------------------------------------------

export const OutputStylePresetSchema = z.enum([
  "executive",
  "engineering",
  "custom_coding",
]);
export type OutputStylePreset = z.infer<typeof OutputStylePresetSchema>;

export const OutputStyleConfigSchema = z.object({
  preset: OutputStylePresetSchema.default("engineering"),
  /**
   * Explicit guard for custom coding styles:
   * MUST default to `true` so test/verification engineering habits are never dropped
   * when replacing default system prompts.
   */
  keepCodingInstructions: z.boolean().default(true),
  customInstructions: z.string().max(1000).optional(),
});
export type OutputStyleConfig = z.infer<typeof OutputStyleConfigSchema>;

export interface OutputStyleAuditResult {
  readonly config: OutputStyleConfig;
  readonly warning: string | null;
}

export function auditOutputStyleConfig(input: OutputStyleConfig): OutputStyleAuditResult {
  if (input.preset === "custom_coding" && !input.keepCodingInstructions) {
    return {
      config: input,
      warning:
        "自定义编码风格未开启 keep-coding-instructions: true，可能导致 Agent 丢失测试验证、类型检查与安全护栏习惯！",
    };
  }
  return { config: input, warning: null };
}

/**
 * Composes a safe, bounded prompt envelope carrying Copilot PageContext, Canvas SelectionAnchor,
 * and OutputStyle directives while keeping sibling backends' `extra="forbid"` JSON contracts intact.
 *
 * Returns `input` byte-for-byte unchanged when no extra directives are supplied!
 */
export function composeControlledPromptEnvelope(params: {
  readonly input: string;
  readonly pageContext?: PageContext;
  readonly outputStyle?: OutputStyleConfig;
  readonly selectionAnchor?: SelectionAnchor;
}): string {
  const sections: string[] = [];

  if (params.pageContext) {
    const { route, entityType, entityId, entityLabel, activeFilters } = params.pageContext;
    const filterEntries = Object.entries(activeFilters ?? {}).filter(
      ([k, v]) => k.trim().length > 0 && v.trim().length > 0,
    );
    const hasMeaningfulContext =
      Boolean(entityId?.trim()) ||
      Boolean(entityLabel?.trim()) ||
      filterEntries.length > 0 ||
      (route.trim() !== "" && route.trim() !== "/");
    if (hasMeaningfulContext) {
      const parts = [`route=${route}`];
      if (entityType) parts.push(`entity_type=${entityType}`);
      if (entityId) parts.push(`entity_id=${entityId}`);
      if (entityLabel) parts.push(`entity_label=${entityLabel}`);
      if (filterEntries.length > 0) {
        parts.push(
          `filters=${filterEntries.map(([k, v]) => `${k}=${v}`).join(",")}`,
        );
      }
      sections.push(`[CopilotContext] ${parts.join(" | ")}`);
    }
  }

  if (params.selectionAnchor) {
    const a = params.selectionAnchor;
    sections.push(
      `[CanvasTargetedRewrite] artifact=${a.artifactId}@v${a.version} lines=L${a.lineStart}-L${a.lineEnd}\n` +
        `仅改写以下选中片段，保持未选中行不变：\n\`\`\`\n${a.selectedText.slice(0, 2000)}\n\`\`\``,
    );
  }

  if (params.outputStyle) {
    const style = params.outputStyle;
    if (style.preset === "executive") {
      sections.push(
        "[OutputStyle:executive] 请优先输出高管决策视图：1) 一句话核心结论；2) 金额/成本/风险影响量化；3) 需签批或拍板事项（折叠底层 SQL 与调试细节）。",
      );
    } else if (style.preset === "custom_coding") {
      const keepFlag = style.keepCodingInstructions ? "true" : "false";
      const custom = style.customInstructions?.trim() || "严格遵守类型安全与清晰结构。";
      sections.push(
        `[OutputStyle:custom_coding keep-coding-instructions:${keepFlag}] ${custom}` +
          (style.keepCodingInstructions
            ? "（必须保留测试验证、边界检查与安全规范。）"
            : ""),
      );
    }
    // `engineering` is the default style; avoid cluttering default requests unnecessarily.
  }

  if (sections.length === 0) {
    return params.input;
  }
  return `${sections.join("\n")}\n\n${params.input}`;
}

// ---------------------------------------------------------------------------
// 4. Decoupled Canvas / Artifacts Contracts (4 Canvas Invariants)
// ---------------------------------------------------------------------------

export const ArtifactKindSchema = z.enum([
  "table",
  "sql",
  "report",
  "markdown",
  "code",
]);
export type ArtifactKind = z.infer<typeof ArtifactKindSchema>;

export const ArtifactVersionSchema = z.object({
  version: z.number().int().positive(),
  content: z.string(),
  summary: z.string().max(240),
  createdBy: z.enum(["user", "agent", "rollback"]),
  createdAt: z.string(),
  parentVersion: z.number().int().positive().nullable().default(null),
  lineSelection: z
    .object({
      lineStart: z.number().int().positive(),
      lineEnd: z.number().int().positive(),
    })
    .optional(),
});
export type ArtifactVersion = z.infer<typeof ArtifactVersionSchema>;

export const ArtifactRecordSchema = z.object({
  artifactId: z.string().min(1).max(80),
  tenantId: z.string(),
  ownerId: z.string(),
  sessionId: z.string(),
  title: z.string().min(1).max(160),
  kind: ArtifactKindSchema,
  currentVersion: z.number().int().positive(),
  validationStatus: z.enum(["unvalidated", "valid", "invalid"]).default("unvalidated"),
  validationErrors: z.array(z.string()).default([]),
  linkedApprovalTicketId: z.string().nullable().default(null),
  createdAt: z.string(),
  updatedAt: z.string(),
  versions: z.array(ArtifactVersionSchema).min(1),
});
export type ArtifactRecord = z.infer<typeof ArtifactRecordSchema>;

export interface ArtifactValidationOutcome {
  readonly ok: boolean;
  readonly errors: string[];
  readonly warnings: string[];
}

const MUTATING_SQL_RE = /\b(DROP|TRUNCATE|DELETE|ALTER|GRANT|REVOKE)\b/i;

/**
 * Deterministic pre-approval validation for Canvas artifacts (Contract #4).
 * Blocks empty payloads, Trojan Source Unicode BiDi attacks, malformed tables, and destructive SQL.
 */
export function validateArtifactContent(
  kind: ArtifactKind,
  content: string,
): ArtifactValidationOutcome {
  const errors: string[] = [];
  const warnings: string[] = [];
  const trimmed = content.trim();

  if (!trimmed) {
    errors.push("产物内容不能为空。");
    return { ok: false, errors, warnings };
  }

  const bidi = inspectTrojanSourceBiDi(content);
  if (bidi.hasDanger) {
    errors.push(
      `检测到 Trojan Source / Unicode BiDi 危险控制字符 (${bidi.findings.map((f) => f.codePoint).join(", ")})，已禁止送审。`,
    );
  }

  if (kind === "sql") {
    if (MUTATING_SQL_RE.test(trimmed)) {
      errors.push("SQL 画布校验拦截：检测到高危破坏性 DDL/DML 关键词（DROP/TRUNCATE/DELETE/ALTER），请改写或拆分为受控迁移脚本。");
    }
    if (!/\b(SELECT|WITH|INSERT|UPDATE)\b/i.test(trimmed)) {
      errors.push("SQL 画布校验失败：未检测到有效 SQL 语句关键字（SELECT/WITH/INSERT/UPDATE）。");
    }
  } else if (kind === "table") {
    const lines = trimmed.split("\n").map((l) => l.trim()).filter(Boolean);
    const pipeLines = lines.filter((l) => l.includes("|"));
    if (pipeLines.length < 2) {
      errors.push("表格画布校验失败：至少需要表头行与分隔/数据行（Markdown `|` 表格格式）。");
    }
  }

  if (trimmed.length > 50_000) {
    warnings.push("产物内容超过 50,000 字符，建议拆分为多个小文档后再送审。");
  }

  return { ok: errors.length === 0, errors, warnings };
}

/**
 * Contract #1 helper: deterministically replaces ONLY lines `[lineStart..lineEnd]` (1-indexed inclusive)
 * while leaving all surrounding lines untouched.
 */
export function applyTargetedLineRewrite(
  originalContent: string,
  lineStart: number,
  lineEnd: number,
  replacementText: string,
): { readonly ok: boolean; readonly content: string; readonly error?: string } {
  const lines = originalContent.split("\n");
  if (
    !Number.isInteger(lineStart) ||
    !Number.isInteger(lineEnd) ||
    lineStart < 1 ||
    lineEnd < lineStart ||
    lineEnd > lines.length
  ) {
    return {
      ok: false,
      content: originalContent,
      error: `行范围 L${lineStart}-L${lineEnd} 超出当前产物总行数 (${lines.length})。`,
    };
  }
  const replacementLines = replacementText.replace(/\r\n/g, "\n").split("\n");
  const nextLines = [
    ...lines.slice(0, lineStart - 1),
    ...replacementLines,
    ...lines.slice(lineEnd),
  ];
  return { ok: true, content: nextLines.join("\n") };
}

// ---------------------------------------------------------------------------
// 5. Ambient Inbox Async Task Record (>15s promotion)
// ---------------------------------------------------------------------------

export const AsyncTaskStatusSchema = z.enum([
  "running_in_background",
  "completed",
  "failed",
  "cancelled",
]);
export type AsyncTaskStatus = z.infer<typeof AsyncTaskStatusSchema>;

export const AsyncTaskRecordSchema = z.object({
  taskId: z.string(),
  runId: z.string(),
  sessionId: z.string(),
  tenantId: z.string(),
  ownerId: z.string(),
  backend: z.string(),
  title: z.string(),
  status: AsyncTaskStatusSchema.default("running_in_background"),
  elapsedSeconds: z.number().nonnegative().default(0),
  thresholdSeconds: z.number().positive().default(15),
  statusUrl: z.string().default(""),
  streamUrl: z.string().optional(),
  cancellable: z.boolean().default(true),
  optimisticUpdateAllowed: z.literal(false).default(false),
  createdAt: z.string(),
  updatedAt: z.string(),
});
export type AsyncTaskRecord = z.infer<typeof AsyncTaskRecordSchema>;

// ---------------------------------------------------------------------------
// 6. In-Place UX Margin Conflict Scanner (~2s pause heuristic + known conflicts)
// ---------------------------------------------------------------------------

export interface InPlaceConflictMarker {
  readonly markerId: string;
  readonly index: number;
  readonly lineNo: number;
  readonly excerpt: string;
  readonly reason: string;
  readonly suggestedFix: string;
  readonly severity: "warning" | "error";
}

/**
 * Scans edited text after a ~2s typing pause for:
 * 1) Contested knowledge-base entities (`ConflictRecord` with `status === "contested"`)
 * 2) Numeric contradictions on the same labeled metric (e.g. `SLA 99.9%` vs `SLA 99.5%`)
 * 3) Unresolved `TODO` / `TBD` / `待确认` placeholders before approval
 * 4) Trojan Source Unicode BiDi hidden control characters
 */
export function scanInPlaceDocumentConflicts(
  content: string,
  knownConflicts: readonly ConflictRecord[] = [],
): InPlaceConflictMarker[] {
  const lines = content.split("\n");
  const markers: InPlaceConflictMarker[] = [];
  const seenKeys = new Set<string>();
  const addMarker = (
    lineNo: number,
    excerpt: string,
    reason: string,
    suggestedFix: string,
    severity: "warning" | "error",
  ): void => {
    const dedupKey = `${lineNo}:${reason.slice(0, 32)}`;
    if (seenKeys.has(dedupKey)) return;
    seenKeys.add(dedupKey);
    markers.push({
      markerId: `mk_${lineNo}_${markers.length + 1}`,
      index: markers.length + 1,
      lineNo,
      excerpt: excerpt.trim().slice(0, 120),
      reason,
      suggestedFix,
      severity,
    });
  };

  // Track labeled numeric values across lines to flag intra-document contradictions
  const metricSeen = new Map<string, { lineNo: number; value: string }>();
  const activeContested = knownConflicts.filter((c) => c.status === "contested");

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? "";
    const lineNo = i + 1;
    if (!line.trim()) continue;

    // 1. Trojan Source BiDi check
    const bidi = inspectTrojanSourceBiDi(line);
    if (bidi.hasDanger) {
      addMarker(
        lineNo,
        bidi.escapedDisplay,
        `包含隐蔽 Unicode BiDi 控制字符 (${bidi.findings.map((f) => f.codePoint).join(", ")})`,
        line.replace(/[\u202A-\u202E\u2066-\u2069\u200B-\u200F\uFEFF]/g, ""),
        "error",
      );
    }

    // 2. Contested KB entity conflict
    for (const conflict of activeContested) {
      if (conflict.entity && line.toLowerCase().includes(conflict.entity.toLowerCase())) {
        addMarker(
          lineNo,
          line,
          `引用了存在争议的事实实体「${conflict.entity}」：版本 A(${conflict.claimA.effectiveDate}) 与版本 B(${conflict.claimB.effectiveDate}) 冲突`,
          `${line} <!-- 建议核对版本 A: ${conflict.claimA.text.slice(0, 60)} -->`,
          "warning",
        );
      }
    }

    // 3. Intra-document metric value contradiction (`SLA: 99.9%` vs `SLA: 99.5%`, `金额=100` vs `金额=200`)
    const metricRe = /\b(SLA|预算|金额|上限|阈值|TTL|超时|折扣|单价|budget|limit|price|timeout)\s*[:=：为]?\s*([0-9]+(?:\.[0-9]+)?%?)/gi;
    let m: RegExpExecArray | null;
    while ((m = metricRe.exec(line)) !== null) {
      const label = (m[1] ?? "").toLowerCase();
      const val = m[2] ?? "";
      const prev = metricSeen.get(label);
      if (prev && prev.value !== val) {
        addMarker(
          lineNo,
          line,
          `指标「${m[1]}」取值 ${val} 与第 ${prev.lineNo} 行的 ${prev.value} 冲突`,
          line.replace(val, prev.value),
          "warning",
        );
      } else if (!prev) {
        metricSeen.set(label, { lineNo, value: val });
      }
    }

    // 4. Unresolved TODO / TBD / 待确认 blocker
    if (/\b(TODO|TBD|FIXME)\b|待确认|待补充/i.test(line)) {
      addMarker(
        lineNo,
        line,
        "存在未决占位符（TODO/TBD/待确认），送审前建议补齐明确口径",
        line.replace(/\b(TODO|TBD|FIXME)\b|待确认|待补充/gi, "[已核对]"),
        "warning",
      );
    }
  }

  return markers;
}
