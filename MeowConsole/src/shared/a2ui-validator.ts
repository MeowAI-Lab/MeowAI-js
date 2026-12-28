/**
 * Declarative A2UI Surface Tree Validator (Ch18 §18.3 + CrewAI A2UI v0.9).
 *
 * Enforces:
 * - Fixed Schema (`schemaMode: "fixed"` with locked templates) vs Dynamic Schema (`schemaMode: "dynamic"`)
 * - Mandatory `id === "root"` entry node & duplicate node ID rejection
 * - Per-component typed Zod props validation + version-aware graceful degradation to `fallback_readonly_card`
 * - DFS cycle detection, dangling child ID rejection, max depth (`MAX_A2UI_DEPTH = 12`),
 *   and DAG expansion render-bomb budget (`MAX_RENDERED_A2UI_NODES = 150`)
 * - Forbidden HTML/script pattern guard & anti-optimistic-UI enforcement on high-risk / async cards
 * - Single-node degradation for unsafe `action_link` URLs (matching server-side MeowCore `validate_ui_card`)
 * - Incremental `operations` (`upsert_node` / `update_props` / `remove_node`) surface patching
 */

import { z } from "zod";
import { isSafeUrl } from "./security-guards";

export const MAX_A2UI_NODES = 100;
export const MAX_A2UI_DEPTH = 12;
export const MAX_RENDERED_A2UI_NODES = 150;
export const SUPPORTED_A2UI_MAJOR_VERSION = 1;

export const ALLOWED_A2UI_TYPES = new Set([
  "stack",
  "card",
  "metric",
  "badge",
  "table",
  "callout",
  "action_link",
  "async_task_card",
  "export_card",
  "fallback_readonly_card",
]);

export const FIXED_A2UI_TEMPLATES = new Set([
  "kpi_summary",
  "comparison_table",
  "export_download",
  "async_job_status",
]);

const FORBIDDEN_HTML_RE =
  /(?:dangerouslySetInnerHTML|<\s*script\b|javascript\s*:|data\s*:\s*text\/html|\bon[a-z]+\s*=)/i;

const HIGH_RISK_TIERS = new Set([
  "L2",
  "L3",
  "L2_HIGH_RISK_WRITE",
  "L3_CRITICAL_RESTRICTED",
  "L3_FORBIDDEN",
]);

export const A2UINodeSchema = z.object({
  id: z.string().min(1).max(64),
  type: z.string().min(1).max(64).optional(),
  component: z.string().min(1).max(64).optional(),
  version: z.string().max(16).optional(),
  title: z.string().max(200).optional(),
  props: z.record(z.string(), z.unknown()).default({}),
  children: z.array(z.string().max(64)).max(50).default([]),
});

export interface A2UINode {
  readonly id: string;
  readonly type: string;
  readonly version?: string;
  readonly title?: string;
  readonly props: Record<string, unknown>;
  readonly children: string[];
}

export const A2UIOperationSchema = z.discriminatedUnion("op", [
  z.object({
    op: z.literal("upsert_node"),
    node: A2UINodeSchema,
    parentId: z.string().min(1).max(64).optional(),
  }),
  z.object({
    op: z.literal("update_props"),
    nodeId: z.string().min(1).max(64),
    propsPatch: z.record(z.string(), z.unknown()),
    title: z.string().max(200).optional(),
  }),
  z.object({
    op: z.literal("remove_node"),
    nodeId: z.string().min(1).max(64),
  }),
]);
export type A2UIOperation = z.infer<typeof A2UIOperationSchema>;

export const A2UISurfaceSchema = z.object({
  surfaceId: z.string().min(1).max(64),
  schemaMode: z.enum(["fixed", "dynamic"]).default("dynamic"),
  templateId: z.string().min(1).max(64).optional(),
  version: z.string().max(16).default("1.0"),
  data: z.record(z.string(), z.unknown()).optional(),
  nodes: z.array(A2UINodeSchema).max(MAX_A2UI_NODES).optional(),
  operations: z.array(A2UIOperationSchema).max(50).optional(),
});

export interface A2UISurface {
  readonly surfaceId: string;
  readonly schemaMode?: "fixed" | "dynamic";
  readonly templateId?: string;
  readonly version?: string;
  readonly nodes: A2UINode[];
}

export interface A2UIValidationResult {
  readonly ok: boolean;
  readonly surface: A2UISurface;
  readonly warnings: string[];
  readonly errors: string[];
}

const MetricPropsSchema = z.object({
  value: z.union([z.string().max(200), z.number(), z.boolean()]).optional(),
  status: z.enum(["good", "danger", "neutral"]).optional(),
  unit: z.string().max(32).optional(),
  delta: z.string().max(64).optional(),
}).passthrough();

const TablePropsSchema = z.object({
  columns: z.array(z.union([z.string(), z.number(), z.boolean()])).max(20).optional(),
  rows: z.array(z.array(z.unknown()).max(20)).max(200).optional(),
  exportFilename: z.string().max(120).optional(),
}).passthrough();

const CalloutPropsSchema = z.object({
  body: z.string().max(4000).optional(),
  severity: z.enum(["info", "warning", "danger", "success"]).optional(),
}).passthrough();

const ExportCardPropsSchema = z.object({
  filename: z.string().min(1).max(120),
  format: z.enum(["csv", "json", "markdown", "txt"]).default("csv"),
  content: z.string().max(200_000).optional(),
  columns: z.array(z.string().max(120)).max(20).optional(),
  rows: z.array(z.array(z.unknown()).max(20)).max(500).optional(),
  summary: z.string().max(500).optional(),
}).passthrough();

function parseMajorVersion(rawVersion: string | undefined): number {
  if (!rawVersion) return SUPPORTED_A2UI_MAJOR_VERSION;
  const trimmed = rawVersion.trim().replace(/^v/i, "");
  const match = /^(\d+)/.exec(trimmed);
  if (!match) return SUPPORTED_A2UI_MAJOR_VERSION;
  const major = Number.parseInt(match[1]!, 10);
  return Number.isFinite(major) ? major : SUPPORTED_A2UI_MAJOR_VERSION;
}

function buildFallbackSurface(
  surfaceId: string,
  title: string,
  props: Record<string, unknown>,
  warnings: string[],
  errors: string[],
): A2UIValidationResult {
  return {
    ok: false,
    surface: {
      surfaceId,
      schemaMode: "dynamic",
      version: "1.0",
      nodes: [
        {
          id: "root",
          type: "fallback_readonly_card",
          title,
          props,
          children: [],
        },
      ],
    },
    warnings,
    errors,
  };
}

/**
 * Compile a Fixed Schema template (`kpi_summary`, `comparison_table`, `export_download`, `async_job_status`)
 * into a locked A2UI node tree where the LLM only binds typed data (never arbitrary layout trees).
 */
export function compileFixedSchemaTemplate(
  surfaceId: string,
  templateId: string,
  data: Record<string, unknown>,
): { readonly ok: boolean; readonly nodes: A2UINode[]; readonly error?: string } {
  if (!FIXED_A2UI_TEMPLATES.has(templateId)) {
    return {
      ok: false,
      nodes: [],
      error: `Unknown Fixed Schema templateId '${templateId}'`,
    };
  }

  if (templateId === "kpi_summary") {
    const title = typeof data.title === "string" ? data.title.slice(0, 200) : "指标概览";
    const rawItems = Array.isArray(data.metrics) ? data.metrics.slice(0, 12) : [];
    const childNodes: A2UINode[] = rawItems.map((raw, i) => {
      const obj = raw && typeof raw === "object" && !Array.isArray(raw)
        ? (raw as Record<string, unknown>)
        : { label: `Metric ${i + 1}`, value: String(raw ?? "") };
      return {
        id: `kpi_${i + 1}`,
        type: "metric",
        title: String(obj.label ?? obj.title ?? `指标 ${i + 1}`).slice(0, 120),
        props: {
          value: obj.value ?? "",
          status:
            obj.status === "good" || obj.status === "danger" || obj.status === "neutral"
              ? obj.status
              : "neutral",
          ...(typeof obj.delta === "string" ? { delta: obj.delta.slice(0, 64) } : {}),
        },
        children: [],
      };
    });
    return {
      ok: true,
      nodes: [
        {
          id: "root",
          type: "stack",
          title,
          props: { templateId },
          children: childNodes.map((n) => n.id),
        },
        ...childNodes,
      ],
    };
  }

  if (templateId === "comparison_table") {
    const title = typeof data.title === "string" ? data.title.slice(0, 200) : "结构化对比表";
    const columns = Array.isArray(data.columns)
      ? data.columns.slice(0, 20).map((c) => String(c ?? ""))
      : [];
    const rows = Array.isArray(data.rows)
      ? data.rows.slice(0, 200).filter(Array.isArray)
      : [];
    return {
      ok: true,
      nodes: [
        {
          id: "root",
          type: "table",
          title,
          props: {
            columns,
            rows,
            ...(typeof data.exportFilename === "string"
              ? { exportFilename: data.exportFilename.slice(0, 120) }
              : {}),
          },
          children: [],
        },
      ],
    };
  }

  if (templateId === "export_download") {
    const filename =
      typeof data.filename === "string" && data.filename.trim()
        ? data.filename.trim().slice(0, 120)
        : "export.csv";
    const format =
      data.format === "csv" ||
      data.format === "json" ||
      data.format === "markdown" ||
      data.format === "txt"
        ? data.format
        : "csv";
    return {
      ok: true,
      nodes: [
        {
          id: "root",
          type: "export_card",
          title: typeof data.title === "string" ? data.title.slice(0, 200) : `导出数据：${filename}`,
          props: {
            filename,
            format,
            ...(typeof data.content === "string" ? { content: data.content } : {}),
            ...(Array.isArray(data.columns) ? { columns: data.columns.map(String) } : {}),
            ...(Array.isArray(data.rows) ? { rows: data.rows.filter(Array.isArray) } : {}),
            ...(typeof data.summary === "string" ? { summary: data.summary.slice(0, 500) } : {}),
          },
          children: [],
        },
      ],
    };
  }

  // async_job_status
  return {
    ok: true,
    nodes: [
      {
        id: "root",
        type: "async_task_card",
        title: typeof data.title === "string" ? data.title.slice(0, 200) : "异步后台任务",
        props: {
          task_id: String(data.task_id ?? data.taskId ?? surfaceId),
          status: String(data.status ?? "running_in_background"),
          elapsed_seconds: Number(data.elapsed_seconds ?? data.elapsedSeconds ?? 15) || 15,
          threshold_seconds: Number(data.threshold_seconds ?? data.thresholdSeconds ?? 15) || 15,
          ...(typeof data.status_url === "string" ? { status_url: data.status_url } : {}),
          cancellable: data.cancellable !== false,
          optimistic_update_allowed: false,
        },
        children: [],
      },
    ],
  };
}

function validateComponentProps(
  type: string,
  props: Record<string, unknown>,
  nodeId: string,
  warnings: string[],
): { readonly degraded: boolean; readonly props: Record<string, unknown> } {
  const sanitizedProps: Record<string, unknown> = { ...props };

  // Anti-Optimistic-UI redline: forbid optimistic_update_allowed on high-risk or async cards
  const rawTier = String(
    sanitizedProps.permission_tier ?? sanitizedProps.risk_tier ?? sanitizedProps.riskTier ?? "",
  )
    .trim()
    .toUpperCase();
  const wantsOptimistic =
    sanitizedProps.optimistic_update_allowed === true ||
    sanitizedProps.optimisticUpdateAllowed === true;
  if (wantsOptimistic && (HIGH_RISK_TIERS.has(rawTier) || type === "async_task_card")) {
    warnings.push(`FORCED_NO_OPTIMISTIC_UI:${nodeId}`);
    sanitizedProps.optimistic_update_allowed = false;
    sanitizedProps.optimisticUpdateAllowed = false;
  }

  if (type === "action_link") {
    const href = String(sanitizedProps.href ?? "");
    if (!isSafeUrl(href)) {
      warnings.push(`BLOCKED_UNSAFE_ACTION_LINK:${nodeId}`);
      return {
        degraded: true,
        props: {
          reason: "BLOCKED_UNSAFE_ACTION_LINK",
          blockedProtocolPreview: href.slice(0, 32),
        },
      };
    }
    return { degraded: false, props: sanitizedProps };
  }

  if (type === "async_task_card") {
    for (const urlKey of ["status_url", "statusUrl", "stream_url", "streamUrl"] as const) {
      const val = sanitizedProps[urlKey];
      if (typeof val === "string" && val.trim() && !isSafeUrl(val)) {
        warnings.push(`BLOCKED_UNSAFE_ASYNC_URL:${nodeId}:${urlKey}`);
        delete sanitizedProps[urlKey];
      }
    }
    return { degraded: false, props: sanitizedProps };
  }

  if (type === "metric") {
    const check = MetricPropsSchema.safeParse(sanitizedProps);
    if (!check.success) {
      warnings.push(`DEGRADED_INVALID_METRIC_PROPS:${nodeId}`);
      return { degraded: true, props: { originalType: type, reason: "Invalid metric props" } };
    }
    return { degraded: false, props: check.data };
  }

  if (type === "table") {
    const check = TablePropsSchema.safeParse(sanitizedProps);
    if (!check.success) {
      warnings.push(`DEGRADED_INVALID_TABLE_PROPS:${nodeId}`);
      return { degraded: true, props: { originalType: type, reason: "Invalid table props" } };
    }
    return { degraded: false, props: check.data };
  }

  if (type === "callout") {
    const check = CalloutPropsSchema.safeParse(sanitizedProps);
    if (!check.success) {
      warnings.push(`DEGRADED_INVALID_CALLOUT_PROPS:${nodeId}`);
      return { degraded: true, props: { originalType: type, reason: "Invalid callout props" } };
    }
    return { degraded: false, props: check.data };
  }

  if (type === "export_card") {
    const check = ExportCardPropsSchema.safeParse(sanitizedProps);
    if (!check.success) {
      warnings.push(`DEGRADED_INVALID_EXPORT_PROPS:${nodeId}`);
      return { degraded: true, props: { originalType: type, reason: "Invalid export_card props" } };
    }
    return { degraded: false, props: check.data };
  }

  return { degraded: false, props: sanitizedProps };
}

export function validateAndSanitizeA2UISurface(raw: unknown): A2UIValidationResult {
  // Check forbidden raw HTML / script / inline event handlers on the entire serialized payload first
  let serialized = "";
  try {
    serialized = JSON.stringify(raw) ?? "";
  } catch {
    return buildFallbackSurface(
      "fallback",
      "受限声明式卡片（序列化失败）",
      { reason: "NON_SERIALIZABLE_A2UI" },
      [],
      ["NON_SERIALIZABLE_A2UI"],
    );
  }

  if (FORBIDDEN_HTML_RE.test(serialized)) {
    const fallbackId =
      raw && typeof raw === "object" && !Array.isArray(raw) && typeof (raw as Record<string, unknown>).surfaceId === "string"
        ? String((raw as Record<string, unknown>).surfaceId)
        : "fallback";
    return buildFallbackSurface(
      fallbackId,
      "受限声明式卡片（安全降级）",
      { reason: "BLOCKED_UNSAFE_HTML_OR_SCRIPT" },
      ["BLOCKED_UNSAFE_HTML_OR_SCRIPT"],
      ["BLOCKED_UNSAFE_HTML_OR_SCRIPT"],
    );
  }

  const parsed = A2UISurfaceSchema.safeParse(raw);
  if (!parsed.success) {
    return buildFallbackSurface(
      "fallback",
      "Declarative UI Fallback",
      { reason: "Schema validation failed", preview: serialized.slice(0, 300) },
      [],
      parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`),
    );
  }

  const errors: string[] = [];
  const warnings: string[] = [];
  const surfaceMajor = parseMajorVersion(parsed.data.version);
  if (surfaceMajor > SUPPORTED_A2UI_MAJOR_VERSION) {
    warnings.push(
      `Unsupported future A2UI surface version '${parsed.data.version}' degraded to fallback_readonly_card`,
    );
    return {
      ok: true,
      surface: {
        surfaceId: parsed.data.surfaceId,
        schemaMode: parsed.data.schemaMode,
        version: parsed.data.version,
        nodes: [
          {
            id: "root",
            type: "fallback_readonly_card",
            title: `未来版本组件降级预览 (v${parsed.data.version})`,
            props: {
              originalVersion: parsed.data.version,
              summary: serialized.slice(0, 260),
            },
            children: [],
          },
        ],
      },
      warnings,
      errors: [],
    };
  }

  let candidateNodes: Array<{
    id: string;
    type?: string;
    component?: string;
    version?: string;
    title?: string;
    props: Record<string, unknown>;
    children: string[];
  }> = [];

  if (parsed.data.schemaMode === "fixed") {
    // If already compiled into concrete nodes (e.g. during re-validation or operations patch) and no raw `data` is supplied, reuse nodes!
    if (parsed.data.nodes && parsed.data.nodes.length > 0 && parsed.data.data === undefined) {
      candidateNodes = parsed.data.nodes;
    } else if (!parsed.data.templateId) {
      return buildFallbackSurface(
        parsed.data.surfaceId,
        "受限声明式卡片（缺少 Fixed 模板标识）",
        { reason: "FIXED_SCHEMA_MISSING_TEMPLATE_ID" },
        [],
        ["FIXED_SCHEMA_MISSING_TEMPLATE_ID"],
      );
    } else {
      const compiled = compileFixedSchemaTemplate(
        parsed.data.surfaceId,
        parsed.data.templateId,
        parsed.data.data ?? {},
      );
      if (!compiled.ok) {
        warnings.push(compiled.error ?? "UNKNOWN_FIXED_TEMPLATE");
        return {
          ok: true,
          surface: {
            surfaceId: parsed.data.surfaceId,
            schemaMode: "fixed",
            templateId: parsed.data.templateId,
            version: parsed.data.version,
            nodes: [
              {
                id: "root",
                type: "fallback_readonly_card",
                title: `未知固定模板降级 (${parsed.data.templateId})`,
                props: {
                  templateId: parsed.data.templateId,
                  data: parsed.data.data ?? {},
                },
                children: [],
              },
            ],
          },
          warnings,
          errors: [],
        };
      }
      candidateNodes = compiled.nodes;
    }
  } else {
    candidateNodes = parsed.data.nodes ?? [];
    if (candidateNodes.length === 0) {
      return buildFallbackSurface(
        parsed.data.surfaceId,
        "Declarative UI Fallback",
        { reason: "UI_CARD_MISSING_NODES" },
        [],
        ["UI_CARD_MISSING_NODES"],
      );
    }
  }

  const byId = new Map<string, A2UINode>();

  for (const rawNode of candidateNodes) {
    if (byId.has(rawNode.id)) {
      errors.push(`Duplicate A2UI node id: '${rawNode.id}'`);
      continue;
    }
    const resolvedType = (rawNode.type ?? rawNode.component ?? "").trim();
    const nodeMajor = parseMajorVersion(rawNode.version);
    let normalizedNode: A2UINode;

    if (!resolvedType || !ALLOWED_A2UI_TYPES.has(resolvedType) || nodeMajor > SUPPORTED_A2UI_MAJOR_VERSION) {
      warnings.push(
        `Unknown or future A2UI component '${resolvedType || "empty"}'${rawNode.version ? `@v${rawNode.version}` : ""} degraded to fallback_readonly_card`,
      );
      normalizedNode = {
        id: rawNode.id,
        type: "fallback_readonly_card",
        version: rawNode.version,
        title: rawNode.title,
        props: {
          originalType: resolvedType || "unknown",
          ...(rawNode.version ? { originalVersion: rawNode.version } : {}),
          summary: JSON.stringify(rawNode.props).slice(0, 240),
        },
        children: rawNode.children,
      };
    } else {
      const checked = validateComponentProps(resolvedType, rawNode.props, rawNode.id, warnings);
      normalizedNode = {
        id: rawNode.id,
        type: checked.degraded ? "fallback_readonly_card" : resolvedType,
        version: rawNode.version,
        title: rawNode.title,
        props: checked.props,
        children: checked.degraded ? [] : rawNode.children,
      };
    }
    byId.set(normalizedNode.id, normalizedNode);
  }

  if (!byId.has("root")) {
    errors.push("A2UI surface missing mandatory 'root' node");
  }

  // Validate cycles, dangling child IDs, max depth, AND total expanded DAG render budget!
  const visiting = new Set<string>();
  let expandedVisits = 0;
  let budgetExceeded = false;

  const dfs = (id: string, depth: number): void => {
    if (visiting.has(id)) {
      errors.push(`Cycle detected at A2UI node '${id}'`);
      return;
    }
    if (depth > MAX_A2UI_DEPTH) {
      errors.push(`A2UI tree exceeded max depth (${MAX_A2UI_DEPTH}) at node '${id}'`);
      return;
    }
    expandedVisits += 1;
    if (expandedVisits > MAX_RENDERED_A2UI_NODES) {
      if (!budgetExceeded) {
        budgetExceeded = true;
        errors.push(
          `A2UI DAG expansion exceeded render budget (${MAX_RENDERED_A2UI_NODES} nodes) — possible render bomb`,
        );
      }
      return;
    }

    visiting.add(id);
    const node = byId.get(id);
    if (node) {
      for (const childId of node.children) {
        if (!byId.has(childId)) {
          errors.push(`Dangling child ID '${childId}' referenced by '${id}'`);
        } else {
          dfs(childId, depth + 1);
          if (budgetExceeded) break;
        }
      }
    }
    visiting.delete(id);
  };

  if (byId.has("root")) {
    dfs("root", 0);
  }

  if (errors.length > 0) {
    return buildFallbackSurface(
      parsed.data.surfaceId,
      "受限声明式卡片（安全降级）",
      { errors },
      warnings,
      errors,
    );
  }

  return {
    ok: true,
    surface: {
      surfaceId: parsed.data.surfaceId,
      schemaMode: parsed.data.schemaMode,
      ...(parsed.data.templateId ? { templateId: parsed.data.templateId } : {}),
      version: parsed.data.version,
      nodes: Array.from(byId.values()),
    },
    warnings,
    errors: [],
  };
}

/**
 * Apply A2UI incremental `operations` (`upsert_node` / `update_props` / `remove_node`) onto an
 * existing validated surface and re-validate the resulting tree atomically.
 */
export function applyA2UIOperations(
  basePayload: unknown,
  operations: readonly A2UIOperation[],
): A2UIValidationResult {
  const baseValidated = validateAndSanitizeA2UISurface(basePayload);
  const nodeMap = new Map<string, {
    id: string;
    type: string;
    version?: string;
    title?: string;
    props: Record<string, unknown>;
    children: string[];
  }>();
  for (const n of baseValidated.surface.nodes) {
    nodeMap.set(n.id, {
      id: n.id,
      type: n.type,
      version: n.version,
      title: n.title,
      props: { ...n.props },
      children: [...n.children],
    });
  }

  for (const op of operations) {
    if (op.op === "upsert_node") {
      const nodeType = op.node.type ?? op.node.component ?? "fallback_readonly_card";
      nodeMap.set(op.node.id, {
        id: op.node.id,
        type: nodeType,
        version: op.node.version,
        title: op.node.title,
        props: { ...op.node.props },
        children: [...op.node.children],
      });
      if (op.parentId) {
        const parent = nodeMap.get(op.parentId);
        if (parent && !parent.children.includes(op.node.id)) {
          parent.children.push(op.node.id);
        }
      }
    } else if (op.op === "update_props") {
      const target = nodeMap.get(op.nodeId);
      if (target) {
        target.props = { ...target.props, ...op.propsPatch };
        if (op.title !== undefined) {
          target.title = op.title;
        }
      }
    } else if (op.op === "remove_node") {
      if (op.nodeId !== "root") {
        nodeMap.delete(op.nodeId);
        for (const n of nodeMap.values()) {
          n.children = n.children.filter((cid) => cid !== op.nodeId);
        }
      }
    }
  }

  return validateAndSanitizeA2UISurface({
    surfaceId: baseValidated.surface.surfaceId,
    schemaMode: "dynamic",
    version: baseValidated.surface.version ?? "1.0",
    nodes: Array.from(nodeMap.values()),
  });
}
