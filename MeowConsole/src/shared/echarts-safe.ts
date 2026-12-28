/**
 * Zero-`eval` Controlled ECharts Declarative Option Validator.
 *
 * Enables the Stage 2 "lightweight zero-frontend quickstart" (```echarts fenced blocks)
 * without ever evaluating arbitrary JavaScript formatters/functions or injecting raw HTML.
 * Supports deterministic bar, line, and pie charts rendered via pure React SVG.
 */

import { z } from "zod";

const FORBIDDEN_ECHARTS_PATTERN =
  /(?:\bfunction\s*\(|=>|<\s*(?:script|svg|iframe|img)\b|javascript\s*:|dangerouslySetInnerHTML|\bon[a-z]+\s*=)/i;

const PieOrValueItemSchema = z.union([
  z.number().finite(),
  z.object({
    name: z.string().max(80).optional(),
    value: z.number().finite(),
  }),
]);

const SafeSeriesSchema = z.object({
  name: z.string().max(80).optional(),
  type: z.enum(["bar", "line", "pie"]),
  data: z.array(PieOrValueItemSchema).min(1).max(50),
});

const AxisSchema = z.object({
  type: z.string().max(32).optional(),
  data: z.array(z.union([z.string().max(80), z.number().finite()])).max(50).optional(),
});

const RawEChartsOptionSchema = z.object({
  title: z
    .union([
      z.string().max(160),
      z.object({
        text: z.string().max(160).optional(),
        subtext: z.string().max(200).optional(),
      }),
    ])
    .optional(),
  xAxis: z.union([AxisSchema, z.array(AxisSchema).min(1)]).optional(),
  series: z.array(SafeSeriesSchema).min(1).max(6),
});

export interface NormalizedEChartSeries {
  readonly name: string;
  readonly type: "bar" | "line" | "pie";
  readonly points: Array<{ readonly label: string; readonly value: number }>;
}

export interface NormalizedSafeEChart {
  readonly title: string;
  readonly subtext?: string;
  readonly primaryType: "bar" | "line" | "pie";
  readonly labels: string[];
  readonly series: NormalizedEChartSeries[];
}

export type SafeEChartParseResult =
  | { readonly ok: true; readonly chart: NormalizedSafeEChart }
  | { readonly ok: false; readonly error: string; readonly securityBlocked?: boolean };

export function parseSafeEChartsOption(rawCode: string): SafeEChartParseResult {
  const trimmed = rawCode.trim();
  if (!trimmed) {
    return { ok: false, error: "Empty echarts block" };
  }
  if (trimmed.length > 32_768) {
    return { ok: false, error: "ECharts payload exceeds 32KB limit" };
  }
  if (FORBIDDEN_ECHARTS_PATTERN.test(trimmed)) {
    return {
      ok: false,
      error: "Blocked forbidden JS function/HTML/event handler inside echarts JSON.",
      securityBlocked: true,
    };
  }

  let jsonVal: unknown;
  try {
    jsonVal = JSON.parse(trimmed) as unknown;
  } catch {
    return { ok: false, error: "ECharts block is not complete valid JSON yet." };
  }

  const parsed = RawEChartsOptionSchema.safeParse(jsonVal);
  if (!parsed.success) {
    return {
      ok: false,
      error: parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; "),
    };
  }

  const titleObj = parsed.data.title;
  const title =
    typeof titleObj === "string"
      ? titleObj
      : titleObj?.text?.trim() || "受控数据图表 (ECharts)";
  const subtext = typeof titleObj === "object" && titleObj ? titleObj.subtext : undefined;

  const xAxisObj = Array.isArray(parsed.data.xAxis) ? parsed.data.xAxis[0] : parsed.data.xAxis;
  const axisLabels = (xAxisObj?.data ?? []).map(String);

  const normalizedSeries: NormalizedEChartSeries[] = parsed.data.series.map((s, sIdx) => ({
    name: s.name?.trim() || `Series ${sIdx + 1}`,
    type: s.type,
    points: s.data.map((pt, pIdx) => {
      if (typeof pt === "number") {
        return { label: axisLabels[pIdx] ?? `#${pIdx + 1}`, value: pt };
      }
      return {
        label: (pt.name?.trim() || axisLabels[pIdx]) ?? `#${pIdx + 1}`,
        value: pt.value,
      };
    }),
  }));

  const maxPoints = Math.max(...normalizedSeries.map((s) => s.points.length));
  const labels: string[] = [];
  for (let i = 0; i < maxPoints; i += 1) {
    labels.push(axisLabels[i] ?? normalizedSeries[0]?.points[i]?.label ?? `#${i + 1}`);
  }

  return {
    ok: true,
    chart: {
      title,
      ...(subtext ? { subtext } : {}),
      primaryType: normalizedSeries[0]!.type,
      labels,
      series: normalizedSeries,
    },
  };
}
