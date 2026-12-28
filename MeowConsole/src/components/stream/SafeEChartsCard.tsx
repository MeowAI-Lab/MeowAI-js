"use client";

/**
 * Zero-`eval`, Zero-`dangerouslySetInnerHTML` Controlled ECharts SVG Card.
 *
 * Renders validated declarative bar / line / pie ECharts options using pure React SVG,
 * with security violation alerts, source JSON toggle, and 1-click safe Blob JSON/CSV export.
 */

import React, { useState } from "react";
import { BarChart3, Download, ShieldAlert } from "lucide-react";
import { parseSafeEChartsOption, type NormalizedSafeEChart } from "@/shared/echarts-safe";
import { buildExportBlobPayload, triggerSafeBlobDownload } from "@/shared/safe-blob-export";
import { sanitizeTerminalOutput } from "@/shared/security-guards";

const SERIES_COLORS = ["#38bdf8", "#34d399", "#fbbf24", "#f472b6", "#a78bfa", "#fb7185"];

function renderBarChartSvg(chart: NormalizedSafeEChart) {
  const width = 520;
  const height = 210;
  const padLeft = 44;
  const padRight = 16;
  const padTop = 18;
  const padBottom = 38;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;

  const allValues = chart.series.flatMap((s) => s.points.map((p) => p.value));
  const maxVal = Math.max(1, ...allValues.map((v) => Math.max(0, v)));
  const groupCount = Math.max(1, chart.labels.length);
  const seriesCount = Math.max(1, chart.series.length);
  const groupW = plotW / groupCount;
  const barW = Math.max(6, Math.min(28, (groupW * 0.72) / seriesCount));

  return (
    <svg
      role="img"
      aria-label={chart.title}
      viewBox={`0 0 ${width} ${height}`}
      className="h-52 w-full"
    >
      {/* Grid & Y axis ticks */}
      {[0, 0.25, 0.5, 0.75, 1].map((ratio) => {
        const y = padTop + plotH * (1 - ratio);
        const tickVal = Math.round(maxVal * ratio * 10) / 10;
        return (
          <g key={ratio}>
            <line
              x1={padLeft}
              y1={y}
              x2={width - padRight}
              y2={y}
              stroke="#334155"
              strokeDasharray="3 3"
              strokeWidth={1}
            />
            <text
              x={padLeft - 6}
              y={y + 3}
              textAnchor="end"
              fontSize="10"
              fill="#94a3b8"
            >
              {tickVal}
            </text>
          </g>
        );
      })}

      {/* Grouped bars */}
      {chart.labels.map((label, gi) => {
        const groupStart = padLeft + gi * groupW + (groupW - barW * seriesCount) / 2;
        return (
          <g key={`${label}-${gi}`}>
            {chart.series.map((s, si) => {
              const val = Math.max(0, s.points[gi]?.value ?? 0);
              const barH = (val / maxVal) * plotH;
              const x = groupStart + si * barW;
              const y = padTop + plotH - barH;
              const color = SERIES_COLORS[si % SERIES_COLORS.length]!;
              return (
                <rect
                  key={`${s.name}-${si}`}
                  x={x}
                  y={y}
                  width={Math.max(4, barW - 2)}
                  height={Math.max(1, barH)}
                  rx={3}
                  fill={color}
                >
                  <title>{`${s.name} · ${label}: ${val}`}</title>
                </rect>
              );
            })}
            <text
              x={padLeft + gi * groupW + groupW / 2}
              y={height - 14}
              textAnchor="middle"
              fontSize="10"
              fill="#cbd5e1"
            >
              {label.length > 10 ? `${label.slice(0, 9)}…` : label}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

function renderLineChartSvg(chart: NormalizedSafeEChart) {
  const width = 520;
  const height = 210;
  const padLeft = 44;
  const padRight = 18;
  const padTop = 18;
  const padBottom = 38;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;

  const allValues = chart.series.flatMap((s) => s.points.map((p) => p.value));
  const minVal = Math.min(0, ...allValues);
  const maxVal = Math.max(minVal + 1, ...allValues);
  const span = maxVal - minVal;
  const count = Math.max(1, chart.labels.length);

  const xFor = (i: number) =>
    count === 1 ? padLeft + plotW / 2 : padLeft + (i / (count - 1)) * plotW;
  const yFor = (v: number) => padTop + plotH - ((v - minVal) / span) * plotH;

  return (
    <svg
      role="img"
      aria-label={chart.title}
      viewBox={`0 0 ${width} ${height}`}
      className="h-52 w-full"
    >
      {[0, 0.5, 1].map((ratio) => {
        const y = padTop + plotH * (1 - ratio);
        const tickVal = Math.round((minVal + span * ratio) * 10) / 10;
        return (
          <g key={ratio}>
            <line
              x1={padLeft}
              y1={y}
              x2={width - padRight}
              y2={y}
              stroke="#334155"
              strokeDasharray="3 3"
              strokeWidth={1}
            />
            <text x={padLeft - 6} y={y + 3} textAnchor="end" fontSize="10" fill="#94a3b8">
              {tickVal}
            </text>
          </g>
        );
      })}

      {chart.series.map((s, si) => {
        const color = SERIES_COLORS[si % SERIES_COLORS.length]!;
        const pts = s.points.map((p, idx) => `${xFor(idx)},${yFor(p.value)}`).join(" ");
        return (
          <g key={`${s.name}-${si}`}>
            <polyline fill="none" stroke={color} strokeWidth={2.2} points={pts} />
            {s.points.map((p, idx) => (
              <circle
                key={`${p.label}-${idx}`}
                cx={xFor(idx)}
                cy={yFor(p.value)}
                r={3.5}
                fill={color}
              >
                <title>{`${s.name} · ${p.label}: ${p.value}`}</title>
              </circle>
            ))}
          </g>
        );
      })}

      {chart.labels.map((label, idx) => (
        <text
          key={`${label}-${idx}`}
          x={xFor(idx)}
          y={height - 14}
          textAnchor="middle"
          fontSize="10"
          fill="#cbd5e1"
        >
          {label.length > 10 ? `${label.slice(0, 9)}…` : label}
        </text>
      ))}
    </svg>
  );
}

function renderPieChartSvg(chart: NormalizedSafeEChart) {
  const series = chart.series[0]!;
  const total = series.points.reduce((acc, p) => acc + Math.max(0, p.value), 0) || 1;
  const cx = 110;
  const cy = 95;
  const r = 72;

  const slices = series.points.reduce<
    Array<{
      readonly pathD: string;
      readonly color: string;
      readonly label: string;
      readonly value: number;
      readonly pct: number;
      readonly endAngle: number;
    }>
  >((acc, pt, idx) => {
    const startAngle = acc.length === 0 ? -Math.PI / 2 : acc[acc.length - 1]!.endAngle;
    const val = Math.max(0, pt.value);
    const angle = (val / total) * Math.PI * 2;
    const endAngle = startAngle + angle;
    const x1 = cx + r * Math.cos(startAngle);
    const y1 = cy + r * Math.sin(startAngle);
    const x2 = cx + r * Math.cos(endAngle);
    const y2 = cy + r * Math.sin(endAngle);
    const largeArc = angle > Math.PI ? 1 : 0;
    const pathD =
      series.points.length === 1
        ? `M ${cx} ${cy - r} A ${r} ${r} 0 1 1 ${cx - 0.01} ${cy - r} Z`
        : `M ${cx} ${cy} L ${x1} ${y1} A ${r} ${r} 0 ${largeArc} 1 ${x2} ${y2} Z`;
    acc.push({
      pathD,
      color: SERIES_COLORS[idx % SERIES_COLORS.length]!,
      label: pt.label,
      value: val,
      pct: Math.round((val / total) * 1000) / 10,
      endAngle,
    });
    return acc;
  }, []);

  return (
    <div className="flex flex-wrap items-center gap-4">
      <svg role="img" aria-label={chart.title} viewBox="0 0 220 190" className="h-44 w-48 shrink-0">
        {slices.map((sl, i) => (
          <path key={i} d={sl.pathD} fill={sl.color} stroke="#0f172a" strokeWidth={1.5}>
            <title>{`${sl.label}: ${sl.value} (${sl.pct}%)`}</title>
          </path>
        ))}
      </svg>
      <div className="flex-1 space-y-1 text-[11px]">
        {slices.map((sl, i) => (
          <div key={i} className="flex items-center justify-between gap-2">
            <span className="flex items-center gap-1.5 text-slate-200">
              <span
                className="inline-block h-2.5 w-2.5 rounded-sm"
                style={{ backgroundColor: sl.color }}
              />
              <span>{sl.label}</span>
            </span>
            <span className="font-mono text-slate-300">
              {sl.value} ({sl.pct}%)
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function SafeEChartsCard({
  code,
  unclosed,
}: {
  readonly code: string;
  readonly unclosed: boolean;
}) {
  const [showRaw, setShowRaw] = useState(false);
  const parsed = parseSafeEChartsOption(code);

  function handleExportCsv() {
    if (!parsed.ok) return;
    const cols = ["Label", ...parsed.chart.series.map((s) => s.name)];
    const rows = parsed.chart.labels.map((label, idx) => [
      label,
      ...parsed.chart.series.map((s) => s.points[idx]?.value ?? ""),
    ]);
    const payload = buildExportBlobPayload({
      filename: `${parsed.chart.title}.csv`,
      format: "csv",
      columns: cols,
      rows,
    });
    triggerSafeBlobDownload(payload);
  }

  return (
    <div
      data-testid="safe-echarts-card"
      className="my-3 rounded-xl border border-slate-700 bg-slate-900/80 p-3 text-xs"
    >
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 font-semibold text-sky-300">
          <BarChart3 className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{parsed.ok ? parsed.chart.title : "受控 ECharts 图表"}</span>
          {unclosed && (
            <span className="rounded bg-sky-500/20 px-1.5 py-0.5 text-[10px]">流式生成中…</span>
          )}
        </div>
        <div className="flex items-center gap-1.5">
          {parsed.ok && (
            <button
              type="button"
              data-testid="echarts-export-csv-btn"
              onClick={handleExportCsv}
              className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-950/40 px-2 py-0.5 text-[11px] text-emerald-200 hover:bg-emerald-900/50"
            >
              <Download className="h-3 w-3" aria-hidden="true" />
              <span>导出 CSV</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => setShowRaw((v) => !v)}
            className="rounded border border-slate-600 px-2 py-0.5 text-[11px] text-slate-300 hover:bg-slate-800"
          >
            {showRaw ? "图表视图" : "查看 JSON"}
          </button>
        </div>
      </div>

      {!parsed.ok ? (
        <div className="space-y-2">
          {parsed.securityBlocked ? (
            <div
              data-testid="echarts-security-blocked"
              className="flex items-center gap-1.5 rounded bg-rose-950/60 px-2.5 py-1.5 text-[11px] text-rose-200"
            >
              <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-rose-400" aria-hidden="true" />
              <span>已拦截危险 ECharts 脚本/函数注入（零 eval 防线）：{parsed.error}</span>
            </div>
          ) : (
            <div className="rounded bg-slate-950/70 px-2.5 py-1.5 text-[11px] text-slate-400">
              {unclosed ? "正在流式接收图表 JSON…" : `图表配置降级预览：${parsed.error}`}
            </div>
          )}
          <pre className="overflow-x-auto rounded-lg bg-slate-950 p-2.5 font-mono text-[11px] text-slate-300">
            {sanitizeTerminalOutput(code)}
          </pre>
        </div>
      ) : showRaw ? (
        <pre className="overflow-x-auto rounded-lg bg-slate-950 p-2.5 font-mono text-[11px] text-slate-200">
          {sanitizeTerminalOutput(code)}
        </pre>
      ) : (
        <div className="space-y-2 rounded-lg bg-slate-950/80 p-3">
          {parsed.chart.subtext && (
            <div className="text-[11px] text-slate-400">{parsed.chart.subtext}</div>
          )}
          {parsed.chart.primaryType === "bar"
            ? renderBarChartSvg(parsed.chart)
            : parsed.chart.primaryType === "line"
              ? renderLineChartSvg(parsed.chart)
              : renderPieChartSvg(parsed.chart)}
          {parsed.chart.primaryType !== "pie" && parsed.chart.series.length > 1 && (
            <div className="flex flex-wrap gap-3 pt-1 text-[11px] text-slate-300">
              {parsed.chart.series.map((s, idx) => (
                <span key={s.name} className="flex items-center gap-1.5">
                  <span
                    className="inline-block h-2.5 w-2.5 rounded-sm"
                    style={{ backgroundColor: SERIES_COLORS[idx % SERIES_COLORS.length] }}
                  />
                  <span>{s.name}</span>
                </span>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
