import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  buildBackendAuthHeaders,
  resolvePrincipalFromRequest,
  verifyMutationSecurity,
} from "@/server/auth/session";
import { getBackendRegistry } from "@/server/adapters/backend-adapters";
import { getConsoleRuntime } from "@/server/runtime";
import { parseOrCreateTraceparent } from "@/server/telemetry/otel";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const InlineCompleteSchema = z.object({
  prefix: z.string().min(2).max(2000),
  mode: z.enum(["sql", "reply", "command"]).default("command"),
});

function buildDeterministicInlineHint(prefix: string, mode: "sql" | "reply" | "command"): string {
  const trimmed = prefix.trimEnd();
  if (mode === "sql" || /^\s*select\b/i.test(trimmed)) {
    if (/^\s*select\s+\*?\s*$/i.test(trimmed)) {
      return " FROM target_table WHERE updated_at >= CURRENT_DATE - INTERVAL '7 days' LIMIT 100;";
    }
    if (/\bfrom\s+[a-z0-9_]+$/i.test(trimmed)) {
      return " WHERE status = 'active' ORDER BY updated_at DESC LIMIT 100;";
    }
    if (/\bwhere\s+[^;]+$/i.test(trimmed) && !/\blimit\b/i.test(trimmed)) {
      return " LIMIT 100;";
    }
    return "";
  }
  if (mode === "reply") {
    if (trimmed.endsWith("已收到") || trimmed.endsWith("您好")) {
      return "，我们已核对相关记录并在 10 分钟内同步处理进展。";
    }
    if (trimmed.endsWith("如需")) {
      return "进一步人工复核，请回复工单编号并注明期望生效时间。";
    }
    return "";
  }
  if (trimmed.endsWith("请分析") || trimmed.endsWith("请排查")) {
    return "根因、影响范围并给出带回滚方案的处理建议";
  }
  if (trimmed.endsWith("请生成")) {
    return "结构化 Markdown 表格并在右侧 Canvas 画布中校验后送审批";
  }
  return "";
}

/**
 * <1s Inline Ghost Completion BFF (Stage 0 Inline Mode):
 * - Enforces Auth + CSRF + Kill Switch
 * - Queries MeowGate fast System-1 route with strict 850ms timeout (never blocks typing)
 * - Falls back cleanly to deterministic zero-PII syntax completion when MeowGate is offline
 */
export async function POST(req: NextRequest): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal } = auth;
  const sec = verifyMutationSecurity(req, principal);
  if (!sec.ok) return NextResponse.json({ error: sec.error }, { status: sec.status });

  const ops = getConsoleRuntime().getOpsSnapshot(principal.tenantId);
  if (ops.killSwitchLevel === "global_kill") {
    return NextResponse.json({ error: "KILL_SWITCH_ACTIVE", suggestion: "" }, { status: 503 });
  }

  const parsed = InlineCompleteSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: "INVALID_INLINE_REQUEST" }, { status: 400 });
  }

  const startedAt = Date.now();
  const { prefix, mode } = parsed.data;
  const trace = parseOrCreateTraceparent(req.headers.get("traceparent"));
  const gateCfg = getBackendRegistry().meowgate;

  try {
    const res = await fetch(`${gateCfg.baseUrl}/v1/route`, {
      method: "POST",
      headers: {
        ...buildBackendAuthHeaders("meowgate", principal, trace.traceparent),
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ text: `[inline:${mode}] ${prefix.slice(-400)}` }),
      redirect: "error",
      signal: AbortSignal.timeout(850),
    });
    if (res.ok) {
      const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      const rawSuggestion =
        typeof data.suggestion === "string"
          ? data.suggestion
          : typeof data.completion === "string"
            ? data.completion
            : "";
      if (rawSuggestion.trim()) {
        return NextResponse.json({
          suggestion: rawSuggestion.slice(0, 240),
          source: "meowgate",
          latencyMs: Date.now() - startedAt,
        });
      }
    }
  } catch {
    // Sub-second budget: fall through silently to local syntax completion
  }

  return NextResponse.json({
    suggestion: buildDeterministicInlineHint(prefix, mode),
    source: "local_syntax",
    latencyMs: Date.now() - startedAt,
  });
}
