/**
 * Stage 6 Zero-Invasion Container Tracing Hook for Node.js: `NODE_OPTIONS="--import ..."` Sidecar Preload.
 */

import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

export function buildNodePreloadHookCode(): string {
  return `// Auto-loaded by Node.js via NODE_OPTIONS="--import <file>" for zero-invasion MeowHub sidecar OTel tracing.
import fs from "node:fs";

const enabled = !["0", "false", "no"].includes(
  String(process.env.MEOWHUB_SIDECAR_TRACE_ENABLED ?? "true").trim().toLowerCase(),
);
const zdr = !["0", "false", "no"].includes(
  String(process.env.MEOWHUB_ZDR_ENFORCED ?? "true").trim().toLowerCase(),
);
const sinkPath = String(process.env.MEOWHUB_SIDECAR_TRACE_LOG ?? "").trim();
const traceparent = String(process.env.TRACEPARENT ?? "").trim();
const startNs = process.hrtime.bigint();

function emit(event) {
  if (!enabled || !sinkPath) return;
  const rec = {
    hook: "meowhub_node_preload",
    event,
    pid: process.pid,
    traceparent,
    zdr_enforced: zdr,
    privacy_mode: "metadata_only",
    elapsed_ms: Number(process.hrtime.bigint() - startNs) / 1e6,
  };
  try {
    fs.appendFileSync(sinkPath, JSON.stringify(rec) + "\\n", "utf8");
  } catch {
    // non-fatal sidecar sink error
  }
}

if (enabled) {
  process.env.MEOWHUB_SIDECAR_HOOK_ACTIVE = "1";
  emit("process_start");
  process.on("exit", () => emit("process_exit"));
}
`;
}

export function prepareSidecarNodeOptionsEnv(
  hookDir: string,
  options: {
    trace_log_path?: string | null;
    traceparent?: string;
    zdr_enforced?: boolean;
    enabled?: boolean;
    existing_node_options?: string;
  } = {},
): { preload_script_path: string; env: Record<string, string> } {
  fs.mkdirSync(hookDir, { recursive: true });
  const scriptPath = path.resolve(hookDir, "meowhub-preload-trace.mjs");
  fs.writeFileSync(scriptPath, buildNodePreloadHookCode(), "utf8");

  const importArg = `--import=${pathToFileURL(scriptPath).href}`;
  const existing = (options.existing_node_options ?? "").trim();
  const nodeOptions = existing ? `${existing} ${importArg}` : importArg;

  const env: Record<string, string> = {
    NODE_OPTIONS: nodeOptions,
    MEOWHUB_SIDECAR_TRACE_ENABLED: (options.enabled ?? true) ? "true" : "false",
    MEOWHUB_ZDR_ENFORCED: (options.zdr_enforced ?? true) ? "true" : "false",
  };
  if (options.traceparent?.trim()) {
    env["TRACEPARENT"] = options.traceparent.trim();
  }
  if (options.trace_log_path) {
    env["MEOWHUB_SIDECAR_TRACE_LOG"] = path.resolve(options.trace_log_path);
  }
  return { preload_script_path: scriptPath, env };
}
