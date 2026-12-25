/**
 * Vehicle 1A: Built-in ACI Tools (ReadFile, EditFile, ApplyPatch, Glob, Grep, ShellExec, TodoWrite)
 * with ModelAwareEditRouter Mutual Exclusion (apply_patch vs edit_file).
 */

import { splitLines } from "@meowai/core";

import { TerminalBusinessError, ToolResultEnvelope } from "../../domain/errors.js";
import { PermissionTier, type Principal } from "../../domain/models.js";
import {
  type SandboxRuntimeProtocol,
  type ToolProtocol,
  ToolSpec,
} from "../../domain/protocols.js";
import { type LocalWorkspaceFS, ModelAwareEditRouter } from "./fs-and-repomap.js";

export class ReadFileTool implements ToolProtocol {
  private readonly fs: LocalWorkspaceFS;
  public readonly spec: ToolSpec;

  public constructor(workspaceFs: LocalWorkspaceFS) {
    this.fs = workspaceFs;
    this.spec = new ToolSpec({
      name: "read_file",
      description: "Read line-numbered lines from a workspace file (records Read-before-Write mtime).",
      input_schema: {
        type: "object",
        properties: {
          path: { type: "string" },
          offset_line: { type: "integer" },
          limit_lines: { type: "integer" },
        },
        required: ["path", "offset_line", "limit_lines"],
        additionalProperties: false,
      },
      strict: true,
      permission_tier: PermissionTier.L0_READ,
      mutates_workspace: false,
    });
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const filePath = String(options.arguments["path"]);
    const offsetLine = Number(options.arguments["offset_line"] ?? 1);
    const limitLines = Number(options.arguments["limit_lines"] ?? 200);
    const content = await this.fs.readFile(filePath, { offsetLine, limitLines });
    return ToolResultEnvelope.success(
      { path: filePath, content },
      { idempotencyKey: options.idempotencyKey ?? null },
    );
  }
}

export class EditFileTool implements ToolProtocol {
  private readonly fs: LocalWorkspaceFS;
  public readonly spec: ToolSpec;

  public constructor(workspaceFs: LocalWorkspaceFS) {
    this.fs = workspaceFs;
    this.spec = new ToolSpec({
      name: "edit_file",
      description: "Perform exact/whitespace-normalized replacement in an already-read workspace file.",
      input_schema: {
        type: "object",
        properties: {
          path: { type: "string" },
          old_text: { type: "string" },
          new_text: { type: "string" },
        },
        required: ["path", "old_text", "new_text"],
        additionalProperties: false,
      },
      strict: true,
      permission_tier: PermissionTier.L1_REVERSIBLE_WRITE,
      mutates_workspace: true,
    });
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const res = await this.fs.editFile(
      String(options.arguments["path"]),
      String(options.arguments["old_text"]),
      String(options.arguments["new_text"]),
    );
    return ToolResultEnvelope.success(res, { idempotencyKey: options.idempotencyKey ?? null });
  }
}

interface ParsedDiffHunk {
  oldStart: number;
  oldCount: number;
  newStart: number;
  newCount: number;
  lines: string[];
}

function parseUnifiedDiffForSingleFile(diffText: string): {
  targetPath: string | null;
  hunks: ParsedDiffHunk[];
} {
  const lines = splitLines(diffText.replace(/\r\n/g, "\n"));
  let targetPath: string | null = null;
  const hunks: ParsedDiffHunk[] = [];
  let cur: ParsedDiffHunk | null = null;

  for (const line of lines) {
    if (line.startsWith("+++ ")) {
      const rawPath = line.slice(4).trim().split("\t")[0] ?? "";
      targetPath = rawPath.replace(/^[ab]\//, "");
      continue;
    }
    if (line.startsWith("--- ")) continue;
    const hMatch = /^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@/.exec(line);
    if (hMatch) {
      cur = {
        oldStart: Number.parseInt(hMatch[1]!, 10),
        oldCount: hMatch[2] !== undefined ? Number.parseInt(hMatch[2], 10) : 1,
        newStart: Number.parseInt(hMatch[3]!, 10),
        newCount: hMatch[4] !== undefined ? Number.parseInt(hMatch[4], 10) : 1,
        lines: [],
      };
      hunks.push(cur);
      continue;
    }
    if (cur && (line.startsWith(" ") || line.startsWith("+") || line.startsWith("-"))) {
      cur.lines.push(line);
    }
  }
  return { targetPath, hunks };
}

function applyHunksToLines(origLines: readonly string[], hunks: readonly ParsedDiffHunk[]): string[] {
  const result: string[] = [];
  let srcIdx = 0;

  for (const hunk of hunks) {
    const startZero = Math.max(0, hunk.oldStart - 1);
    if (startZero < srcIdx) {
      throw new TerminalBusinessError("Overlapping or out-of-order unified diff hunks.", {
        errorCode: "PATCH_HUNK_OVERLAP",
        hint: "Provide sequential non-overlapping unified diff hunks.",
      });
    }
    while (srcIdx < startZero && srcIdx < origLines.length) {
      result.push(origLines[srcIdx]!);
      srcIdx += 1;
    }
    for (const hl of hunk.lines) {
      const tag = hl[0];
      const text = hl.slice(1);
      if (tag === " ") {
        const actual = origLines[srcIdx];
        if (actual !== text) {
          throw new TerminalBusinessError(
            `Patch context mismatch at line ${srcIdx + 1}: expected '${text}', found '${actual ?? "<EOF>"}'.`,
            {
              errorCode: "PATCH_CONTEXT_MISMATCH",
              hint: "Re-read the file and regenerate the unified diff against current contents.",
            },
          );
        }
        result.push(actual);
        srcIdx += 1;
      } else if (tag === "-") {
        const actual = origLines[srcIdx];
        if (actual !== text) {
          throw new TerminalBusinessError(
            `Patch deletion mismatch at line ${srcIdx + 1}: expected '${text}', found '${actual ?? "<EOF>"}'.`,
            {
              errorCode: "PATCH_DELETE_MISMATCH",
              hint: "Re-read the file and verify removed lines match verbatim.",
            },
          );
        }
        srcIdx += 1;
      } else if (tag === "+") {
        result.push(text);
      }
    }
  }
  while (srcIdx < origLines.length) {
    result.push(origLines[srcIdx]!);
    srcIdx += 1;
  }
  return result;
}

export class ApplyPatchTool implements ToolProtocol {
  private readonly fs: LocalWorkspaceFS;
  public readonly spec: ToolSpec;

  public constructor(workspaceFs: LocalWorkspaceFS) {
    this.fs = workspaceFs;
    this.spec = new ToolSpec({
      name: "apply_patch",
      description: "Apply a Unified Diff patch to a workspace file (GPT/Codex edit path).",
      input_schema: {
        type: "object",
        properties: {
          path: { type: "string" },
          unified_diff: { type: "string" },
        },
        required: ["path", "unified_diff"],
        additionalProperties: false,
      },
      strict: true,
      permission_tier: PermissionTier.L1_REVERSIBLE_WRITE,
      mutates_workspace: true,
    });
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const diffText = String(options.arguments["unified_diff"] ?? "");
    const { targetPath, hunks } = parseUnifiedDiffForSingleFile(diffText);
    const filePath = String(options.arguments["path"] || targetPath || "").trim();
    if (!filePath) {
      return ToolResultEnvelope.failure({
        errorCode: "PATCH_MISSING_PATH",
        hint: "Provide target file path in arguments.path or +++ header.",
      });
    }
    if (hunks.length === 0) {
      return ToolResultEnvelope.failure({
        errorCode: "PATCH_NO_HUNKS",
        hint: "Provide valid unified diff hunks starting with @@ -a,b +c,d @@.",
      });
    }

    // Read raw lines from numbered readFile output while verifying Read-before-Write watermark
    const existingNumbered = await this.fs.readFile(filePath, { offsetLine: 1, limitLines: 100_000 });
    const rawLines = splitLines(existingNumbered).slice(1).map((ln) => {
      const colonIdx = ln.indexOf(": ");
      return colonIdx >= 0 ? ln.slice(colonIdx + 2) : ln;
    });
    const patchedLines = applyHunksToLines(rawLines, hunks);
    const newContent = `${patchedLines.join("\n")}\n`;
    const written = await this.fs.writeFile(filePath, newContent);
    return ToolResultEnvelope.success(
      { ...written, hunks_applied: hunks.length },
      { idempotencyKey: options.idempotencyKey ?? null },
    );
  }
}

export class GlobTool implements ToolProtocol {
  private readonly fs: LocalWorkspaceFS;
  public readonly spec: ToolSpec;

  public constructor(workspaceFs: LocalWorkspaceFS) {
    this.fs = workspaceFs;
    this.spec = new ToolSpec({
      name: "glob_files",
      description: "Find workspace files matching a glob pattern.",
      input_schema: {
        type: "object",
        properties: { pattern: { type: "string" } },
        required: ["pattern"],
        additionalProperties: false,
      },
      strict: true,
      permission_tier: PermissionTier.L0_READ,
      mutates_workspace: false,
    });
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const matches = await this.fs.glob(String(options.arguments["pattern"]));
    return ToolResultEnvelope.success(
      { matches, count: matches.length },
      { idempotencyKey: options.idempotencyKey ?? null },
    );
  }
}

export class GrepTool implements ToolProtocol {
  private readonly fs: LocalWorkspaceFS;
  public readonly spec: ToolSpec;

  public constructor(workspaceFs: LocalWorkspaceFS) {
    this.fs = workspaceFs;
    this.spec = new ToolSpec({
      name: "grep_search",
      description: "ReDoS-safe regular expression search across workspace files.",
      input_schema: {
        type: "object",
        properties: {
          pattern: { type: "string" },
          path: { type: "string" },
          max_hits: { type: "integer" },
        },
        required: ["pattern", "path", "max_hits"],
        additionalProperties: false,
      },
      strict: true,
      permission_tier: PermissionTier.L0_READ,
      mutates_workspace: false,
    });
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const hits = await this.fs.grep(String(options.arguments["pattern"]), {
      path: String(options.arguments["path"] || "."),
      maxHits: Number(options.arguments["max_hits"] ?? 50),
    });
    return ToolResultEnvelope.success(
      { hits, count: hits.length },
      { idempotencyKey: options.idempotencyKey ?? null },
    );
  }
}

export class ShellExecTool implements ToolProtocol {
  private readonly sandbox: SandboxRuntimeProtocol;
  public readonly spec: ToolSpec;

  public constructor(sandbox: SandboxRuntimeProtocol) {
    this.sandbox = sandbox;
    this.spec = new ToolSpec({
      name: "shell_exec",
      description: "Execute a governed shell command inside the configured sandbox backend.",
      input_schema: {
        type: "object",
        properties: {
          command: { type: "string" },
          timeout_seconds: { type: "number" },
        },
        required: ["command", "timeout_seconds"],
        additionalProperties: false,
      },
      strict: true,
      permission_tier: PermissionTier.L2_HIGH_RISK_WRITE,
      mutates_workspace: true,
    });
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const command = String(options.arguments["command"]);
    const timeoutSeconds = Number(options.arguments["timeout_seconds"] ?? 15);
    const out = await this.sandbox.execShell(["/bin/sh", "-c", command], { timeoutSeconds });
    const exitCode = Number(out["exit_code"] ?? 1);
    if (exitCode !== 0) {
      return ToolResultEnvelope.failure({
        errorCode: "SHELL_NONZERO_EXIT",
        hint: `Command exited with code ${exitCode}: ${String(out["stderr"] ?? "").slice(0, 300)}`,
        data: out,
        idempotencyKey: options.idempotencyKey ?? null,
      });
    }
    return ToolResultEnvelope.success(out, { idempotencyKey: options.idempotencyKey ?? null });
  }
}

export interface TodoItem {
  readonly id: string;
  readonly content: string;
  readonly status: "pending" | "in_progress" | "completed";
}

export class TodoWriteTool implements ToolProtocol {
  public items: TodoItem[] = [];
  public readonly spec: ToolSpec;

  public constructor() {
    this.spec = new ToolSpec({
      name: "todo_write",
      description: "Update the structured in-session engineering todo list.",
      input_schema: {
        type: "object",
        properties: {
          todos: {
            type: "array",
            items: {
              type: "object",
              properties: {
                id: { type: "string" },
                content: { type: "string" },
                status: { type: "string", enum: ["pending", "in_progress", "completed"] },
              },
              required: ["id", "content", "status"],
              additionalProperties: false,
            },
          },
        },
        required: ["todos"],
        additionalProperties: false,
      },
      strict: true,
      permission_tier: PermissionTier.L0_READ,
      mutates_workspace: false,
    });
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const raw = Array.isArray(options.arguments["todos"]) ? options.arguments["todos"] : [];
    this.items = raw.map((it) => {
      const obj = it as Record<string, unknown>;
      const statusRaw = String(obj["status"] ?? "pending");
      const status: TodoItem["status"] =
        statusRaw === "in_progress" || statusRaw === "completed" ? statusRaw : "pending";
      return {
        id: String(obj["id"] ?? ""),
        content: String(obj["content"] ?? ""),
        status,
      };
    });
    return ToolResultEnvelope.success(
      { todos: this.items, count: this.items.length },
      { idempotencyKey: options.idempotencyKey ?? null },
    );
  }
}

/**
 * Build the canonical ACI tool bundle while enforcing ModelAwareEditRouter mutual exclusion:
 * GPT/Codex/o-series models receive `apply_patch`; Claude/Gemini/other models receive `edit_file`.
 */
export function buildBuiltinAciTools(options: {
  fs: LocalWorkspaceFS;
  modelName: string;
  sandbox?: SandboxRuntimeProtocol | null;
  includeShell?: boolean;
}): ToolProtocol[] {
  const editChoice = ModelAwareEditRouter.selectEditTool(options.modelName);
  const tools: ToolProtocol[] = [
    new ReadFileTool(options.fs),
    editChoice === "apply_patch" ? new ApplyPatchTool(options.fs) : new EditFileTool(options.fs),
    new GlobTool(options.fs),
    new GrepTool(options.fs),
    new TodoWriteTool(),
  ];
  if (options.includeShell && options.sandbox) {
    tools.push(new ShellExecTool(options.sandbox));
  }
  ModelAwareEditRouter.assertMutuallyExclusive(new Set(tools.map((t) => t.spec.name)));
  return tools;
}
