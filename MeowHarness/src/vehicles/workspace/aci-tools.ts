/**
 * Vehicle 1A: Built-in ACI Tools (ReadFile, Ls, Glob, Grep, WriteFile, EditFile, ApplyPatch, ShellExec,
 * ReadSpilledOutput, CropImage, ToolSearch, TodoWrite) with ModelAwareEditRouter Mutual Exclusion.
 */

import {
  CacheSafeToolCatalog,
  TodoChecklistManager,
  TodoValidationError,
  VisionCropValidationError,
  computeServerResizedSize,
  decodeCursor,
  encodeCursor,
  mapCropToOriginal,
  splitLines,
  validateAbsolutePixelBox,
} from "@meowai/core";

import { AsyncDaemonInbox, ToolOffloadManager } from "../../core/daemon.js";
import { TerminalBusinessError, ToolResultEnvelope } from "../../domain/errors.js";
import { PermissionTier, type Principal } from "../../domain/models.js";
import {
  type SandboxRuntimeProtocol,
  type ToolProtocol,
  ToolSpec,
} from "../../domain/protocols.js";
import { type LocalWorkspaceFS, ModelAwareEditRouter } from "./fs-and-repomap.js";

function resolveResponseFormat(args: Record<string, unknown>): "concise" | "detailed" {
  return String(args["response_format"] ?? "concise").trim().toLowerCase() === "detailed"
    ? "detailed"
    : "concise";
}

export class ReadFileTool implements ToolProtocol {
  private readonly fs: LocalWorkspaceFS;
  public readonly spec: ToolSpec;

  public constructor(workspaceFs: LocalWorkspaceFS) {
    this.fs = workspaceFs;
    this.spec = new ToolSpec({
      name: "read_file",
      description:
        "Read line-numbered lines from a workspace file (records Read-before-Write mtime+size and supports cursor pagination).",
      input_schema: {
        type: "object",
        properties: {
          path: { type: "string" },
          offset_line: { type: "integer", minimum: 1 },
          limit_lines: { type: "integer", minimum: 1, maximum: 500 },
          cursor: { type: "string" },
          response_format: { type: "string", enum: ["concise", "detailed"] },
        },
        required: ["path"],
        additionalProperties: false,
      },
      strict: false,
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
    const fmt = resolveResponseFormat(options.arguments);
    const limitLines = Number(options.arguments["limit_lines"] ?? 200);
    let offsetLine = Number(options.arguments["offset_line"] ?? 1);
    if (options.arguments["cursor"] != null) {
      try {
        offsetLine = decodeCursor(String(options.arguments["cursor"])) + 1;
      } catch (err) {
        return ToolResultEnvelope.failure({
          errorCode: "INVALID_CURSOR",
          hint: `${(err as Error).message}. Omit cursor to start from line 1.`,
          idempotencyKey: options.idempotencyKey ?? null,
        });
      }
    }
    const content = await this.fs.readFile(filePath, { offsetLine, limitLines });
    let hasMore = false;
    let nextCursor: string | null = null;
    let totalLines = 0;
    const firstLine = splitLines(content)[0] ?? "";
    const m = /lines \d+-(\d+) of (\d+)/.exec(firstLine);
    if (m) {
      const endLn = Number.parseInt(m[1]!, 10);
      totalLines = Number.parseInt(m[2]!, 10);
      if (endLn < totalLines) {
        hasMore = true;
        nextCursor = encodeCursor(endLn);
      }
    }
    const data: Record<string, unknown> = { path: filePath, content };
    if (fmt === "detailed") {
      data["offset_line"] = offsetLine;
      data["limit_lines"] = limitLines;
      data["total_lines"] = totalLines;
    }
    return ToolResultEnvelope.success(data, {
      hasMore,
      nextCursor,
      idempotencyKey: options.idempotencyKey ?? null,
      responseFormat: fmt,
    });
  }
}

export class LsTool implements ToolProtocol {
  private readonly fs: LocalWorkspaceFS;
  public readonly spec: ToolSpec;

  public constructor(workspaceFs: LocalWorkspaceFS) {
    this.fs = workspaceFs;
    this.spec = new ToolSpec({
      name: "ls_dir",
      description:
        "List workspace directory entries (capped at 200 per page with symlink containment and cursor pagination).",
      input_schema: {
        type: "object",
        properties: {
          path: { type: "string" },
          cursor: { type: "string" },
          limit: { type: "integer", minimum: 1, maximum: 200 },
          response_format: { type: "string", enum: ["concise", "detailed"] },
        },
        required: [],
        additionalProperties: false,
      },
      strict: false,
      permission_tier: PermissionTier.L0_READ,
      mutates_workspace: false,
    });
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const fmt = resolveResponseFormat(options.arguments);
    try {
      const page = await this.fs.lsPaginated(String(options.arguments["path"] ?? "."), {
        cursor: options.arguments["cursor"] != null ? String(options.arguments["cursor"]) : null,
        limit: Number(options.arguments["limit"] ?? 200),
      });
      const data: Record<string, unknown> = { entries: page.items };
      if (fmt === "detailed") {
        data["total"] = page.total;
        data["returned"] = page.items.length;
      }
      return ToolResultEnvelope.success(data, {
        hasMore: page.has_more,
        nextCursor: page.next_cursor,
        idempotencyKey: options.idempotencyKey ?? null,
        responseFormat: fmt,
      });
    } catch (err) {
      return ToolResultEnvelope.failure({
        errorCode: "INVALID_CURSOR",
        hint: `${(err as Error).message}. Omit cursor to start from page 1.`,
        idempotencyKey: options.idempotencyKey ?? null,
      });
    }
  }
}

export class WriteFileTool implements ToolProtocol {
  private readonly fs: LocalWorkspaceFS;
  private readonly maxFullOverwriteLines: number;
  public readonly spec: ToolSpec;

  public constructor(workspaceFs: LocalWorkspaceFS, options: { maxFullOverwriteLines?: number } = {}) {
    this.fs = workspaceFs;
    this.maxFullOverwriteLines = options.maxFullOverwriteLines ?? 150;
    this.spec = new ToolSpec({
      name: "write_file",
      description:
        "Create a new workspace file or rewrite a short (<=150 lines) already-read file (supports dry_run=true).",
      input_schema: {
        type: "object",
        properties: {
          path: { type: "string" },
          content: { type: "string" },
          dry_run: { type: "boolean" },
          force_full_rewrite: { type: "boolean" },
        },
        required: ["path", "content"],
        additionalProperties: false,
      },
      strict: false,
      permission_tier: PermissionTier.L1_REVERSIBLE_WRITE,
      mutates_workspace: true,
      supports_dry_run: true,
    });
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const dryRun = Boolean(options.arguments["dry_run"] ?? false);
    try {
      const out = await this.fs.writeFile(
        String(options.arguments["path"]),
        String(options.arguments["content"]),
        {
          dryRun,
          maxFullOverwriteLines: this.maxFullOverwriteLines,
          forceFullRewrite: Boolean(options.arguments["force_full_rewrite"] ?? false),
        },
      );
      return ToolResultEnvelope.success(out, {
        idempotencyKey: options.idempotencyKey ?? null,
        dryRun,
      });
    } catch (err) {
      if (err instanceof TerminalBusinessError) {
        return ToolResultEnvelope.failure({
          errorCode: err.error_code,
          hint: err.hint,
          idempotencyKey: options.idempotencyKey ?? null,
        });
      }
      throw err;
    }
  }
}

export class EditFileTool implements ToolProtocol {
  private readonly fs: LocalWorkspaceFS;
  public readonly spec: ToolSpec;

  public constructor(workspaceFs: LocalWorkspaceFS) {
    this.fs = workspaceFs;
    this.spec = new ToolSpec({
      name: "edit_file",
      description:
        "Perform exact/whitespace-normalized replacement in an already-read workspace file (supports dry_run=true).",
      input_schema: {
        type: "object",
        properties: {
          path: { type: "string" },
          old_text: { type: "string" },
          new_text: { type: "string" },
          dry_run: { type: "boolean" },
        },
        required: ["path", "old_text", "new_text"],
        additionalProperties: false,
      },
      strict: false,
      permission_tier: PermissionTier.L1_REVERSIBLE_WRITE,
      mutates_workspace: true,
      supports_dry_run: true,
    });
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const dryRun = Boolean(options.arguments["dry_run"] ?? false);
    try {
      const res = await this.fs.editFile(
        String(options.arguments["path"]),
        String(options.arguments["old_text"]),
        String(options.arguments["new_text"]),
        { dryRun },
      );
      return ToolResultEnvelope.success(res, {
        idempotencyKey: options.idempotencyKey ?? null,
        dryRun,
      });
    } catch (err) {
      if (err instanceof TerminalBusinessError) {
        return ToolResultEnvelope.failure({
          errorCode: err.error_code,
          hint: err.hint,
          idempotencyKey: options.idempotencyKey ?? null,
        });
      }
      throw err;
    }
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
  let oldRem = 0;
  let newRem = 0;

  for (const line of lines) {
    const inHunk = cur !== null && (oldRem > 0 || newRem > 0);
    if (inHunk) {
      if (line.startsWith("\\ No newline at end of file")) {
        continue;
      }
      if (line.startsWith(" ")) {
        cur!.lines.push(line);
        oldRem = Math.max(0, oldRem - 1);
        newRem = Math.max(0, newRem - 1);
        continue;
      }
      if (line.startsWith("-")) {
        cur!.lines.push(line);
        oldRem = Math.max(0, oldRem - 1);
        continue;
      }
      if (line.startsWith("+")) {
        cur!.lines.push(line);
        newRem = Math.max(0, newRem - 1);
        continue;
      }
      if (line === "") {
        // Tolerate trailing empty context line in hand-crafted diffs
        cur!.lines.push(" ");
        oldRem = Math.max(0, oldRem - 1);
        newRem = Math.max(0, newRem - 1);
        continue;
      }
    }

    if (line.startsWith("diff --git ")) {
      if (hunks.length > 0 || targetPath !== null) {
        throw new TerminalBusinessError(
          "Multi-file unified diff is not supported by apply_patch.",
          {
            errorCode: "PATCH_MULTI_FILE_FORBIDDEN",
            hint: "Submit a single-file unified diff per apply_patch call.",
          },
        );
      }
      continue;
    }
    if (line.startsWith("+++ ")) {
      const rawPath = line.slice(4).trim().split("\t")[0] ?? "";
      const cleaned = rawPath.replace(/^[ab]\//, "");
      if (targetPath !== null && cleaned !== targetPath) {
        throw new TerminalBusinessError(
          "Multi-file unified diff is not supported by apply_patch.",
          {
            errorCode: "PATCH_MULTI_FILE_FORBIDDEN",
            hint: "Submit a single-file unified diff per apply_patch call.",
          },
        );
      }
      targetPath = cleaned;
      continue;
    }
    if (line.startsWith("--- ")) {
      if (hunks.length > 0) {
        throw new TerminalBusinessError(
          "Multi-file unified diff is not supported by apply_patch.",
          {
            errorCode: "PATCH_MULTI_FILE_FORBIDDEN",
            hint: "Submit a single-file unified diff per apply_patch call.",
          },
        );
      }
      continue;
    }
    const hMatch = /^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@/.exec(line);
    if (hMatch) {
      const oldCount = hMatch[2] !== undefined ? Number.parseInt(hMatch[2], 10) : 1;
      const newCount = hMatch[4] !== undefined ? Number.parseInt(hMatch[4], 10) : 1;
      cur = {
        oldStart: Number.parseInt(hMatch[1]!, 10),
        oldCount,
        newStart: Number.parseInt(hMatch[3]!, 10),
        newCount,
        lines: [],
      };
      oldRem = oldCount;
      newRem = newCount;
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
    const oldBlock = hunk.lines.filter((l) => l.startsWith(" ") || l.startsWith("-")).map((l) => l.slice(1));
    const newBlock = hunk.lines.filter((l) => l.startsWith(" ") || l.startsWith("+")).map((l) => l.slice(1));
    let startZero = Math.max(0, hunk.oldStart - 1);
    const directMatch =
      startZero >= srcIdx &&
      startZero + oldBlock.length <= origLines.length &&
      oldBlock.every((ln, idx) => origLines[startZero + idx] === ln);

    if (!directMatch) {
      // Tolerant search by stripped context when line numbers shifted
      const normTarget = oldBlock.map((x) => x.replace(/\s+$/, ""));
      const found: number[] = [];
      for (let i = srcIdx; i <= origLines.length - oldBlock.length; i += 1) {
        if (normTarget.every((nt, j) => (origLines[i + j] ?? "").replace(/\s+$/, "") === nt)) {
          found.push(i);
        }
      }
      if (found.length !== 1) {
        throw new TerminalBusinessError(
          `Patch hunk at line ${hunk.oldStart} did not match verbatim or via tolerant context.`,
          {
            errorCode: "PATCH_CONTEXT_MISMATCH",
            hint: "Re-read the file and regenerate the unified diff against current contents.",
          },
        );
      }
      startZero = found[0]!;
    }
    while (srcIdx < startZero && srcIdx < origLines.length) {
      result.push(origLines[srcIdx]!);
      srcIdx += 1;
    }
    result.push(...newBlock);
    srcIdx += oldBlock.length;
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
      description: "Apply a Unified Diff patch to a workspace file (GPT/Codex edit path, supports dry_run=true).",
      input_schema: {
        type: "object",
        properties: {
          path: { type: "string" },
          unified_diff: { type: "string" },
          dry_run: { type: "boolean" },
        },
        required: ["path", "unified_diff"],
        additionalProperties: false,
      },
      strict: false,
      permission_tier: PermissionTier.L1_REVERSIBLE_WRITE,
      mutates_workspace: true,
      supports_dry_run: true,
    });
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const diffText = String(options.arguments["unified_diff"] ?? "");
    const dryRun = Boolean(options.arguments["dry_run"] ?? false);
    try {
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

      const written = await this.fs.applyPatch(
        filePath,
        (origLines) => applyHunksToLines(origLines, hunks),
        { dryRun },
      );
      return ToolResultEnvelope.success(
        { ...written, hunks_applied: hunks.length },
        { idempotencyKey: options.idempotencyKey ?? null, dryRun },
      );
    } catch (err) {
      if (err instanceof TerminalBusinessError) {
        return ToolResultEnvelope.failure({
          errorCode: err.error_code,
          hint: err.hint,
          retryable: false,
          idempotencyKey: options.idempotencyKey ?? null,
        });
      }
      throw err;
    }
  }
}

export class GlobTool implements ToolProtocol {
  private readonly fs: LocalWorkspaceFS;
  public readonly spec: ToolSpec;

  public constructor(workspaceFs: LocalWorkspaceFS) {
    this.fs = workspaceFs;
    this.spec = new ToolSpec({
      name: "glob_files",
      description:
        "Find workspace files matching a glob pattern (capped at 200 per page with symlink containment and cursor pagination).",
      input_schema: {
        type: "object",
        properties: {
          pattern: { type: "string" },
          cursor: { type: "string" },
          limit: { type: "integer", minimum: 1, maximum: 200 },
          response_format: { type: "string", enum: ["concise", "detailed"] },
        },
        required: ["pattern"],
        additionalProperties: false,
      },
      strict: false,
      permission_tier: PermissionTier.L0_READ,
      mutates_workspace: false,
    });
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const fmt = resolveResponseFormat(options.arguments);
    try {
      const page = await this.fs.globPaginated(String(options.arguments["pattern"]), {
        cursor: options.arguments["cursor"] != null ? String(options.arguments["cursor"]) : null,
        limit: Number(options.arguments["limit"] ?? 200),
      });
      const data: Record<string, unknown> = { matches: page.items, count: page.items.length };
      if (fmt === "detailed") data["total"] = page.total;
      return ToolResultEnvelope.success(data, {
        hasMore: page.has_more,
        nextCursor: page.next_cursor,
        idempotencyKey: options.idempotencyKey ?? null,
        responseFormat: fmt,
      });
    } catch (err) {
      return ToolResultEnvelope.failure({
        errorCode: "INVALID_CURSOR",
        hint: `${(err as Error).message}. Omit cursor to start from page 1.`,
        idempotencyKey: options.idempotencyKey ?? null,
      });
    }
  }
}

export class GrepTool implements ToolProtocol {
  private readonly fs: LocalWorkspaceFS;
  public readonly spec: ToolSpec;

  public constructor(workspaceFs: LocalWorkspaceFS) {
    this.fs = workspaceFs;
    this.spec = new ToolSpec({
      name: "grep_search",
      description: "ReDoS-safe regular expression search across workspace files with cursor pagination.",
      input_schema: {
        type: "object",
        properties: {
          pattern: { type: "string" },
          path: { type: "string" },
          max_hits: { type: "integer", minimum: 1, maximum: 100 },
          cursor: { type: "string" },
          response_format: { type: "string", enum: ["concise", "detailed"] },
        },
        required: ["pattern"],
        additionalProperties: false,
      },
      strict: false,
      permission_tier: PermissionTier.L0_READ,
      mutates_workspace: false,
    });
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const fmt = resolveResponseFormat(options.arguments);
    let offset = 0;
    if (options.arguments["cursor"] != null) {
      try {
        offset = decodeCursor(String(options.arguments["cursor"]));
      } catch (err) {
        return ToolResultEnvelope.failure({
          errorCode: "INVALID_CURSOR",
          hint: `${(err as Error).message}. Omit cursor to start from hit 0.`,
          idempotencyKey: options.idempotencyKey ?? null,
        });
      }
    }
    const limit = Math.max(1, Math.min(100, Number(options.arguments["max_hits"] ?? 50)));
    const allHits = await this.fs.grep(String(options.arguments["pattern"]), {
      path: String(options.arguments["path"] || "."),
      maxHits: offset + limit + 1,
    });
    const pageHits = allHits.slice(offset, offset + limit);
    const hasMore = allHits.length > offset + limit;
    const formatted =
      fmt === "concise"
        ? pageHits.map((h) => `${String(h["path"])}:${String(h["line"])}: ${String(h["snippet"] ?? "").slice(0, 120)}`)
        : pageHits;
    return ToolResultEnvelope.success(
      { hits: formatted, count: pageHits.length },
      {
        hasMore,
        nextCursor: hasMore ? encodeCursor(offset + limit) : null,
        idempotencyKey: options.idempotencyKey ?? null,
        responseFormat: fmt,
      },
    );
  }
}

export class ShellExecTool implements ToolProtocol {
  private readonly sandbox: SandboxRuntimeProtocol;
  public readonly offload_manager: ToolOffloadManager;
  private bgSeq = 0;
  public readonly spec: ToolSpec;

  public constructor(
    sandbox: SandboxRuntimeProtocol,
    options: { offloadManager?: ToolOffloadManager | null } = {},
  ) {
    this.sandbox = sandbox;
    this.offload_manager = options.offloadManager ?? new ToolOffloadManager({ inbox: new AsyncDaemonInbox() });
    this.spec = new ToolSpec({
      name: "shell_exec",
      description:
        "Execute a governed shell command inside the configured sandbox backend (pass run_in_background=true for long jobs).",
      input_schema: {
        type: "object",
        properties: {
          command: { type: "string" },
          timeout_seconds: { type: "number" },
          run_in_background: { type: "boolean" },
        },
        required: ["command"],
        additionalProperties: false,
      },
      strict: false,
      permission_tier: PermissionTier.L2_HIGH_RISK_WRITE,
      mutates_workspace: true,
      is_egress: true,
      allow_in_ptc: false,
    });
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const command = String(options.arguments["command"]);
    const timeoutSeconds = Number(options.arguments["timeout_seconds"] ?? 15);
    if (options.arguments["run_in_background"] === true) {
      this.bgSeq += 1;
      const taskId = `bg_shell_${this.bgSeq}`;
      const bg = this.offload_manager.launchBackground({
        taskId,
        toolName: "shell_exec",
        coroFn: () => this.sandbox.execShell(["/bin/sh", "-c", command], { timeoutSeconds }),
      });
      return ToolResultEnvelope.success(bg, { idempotencyKey: options.idempotencyKey ?? null });
    }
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

export class ReadSpilledOutputTool implements ToolProtocol {
  private readonly spillStore: { readRange(digest: string, options?: { startLine?: number; limitLines?: number }): string };
  public readonly spec: ToolSpec;

  public constructor(spillStore: { readRange(digest: string, options?: { startLine?: number; limitLines?: number }): string }) {
    this.spillStore = spillStore;
    this.spec = new ToolSpec({
      name: "read_spilled_output",
      description: "Read paginated line ranges from a persisted <persisted-output> artifact by sha256.",
      input_schema: {
        type: "object",
        properties: {
          sha256: { type: "string", minLength: 8 },
          start_line: { type: "integer", minimum: 1 },
          limit_lines: { type: "integer", minimum: 1, maximum: 500 },
        },
        required: ["sha256"],
        additionalProperties: false,
      },
      strict: false,
      permission_tier: PermissionTier.L0_READ,
      mutates_workspace: false,
    });
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const digest = String(options.arguments["sha256"]);
    const startLine = Number(options.arguments["start_line"] ?? 1);
    const limitLines = Number(options.arguments["limit_lines"] ?? 100);
    try {
      const content = this.spillStore.readRange(digest, { startLine, limitLines });
      const returnedLines = splitLines(content).length;
      const hasMore = returnedLines >= limitLines;
      return ToolResultEnvelope.success(
        { sha256: digest, start_line: startLine, content },
        {
          hasMore,
          nextCursor: hasMore ? encodeCursor(startLine - 1 + returnedLines) : null,
          idempotencyKey: options.idempotencyKey ?? null,
        },
      );
    } catch (err) {
      return ToolResultEnvelope.failure({
        errorCode: "SPILL_NOT_FOUND",
        hint: `Spilled artifact '${digest}' unavailable: ${(err as Error).message}.`,
        idempotencyKey: options.idempotencyKey ?? null,
      });
    }
  }
}

export class CropImageTool implements ToolProtocol {
  private readonly maxEdge: number;
  private readonly maxTokens: number;
  private readonly patchSize: number;
  public readonly spec: ToolSpec;

  public constructor(options: { maxEdge?: number; maxTokens?: number; patchSize?: number } = {}) {
    this.maxEdge = options.maxEdge ?? 1568;
    this.maxTokens = options.maxTokens ?? 1568;
    this.patchSize = options.patchSize ?? 28;
    this.spec = new ToolSpec({
      name: "crop_image",
      description:
        "Validate and map absolute integer pixel crop coordinates (NEVER 0-1 normalized floats) with server-aligned binary pre-resize.",
      input_schema: {
        type: "object",
        properties: {
          image_path: { type: "string" },
          original_width: { type: "integer", minimum: 1 },
          original_height: { type: "integer", minimum: 1 },
          x1: { type: "integer", minimum: 0 },
          y1: { type: "integer", minimum: 0 },
          x2: { type: "integer", minimum: 1 },
          y2: { type: "integer", minimum: 1 },
        },
        required: ["original_width", "original_height", "x1", "y1", "x2", "y2"],
        additionalProperties: false,
      },
      strict: false,
      permission_tier: PermissionTier.L0_READ,
      mutates_workspace: false,
    });
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    try {
      const ow = Number(options.arguments["original_width"]);
      const oh = Number(options.arguments["original_height"]);
      const resized = computeServerResizedSize(ow, oh, {
        maxEdge: this.maxEdge,
        maxTokens: this.maxTokens,
        patchSize: this.patchSize,
      });
      const boxResized = validateAbsolutePixelBox({
        imageWidth: resized[0],
        imageHeight: resized[1],
        x1: options.arguments["x1"],
        y1: options.arguments["y1"],
        x2: options.arguments["x2"],
        y2: options.arguments["y2"],
      });
      const boxOriginal = mapCropToOriginal({
        cropBoxAbs: boxResized,
        resizedDims: resized,
        originalDims: [ow, oh],
        requireIntegerPixels: true,
      });
      return ToolResultEnvelope.success(
        {
          image_path: String(options.arguments["image_path"] ?? ""),
          original_dims: [ow, oh],
          resized_dims: [...resized],
          resized_crop_box: [...boxResized],
          original_crop_box: [...boxOriginal],
        },
        { idempotencyKey: options.idempotencyKey ?? null },
      );
    } catch (err) {
      if (err instanceof VisionCropValidationError) {
        return ToolResultEnvelope.failure({
          errorCode: err.errorCode,
          hint: err.hint,
          idempotencyKey: options.idempotencyKey ?? null,
        });
      }
      return ToolResultEnvelope.failure({
        errorCode: "INVALID_CROP_COORDS",
        hint: `${(err as Error).message}. Pass integer absolute pixel coordinates.`,
        idempotencyKey: options.idempotencyKey ?? null,
      });
    }
  }
}

export class ToolSearchTool implements ToolProtocol {
  private readonly catalog: CacheSafeToolCatalog;
  public readonly spec: ToolSpec;

  public constructor(catalog: CacheSafeToolCatalog) {
    this.catalog = catalog;
    const meta = CacheSafeToolCatalog.toolSearchSpec();
    this.spec = new ToolSpec({
      name: meta.name,
      description: meta.description,
      input_schema: { ...meta.input_schema },
      strict: meta.strict,
      permission_tier: PermissionTier.L0_READ,
      mutates_workspace: false,
      defer_loading: false,
      allow_in_ptc: false,
    });
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const fmt = resolveResponseFormat(options.arguments);
    const res = this.catalog.searchDeferredTools(String(options.arguments["query"] ?? ""), {
      limit: Number(options.arguments["limit"] ?? 8),
      includeEager: Boolean(options.arguments["include_eager"] ?? false),
      responseFormat: fmt,
    });
    if (!res.ok) {
      return ToolResultEnvelope.failure({
        errorCode: res.error_code ?? "TOOL_SEARCH_ERROR",
        hint: res.hint ?? "Provide a non-empty keyword query.",
        idempotencyKey: options.idempotencyKey ?? null,
      });
    }
    return ToolResultEnvelope.success(res.data, {
      hasMore: res.has_more,
      idempotencyKey: options.idempotencyKey ?? null,
      responseFormat: fmt,
      toolReferences: res.tool_references,
    });
  }
}

export interface TodoItem {
  readonly id: string;
  readonly content: string;
  readonly status: "pending" | "in_progress" | "completed";
}

export class TodoWriteTool implements ToolProtocol {
  public readonly manager: TodoChecklistManager;
  public readonly spec: ToolSpec;

  public constructor(
    options: {
      persistPath?: string | null;
      maxItems?: number;
      staleTurnThreshold?: number;
    } = {},
  ) {
    this.manager = new TodoChecklistManager({
      maxItems: options.maxItems ?? 20,
      staleTurnThreshold: options.staleTurnThreshold ?? 3,
      persistPath: options.persistPath ?? null,
    });
    this.spec = new ToolSpec({
      name: "todo_write",
      description:
        "Replace the in-session todo checklist (<=20 items, strictly 1 in_progress; serialized & optionally persisted).",
      input_schema: {
        type: "object",
        properties: {
          todos: {
            type: "array",
            maxItems: 20,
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
      parallel_safe: false,
    });
  }

  public get items(): TodoItem[] {
    return [...this.manager.items];
  }

  public forkForRun(): TodoWriteTool {
    const forked = new TodoWriteTool();
    if (this.manager.items.length > 0) {
      forked.items = this.manager.items.map((it) => ({ ...it }));
    }
    return forked;
  }

  public set items(next: TodoItem[]) {
    this.manager.items = [...next];
  }

  public recordToolTurn(options: { updatedTodo: boolean }): number {
    return this.manager.recordToolTurn(options);
  }

  public consumeStaleReminder(options?: { remindWhenEmpty?: boolean }): string | null {
    return this.manager.consumeStaleReminder(options);
  }

  public renderRecap(): string {
    return this.manager.renderRecap();
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const raw = options.arguments["todos"] ?? options.arguments["items"];
    if (!Array.isArray(raw)) {
      return ToolResultEnvelope.failure({
        errorCode: "TODO_INVALID_ARGUMENT",
        hint: "Provide an array under 'todos' containing {id, content, status} items.",
        idempotencyKey: options.idempotencyKey ?? null,
      });
    }
    try {
      const items = this.manager.replaceAll(raw);
      return ToolResultEnvelope.success(
        { todos: items, items, count: items.length, recap: this.renderRecap() },
        { idempotencyKey: options.idempotencyKey ?? null },
      );
    } catch (err) {
      if (err instanceof TodoValidationError) {
        return ToolResultEnvelope.failure({
          errorCode: err.error_code,
          hint: err.hint,
          idempotencyKey: options.idempotencyKey ?? null,
        });
      }
      throw err;
    }
  }
}

export function buildBuiltinAciTools(options: {
  fs: LocalWorkspaceFS;
  modelName: string;
  sandbox?: SandboxRuntimeProtocol | null;
  includeShell?: boolean;
  includeLs?: boolean;
  includeWriteFile?: boolean;
  includeVisionCrop?: boolean;
  spillStore?: { readRange(digest: string, options?: { startLine?: number; limitLines?: number }): string } | null;
  toolCatalog?: CacheSafeToolCatalog | null;
  todoPersistPath?: string | null;
}): ToolProtocol[] {
  const editChoice = ModelAwareEditRouter.selectEditTool(options.modelName);
  const tools: ToolProtocol[] = [
    new ReadFileTool(options.fs),
    editChoice === "apply_patch" ? new ApplyPatchTool(options.fs) : new EditFileTool(options.fs),
    new GlobTool(options.fs),
    new GrepTool(options.fs),
    new TodoWriteTool({ persistPath: options.todoPersistPath ?? null }),
  ];
  if (options.includeLs ?? true) tools.push(new LsTool(options.fs));
  if (options.includeWriteFile ?? true) tools.push(new WriteFileTool(options.fs));
  if (options.spillStore) tools.push(new ReadSpilledOutputTool(options.spillStore));
  if (options.includeVisionCrop) tools.push(new CropImageTool());
  if (options.toolCatalog) tools.push(new ToolSearchTool(options.toolCatalog));
  if (options.includeShell && options.sandbox) {
    tools.push(new ShellExecTool(options.sandbox));
  }
  ModelAwareEditRouter.assertMutuallyExclusive(new Set(tools.map((t) => t.spec.name)));
  return tools;
}
