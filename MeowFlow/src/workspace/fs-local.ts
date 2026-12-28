/**
 * Bottom-layer controlled WorkspaceFilesystem (O_NOFOLLOW, Read-before-Write, Edit Router & Checkpoints).
 */

import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";

import {
  type CheckpointMetadata,
  buildRewindBoundaryNotice,
  decodeCursor,
  encodeCursor,
  splitLines,
} from "@meowai/core";

import { PolicyDeniedError, TerminalBusinessError, ToolResultEnvelope } from "../domain/errors.js";
import { type Message, createMessage, createToolResult } from "../domain/models.js";
import { sha256Hex } from "../domain/ports.js";
import type { WorkspaceFilesystemProtocol } from "../domain/protocols.js";
import {
  assertPathContained,
  isProtectedPath,
} from "../harness/capabilities/policy-and-authz.js";

const execFileAsync = promisify(execFile);
const SAFE_CHECKPOINT_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const BINARY_SNIFF_BYTES = 8192;

const GIT_PROTECTED_PATHSPECS: readonly string[] = [
  ":(exclude,icase).env",
  ":(exclude,icase).env.*",
  ":(exclude,icase)**/.env",
  ":(exclude,icase)**/.env.*",
  ":(exclude,icase)*.pem",
  ":(exclude,icase)**/*.pem",
  ":(exclude,icase)*.key",
  ":(exclude,icase)**/*.key",
  ":(exclude,icase)id_rsa*",
  ":(exclude,icase)**/id_rsa*",
  ":(exclude,icase)id_ed25519*",
  ":(exclude,icase)**/id_ed25519*",
  ":(exclude,icase)secrets.json",
  ":(exclude,icase)**/secrets.json",
  ":(exclude,icase)credentials.json",
  ":(exclude,icase)**/credentials.json",
];

async function writeAtomicNoFollowAsync(
  target: string,
  content: Buffer | string,
): Promise<void> {
  const parentDir = path.dirname(target);
  await fsp.mkdir(parentDir, { recursive: true });
  try {
    if ((await fsp.lstat(target)).isSymbolicLink()) {
      throw new PolicyDeniedError(`Refusing to overwrite symlink target '${target}'.`, {
        ruleId: "WORKSPACE_SYMLINK_DENY",
      });
    }
  } catch (err) {
    if (err instanceof PolicyDeniedError) throw err;
    // Target does not exist yet
  }
  const suffix = crypto.randomBytes(8).toString("hex");
  const tmp = path.join(parentDir, `.${path.basename(target)}.tmp.${process.pid}.${suffix}`);
  const flags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    (fs.constants.O_NOFOLLOW ?? 0);
  const fh = await fsp.open(tmp, flags, 0o600);
  try {
    if (typeof content === "string") {
      await fh.writeFile(content, "utf8");
    } else {
      await fh.writeFile(content);
    }
  } catch (err) {
    await fh.close().catch(() => {});
    await fsp.unlink(tmp).catch(() => {});
    throw err;
  }
  await fh.close();
  try {
    await fsp.rename(tmp, target);
  } catch (err) {
    await fsp.unlink(tmp).catch(() => {});
    throw err;
  }
}

function isBinaryBuffer(buf: Buffer): boolean {
  const limit = Math.min(buf.length, BINARY_SNIFF_BYTES);
  for (let i = 0; i < limit; i += 1) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function compileSafeGrepRegex(pattern: string): RegExp {
  if (pattern.length > 200) {
    throw new PolicyDeniedError("Potential ReDoS regex pattern rejected by safe grep.", {
      ruleId: "REDOS_PATTERN_DENY",
    });
  }
  // Reject backreferences (\1..\9) which can trigger exponential backtracking.
  if (/(?:^|[^\\])(?:\\\\)*\\[1-9]/.test(pattern)) {
    throw new PolicyDeniedError("Potential ReDoS regex pattern rejected by safe grep.", {
      ruleId: "REDOS_PATTERN_DENY",
    });
  }

  // Static scan for nested quantifiers / quantified alternations / huge {n,m} bounds.
  interface GroupFrame {
    hasQuantifier: boolean;
    hasAlternation: boolean;
  }
  const groupStack: GroupFrame[] = [];
  let inCharClass = false;
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i]!;
    if (ch === "\\") {
      i += 1;
      continue;
    }
    if (inCharClass) {
      if (ch === "]") inCharClass = false;
      continue;
    }
    if (ch === "[") {
      inCharClass = true;
      continue;
    }
    if (ch === "(") {
      groupStack.push({ hasQuantifier: false, hasAlternation: false });
      continue;
    }
    if (ch === "|") {
      const top = groupStack[groupStack.length - 1];
      if (top) top.hasAlternation = true;
      continue;
    }
    if (ch === ")") {
      const finished = groupStack.pop();
      const nextCh = pattern[i + 1];
      const quantified = nextCh === "+" || nextCh === "*" || nextCh === "{";
      if (finished && quantified && (finished.hasQuantifier || finished.hasAlternation)) {
        throw new PolicyDeniedError("Potential ReDoS regex pattern rejected by safe grep.", {
          ruleId: "REDOS_PATTERN_DENY",
        });
      }
      if (finished) {
        const parent = groupStack[groupStack.length - 1];
        if (parent) {
          if (finished.hasQuantifier || quantified) parent.hasQuantifier = true;
          if (finished.hasAlternation) parent.hasAlternation = true;
        }
      }
      continue;
    }
    if (ch === "+" || ch === "*") {
      const top = groupStack[groupStack.length - 1];
      if (top) top.hasQuantifier = true;
      continue;
    }
    if (ch === "{") {
      const closeIdx = pattern.indexOf("}", i + 1);
      if (closeIdx !== -1) {
        const inner = pattern.slice(i + 1, closeIdx);
        const match = /^(\d+)(?:,(\d*))?$/.exec(inner);
        if (match) {
          const minN = Number.parseInt(match[1]!, 10);
          const maxN = match[2] ? Number.parseInt(match[2], 10) : minN;
          if (minN > 100 || maxN > 100) {
            throw new PolicyDeniedError("Potential ReDoS regex pattern rejected by safe grep.", {
              ruleId: "REDOS_PATTERN_DENY",
            });
          }
          const top = groupStack[groupStack.length - 1];
          if (top) top.hasQuantifier = true;
          i = closeIdx;
        }
      }
    }
  }

  try {
    return new RegExp(pattern);
  } catch (err) {
    throw new TerminalBusinessError(
      `Invalid regex pattern '${pattern}': ${err instanceof Error ? err.message : String(err)}`,
      {
        errorCode: "INVALID_REGEX",
        hint: "Provide a valid ECMAScript regular expression or escape special characters.",
      },
    );
  }
}

function compareCodePoint(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function matchGlobPath(relPath: string, pattern: string): boolean {
  const normPattern = pattern.replace(/\\/g, "/").replace(/^\.\//, "");
  let regexStr = "^";
  for (let i = 0; i < normPattern.length; i += 1) {
    if (normPattern.slice(i, i + 3) === "**/") {
      regexStr += "(?:.*/)?";
      i += 2;
      continue;
    }
    if (normPattern.slice(i, i + 2) === "**") {
      regexStr += ".*";
      i += 1;
      continue;
    }
    const ch = normPattern[i]!;
    if (ch === "*") {
      regexStr += "[^/]*";
    } else if (ch === "?") {
      regexStr += "[^/]";
    } else if (ch === "[") {
      let j = i + 1;
      if (j < normPattern.length && normPattern[j] === "!") j += 1;
      if (j < normPattern.length && normPattern[j] === "]") j += 1;
      while (j < normPattern.length && normPattern[j] !== "]") j += 1;
      if (j >= normPattern.length) {
        regexStr += "\\[";
      } else {
        let cls = normPattern.slice(i + 1, j);
        const negated = cls.startsWith("!");
        if (negated) cls = cls.slice(1);
        cls = cls.replace(/\\/g, "\\\\").replace(/\[/g, "\\[");
        if (negated) cls = `^${cls}`;
        else if (cls.startsWith("^")) cls = `\\^${cls.slice(1)}`;
        regexStr += `[${cls}]`;
        i = j;
      }
    } else if (/[.+^${}()|\\[\]]/.test(ch)) {
      regexStr += `\\${ch}`;
    } else {
      regexStr += ch;
    }
  }
  regexStr += "$";
  return new RegExp(regexStr, "s").test(relPath);
}

function toPosixRelative(root: string, absPath: string): string {
  return path.relative(root, absPath).split(path.sep).join("/");
}

function statMtimeMs(stat: fs.BigIntStats): number {
  return Number(stat.mtimeNs / 1_000_000n);
}

async function walkFilesRecursiveAsync(baseDir: string): Promise<string[]> {
  const results: string[] = [];
  const visit = async (dir: string): Promise<void> => {
    const entries = (await fsp.readdir(dir, { withFileTypes: true })).sort((a, b) =>
      compareCodePoint(a.name, b.name),
    );
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        await visit(full);
      } else if (entry.isFile()) {
        results.push(full);
      }
    }
  };
  await visit(baseDir);
  return results;
}

export class ThreadStateFileReadTracker {
  public readonly read_mtimes_ms: Record<string, number>;
  public readonly read_sizes_bytes: Record<string, number>;

  public constructor(
    readMtimesMs?: Record<string, number>,
    readSizesBytes?: Record<string, number>,
  ) {
    this.read_mtimes_ms = { ...(readMtimesMs ?? {}) };
    this.read_sizes_bytes = { ...(readSizesBytes ?? {}) };
  }

  public markRead(relPath: string, mtimeMs: number, sizeBytes?: number | null): void {
    this.read_mtimes_ms[relPath] = mtimeMs;
    if (sizeBytes !== undefined && sizeBytes !== null) {
      this.read_sizes_bytes[relPath] = sizeBytes;
    }
  }

  public assertReadAndFresh(
    relPath: string,
    options: {
      currentMtimeMs: number;
      currentSizeBytes?: number | null;
      expectedMtimeMs?: number | null;
    },
  ): void {
    if (!(relPath in this.read_mtimes_ms)) {
      throw new TerminalBusinessError(
        `Read-before-Write violated for '${relPath}': read the file before modifying it.`,
        {
          errorCode: "READ_BEFORE_WRITE_REQUIRED",
          hint: `Call read_file('${relPath}') first to observe current contents and mtime.`,
        },
      );
    }
    const reference =
      options.expectedMtimeMs !== undefined && options.expectedMtimeMs !== null
        ? options.expectedMtimeMs
        : this.read_mtimes_ms[relPath]!;
    if (options.currentMtimeMs !== reference) {
      throw new TerminalBusinessError(
        `Optimistic lock conflict on '${relPath}': expected mtime ${reference}, disk has ${options.currentMtimeMs}.`,
        {
          errorCode: "FILE_MTIME_CONFLICT",
          hint: `Re-read '${relPath}' to merge latest disk state before retrying write/edit.`,
        },
      );
    }
    if (
      options.currentSizeBytes !== undefined &&
      options.currentSizeBytes !== null &&
      relPath in this.read_sizes_bytes &&
      this.read_sizes_bytes[relPath] !== options.currentSizeBytes
    ) {
      throw new TerminalBusinessError(
        `Optimistic lock conflict on '${relPath}': expected size ${this.read_sizes_bytes[relPath]} bytes, disk has ${options.currentSizeBytes} bytes.`,
        {
          errorCode: "FILE_MTIME_CONFLICT",
          hint: `Re-read '${relPath}' to observe updated file size before retrying write/edit.`,
        },
      );
    }
  }

  public exportState(): Record<string, number> {
    return { ...this.read_mtimes_ms };
  }

  public exportSnapshot(): {
    mtimes_ms: Record<string, number>;
    sizes_bytes: Record<string, number>;
  } {
    return {
      mtimes_ms: { ...this.read_mtimes_ms },
      sizes_bytes: { ...this.read_sizes_bytes },
    };
  }

  public static fromState(
    state:
      | Record<string, number>
      | { mtimes_ms: Record<string, number>; sizes_bytes?: Record<string, number> },
  ): ThreadStateFileReadTracker {
    if ("mtimes_ms" in state && typeof state.mtimes_ms === "object" && state.mtimes_ms !== null) {
      const snap = state as {
        mtimes_ms: Record<string, number>;
        sizes_bytes?: Record<string, number>;
      };
      return new ThreadStateFileReadTracker(snap.mtimes_ms, snap.sizes_bytes);
    }
    return new ThreadStateFileReadTracker(state as Record<string, number>);
  }
}

export class ModelAwareEditRouter {
  public static selectEditTool(modelName: string): "apply_patch" | "editor" {
    const lower = modelName.toLowerCase();
    if (["gpt", "codex", "o1", "o3", "o4"].some((tok) => lower.includes(tok))) {
      return "apply_patch";
    }
    return "editor";
  }

  public static assertNotBothExposed(toolNames: ReadonlySet<string>): void {
    if (toolNames.has("apply_patch") && toolNames.has("editor")) {
      throw new Error(
        "Never expose both 'apply_patch' and 'editor' simultaneously; pick one via ModelAwareEditRouter.",
      );
    }
  }
}

export class LocalWorkspaceFilesystem implements WorkspaceFilesystemProtocol {
  private readonly _root: string;
  public readonly read_tracker: ThreadStateFileReadTracker;
  private readonly maxReadBytes: number;

  public constructor(
    root: string,
    options: {
      readTracker?: ThreadStateFileReadTracker | null;
      maxReadBytes?: number;
    } = {},
  ) {
    fs.mkdirSync(path.resolve(root), { recursive: true });
    this._root = fs.realpathSync(path.resolve(root));
    this.read_tracker = options.readTracker ?? new ThreadStateFileReadTracker();
    this.maxReadBytes = options.maxReadBytes ?? 2_000_000;
  }

  public get root(): string {
    return this._root;
  }

  private async safeResolveAsync(relPath: string): Promise<readonly [string, string]> {
    if (isProtectedPath(relPath)) {
      throw new PolicyDeniedError(`Protected workspace path '${relPath}' is blocked.`, {
        ruleId: "WORKSPACE_PROTECTED_PATH",
      });
    }
    let candidate: string;
    let segmentsToWalk: string[];
    if (path.isAbsolute(relPath)) {
      candidate = path.resolve(relPath);
      const relFromRoot = path.relative(this._root, candidate);
      if (
        relFromRoot === ".." ||
        relFromRoot.startsWith(`..${path.sep}`) ||
        path.isAbsolute(relFromRoot)
      ) {
        // Also check through assertPathContained so error ruleId/message matches contract
        assertPathContained(this._root, relPath);
      }
      segmentsToWalk = relFromRoot ? relFromRoot.split(/[\\/]+/) : [];
    } else {
      candidate = path.join(this._root, relPath);
      segmentsToWalk = relPath.split(/[\\/]+/);
    }

    let walk = this._root;
    for (const part of segmentsToWalk) {
      if (part === "" || part === ".") continue;
      if (part === "..") {
        throw new PolicyDeniedError(
          `Parent traversal '..' forbidden in workspace path '${relPath}'.`,
          { ruleId: "WORKSPACE_TRAVERSAL_DENY" },
        );
      }
      walk = path.join(walk, part);
      try {
        if ((await fsp.lstat(walk)).isSymbolicLink()) {
          throw new PolicyDeniedError(
            `Symlink component blocked in workspace path '${relPath}'.`,
            { ruleId: "WORKSPACE_SYMLINK_DENY" },
          );
        }
      } catch (err) {
        if (err instanceof PolicyDeniedError) throw err;
        // Non-existent intermediate path is fine for write creation.
      }
    }

    const resolved = assertPathContained(this._root, candidate);
    const canonicalRel = toPosixRelative(this._root, resolved);
    if (isProtectedPath(canonicalRel)) {
      throw new PolicyDeniedError(
        `Resolved protected workspace path '${canonicalRel}' is blocked.`,
        { ruleId: "WORKSPACE_PROTECTED_PATH" },
      );
    }
    return [resolved, canonicalRel];
  }

  private async readBytesNofollowAsync(
    target: string,
  ): Promise<readonly [Buffer, number, number]> {
    const nofollowFlag = fs.constants.O_NOFOLLOW ?? 0;
    const fh = await fsp.open(target, fs.constants.O_RDONLY | nofollowFlag);
    try {
      const st = await fh.stat({ bigint: true });
      const size = Number(st.size);
      if (size > this.maxReadBytes) {
        throw new TerminalBusinessError(
          `File exceeds max_read_bytes (${size} > ${this.maxReadBytes})`,
          {
            errorCode: "FILE_TOO_LARGE",
            hint: "Use read_file with smaller offset_line/limit_lines or grep instead.",
          },
        );
      }
      const raw = await fh.readFile();
      return [raw, statMtimeMs(st), size];
    } finally {
      await fh.close();
    }
  }

  public async ls(relPath = "."): Promise<string[]> {
    const target =
      relPath === "" || relPath === "." ? this._root : (await this.safeResolveAsync(relPath))[0];
    let targetStat: fs.Stats;
    try {
      targetStat = await fsp.stat(target);
    } catch {
      return [];
    }
    if (!targetStat.isDirectory()) {
      return [];
    }
    const entries: string[] = [];
    const children = (await fsp.readdir(target, { withFileTypes: true })).sort((a, b) =>
      compareCodePoint(a.name, b.name),
    );
    for (const child of children) {
      if (child.isSymbolicLink()) continue;
      const full = path.join(target, child.name);
      try {
        assertPathContained(this._root, full);
      } catch {
        continue;
      }
      const rel = toPosixRelative(this._root, full);
      if (isProtectedPath(rel)) continue;
      entries.push(child.isDirectory() ? `${rel}/` : rel);
    }
    return entries;
  }

  public async lsPaginated(
    relPath = ".",
    options: { cursor?: string | null; limit?: number } = {},
  ): Promise<{
    items: string[];
    total: number;
    has_more: boolean;
    next_cursor: string | null;
  }> {
    const cap = Math.max(1, Math.min(200, options.limit ?? 200));
    const offset = options.cursor != null ? decodeCursor(options.cursor) : 0;
    const all = await this.ls(relPath);
    const items = all.slice(offset, offset + cap);
    const hasMore = offset + items.length < all.length;
    return {
      items,
      total: all.length,
      has_more: hasMore,
      next_cursor: hasMore ? encodeCursor(offset + items.length) : null,
    };
  }

  public async readFile(
    relPath: string,
    options: { offsetLine?: number; limitLines?: number } = {},
  ): Promise<string> {
    const offsetLine = options.offsetLine ?? 1;
    const limitLines = options.limitLines ?? 200;
    const [target, rel] = await this.safeResolveAsync(relPath);
    let targetStat: fs.Stats;
    try {
      targetStat = await fsp.stat(target);
    } catch {
      throw new Error(`Workspace file not found: ${rel}`);
    }
    if (!targetStat.isFile()) {
      throw new Error(`Workspace file not found: ${rel}`);
    }
    const [raw, mtimeMs, sizeBytes] = await this.readBytesNofollowAsync(target);
    this.read_tracker.markRead(rel, mtimeMs, sizeBytes);
    const decoded = raw.toString("utf8");
    const lines = splitLines(decoded);
    const start = Math.max(0, offsetLine - 1);
    const end = Math.min(lines.length, start + Math.max(1, limitLines));
    const header = `@@ lines ${start + 1}-${end} of ${lines.length} | mtime_ms=${mtimeMs} | size_bytes=${sizeBytes} @@`;
    const numbered: string[] = [];
    for (let i = start; i < end; i += 1) {
      numbered.push(`${i + 1}: ${lines[i]!}`);
    }
    return [header, ...numbered].join("\n");
  }

  private async writeFileAsyncInternal(
    relPath: string,
    content: string,
    options: {
      expectedMtimeMs?: number | null;
      dryRun?: boolean;
      maxFullOverwriteLines?: number | null;
      forceFullRewrite?: boolean;
    } = {},
  ): Promise<Record<string, unknown>> {
    const [target, rel] = await this.safeResolveAsync(relPath);
    let existingStat: fs.BigIntStats | null = null;
    try {
      existingStat = await fsp.lstat(target, { bigint: true });
    } catch {
      existingStat = null;
    }
    if (existingStat !== null) {
      if (existingStat.isSymbolicLink()) {
        throw new PolicyDeniedError(`Symlink component blocked in workspace path '${relPath}'.`, {
          ruleId: "WORKSPACE_SYMLINK_DENY",
        });
      }
      const currentMtime = statMtimeMs(existingStat);
      const currentSize = Number(existingStat.size);
      this.read_tracker.assertReadAndFresh(rel, {
        currentMtimeMs: currentMtime,
        currentSizeBytes: currentSize,
        expectedMtimeMs: options.expectedMtimeMs ?? null,
      });
      if (
        options.maxFullOverwriteLines != null &&
        !options.forceFullRewrite
      ) {
        const [existingRaw] = await this.readBytesNofollowAsync(target);
        const existingLineCount = splitLines(existingRaw.toString("utf8")).length;
        if (existingLineCount > options.maxFullOverwriteLines) {
          throw new TerminalBusinessError(
            `Full rewrite blocked on '${rel}' (${existingLineCount} lines > ${options.maxFullOverwriteLines}).`,
            {
              errorCode: "FULL_OVERWRITE_TOO_LARGE",
              hint: `Use edit_file/apply_patch for surgical edits on files >${options.maxFullOverwriteLines} lines, or pass force_full_rewrite=true intentionally.`,
            },
          );
        }
      }
    }
    const bytes = Buffer.byteLength(content, "utf8");
    if (options.dryRun) {
      return {
        path: rel,
        dry_run: true,
        sha256: sha256Hex(content),
        bytes,
        lines: splitLines(content).length,
      };
    }
    await writeAtomicNoFollowAsync(target, content);
    const newStat = await fsp.lstat(target, { bigint: true });
    const newMtime = statMtimeMs(newStat);
    const newSize = Number(newStat.size);
    this.read_tracker.markRead(rel, newMtime, newSize);
    return {
      path: rel,
      sha256: sha256Hex(content),
      mtime_ms: newMtime,
      bytes,
    };
  }

  public async writeFile(
    relPath: string,
    content: string,
    options: {
      expectedMtimeMs?: number | null;
      dryRun?: boolean;
      maxFullOverwriteLines?: number | null;
      forceFullRewrite?: boolean;
    } = {},
  ): Promise<Record<string, unknown>> {
    return this.writeFileAsyncInternal(relPath, content, options);
  }

  public async editFile(
    relPath: string,
    oldText: string,
    newText: string,
    options: { expectedMtimeMs?: number | null; dryRun?: boolean } = {},
  ): Promise<Record<string, unknown>> {
    const [target, rel] = await this.safeResolveAsync(relPath);
    let targetStat: fs.Stats;
    try {
      targetStat = await fsp.stat(target);
    } catch {
      throw new Error(`Workspace file not found: ${rel}`);
    }
    if (!targetStat.isFile()) {
      throw new Error(`Workspace file not found: ${rel}`);
    }
    const [raw, currentMtime, currentSize] = await this.readBytesNofollowAsync(target);
    this.read_tracker.assertReadAndFresh(rel, {
      currentMtimeMs: currentMtime,
      currentSizeBytes: currentSize,
      expectedMtimeMs: options.expectedMtimeMs ?? null,
    });
    const text = raw.toString("utf8");
    const occurrences = oldText.length === 0 ? 0 : text.split(oldText).length - 1;
    if (occurrences !== 1) {
      throw new TerminalBusinessError(
        `Exact Search/Replace requires count(old_text)==1, found ${occurrences} in '${rel}'.`,
        {
          errorCode: "AMBIGUOUS_OR_MISSING_EDIT",
          hint: "Include more surrounding context lines so old_text matches uniquely.",
        },
      );
    }
    const updated = text.replace(oldText, () => newText);
    return this.writeFileAsyncInternal(rel, updated, {
      expectedMtimeMs: currentMtime,
      dryRun: options.dryRun,
    });
  }

  public async delete(relPath: string): Promise<boolean> {
    const [target, rel] = await this.safeResolveAsync(relPath);
    let targetStat: fs.BigIntStats;
    try {
      targetStat = await fsp.lstat(target, { bigint: true });
    } catch {
      return false;
    }
    if (targetStat.isSymbolicLink()) {
      throw new PolicyDeniedError(`Symlink component blocked in workspace path '${relPath}'.`, {
        ruleId: "WORKSPACE_SYMLINK_DENY",
      });
    }
    if (!targetStat.isFile()) {
      return false;
    }
    const currentMtime = statMtimeMs(targetStat);
    const currentSize = Number(targetStat.size);
    this.read_tracker.assertReadAndFresh(rel, {
      currentMtimeMs: currentMtime,
      currentSizeBytes: currentSize,
    });
    await fsp.unlink(target);
    delete this.read_tracker.read_mtimes_ms[rel];
    delete this.read_tracker.read_sizes_bytes[rel];
    return true;
  }

  private async isSafeRegularWorkspaceFileAsync(rel: string): Promise<boolean> {
    if (!rel || rel === "." || path.isAbsolute(rel) || isProtectedPath(rel)) {
      return false;
    }
    const parts = rel.split("/");
    let walk = this._root;
    for (let i = 0; i < parts.length; i += 1) {
      const part = parts[i]!;
      if (part === "" || part === "." || part === "..") {
        return false;
      }
      walk = path.join(walk, part);
      try {
        const st = await fsp.lstat(walk);
        if (st.isSymbolicLink()) {
          return false;
        }
        if (i === parts.length - 1 && !st.isFile()) {
          return false;
        }
      } catch {
        return false;
      }
    }
    try {
      assertPathContained(this._root, walk);
      return true;
    } catch {
      return false;
    }
  }

  public async glob(pattern: string): Promise<string[]> {
    if (pattern.includes("..")) {
      throw new PolicyDeniedError("Parent traversal forbidden in glob pattern", {
        ruleId: "GLOB_TRAVERSAL",
      });
    }
    if (path.isAbsolute(pattern) || pattern.startsWith("/") || pattern.startsWith("\\")) {
      throw new PolicyDeniedError("Absolute path forbidden in glob pattern", {
        ruleId: "GLOB_TRAVERSAL",
      });
    }
    const normPattern = pattern.replace(/\\/g, "/").replace(/^\.\//, "");
    if (normPattern.length === 0) {
      return [];
    }

    try {
      const safeMatches = new Set<string>();
      for await (const entry of fsp.glob(normPattern, { cwd: this._root })) {
        const rel = String(entry).split(path.sep).join("/").replace(/^\.\//, "");
        if (await this.isSafeRegularWorkspaceFileAsync(rel)) {
          safeMatches.add(rel);
        }
      }
      return [...safeMatches].sort(compareCodePoint);
    } catch {
      const allFiles = await walkFilesRecursiveAsync(this._root);
      const matches: string[] = [];
      for (const full of allFiles) {
        const rel = toPosixRelative(this._root, full);
        if (isProtectedPath(rel)) continue;
        if (matchGlobPath(rel, normPattern)) {
          matches.push(rel);
        }
      }
      return matches.sort(compareCodePoint);
    }
  }

  public async globPaginated(
    pattern: string,
    options: { cursor?: string | null; limit?: number } = {},
  ): Promise<{
    items: string[];
    total: number;
    has_more: boolean;
    next_cursor: string | null;
  }> {
    const cap = Math.max(1, Math.min(200, options.limit ?? 200));
    const offset = options.cursor != null ? decodeCursor(options.cursor) : 0;
    const all = await this.glob(pattern);
    const items = all.slice(offset, offset + cap);
    const hasMore = offset + items.length < all.length;
    return {
      items,
      total: all.length,
      has_more: hasMore,
      next_cursor: hasMore ? encodeCursor(offset + items.length) : null,
    };
  }

  public async grep(
    pattern: string,
    options: { path?: string; maxHits?: number } = {},
  ): Promise<Array<Record<string, unknown>>> {
    const relPath = options.path ?? ".";
    const maxHits = options.maxHits ?? 50;
    const compiled = compileSafeGrepRegex(pattern);
    const base =
      relPath === "" || relPath === "." ? this._root : (await this.safeResolveAsync(relPath))[0];
    let files: string[] = [];
    try {
      const baseStat = await fsp.stat(base);
      files = baseStat.isFile() ? [base] : await walkFilesRecursiveAsync(base);
    } catch {
      files = [];
    }
    const hits: Array<Record<string, unknown>> = [];
    for (const f of files) {
      const rel = toPosixRelative(this._root, f);
      if (isProtectedPath(rel)) continue;
      let raw: Buffer;
      try {
        [raw] = await this.readBytesNofollowAsync(f);
      } catch (err) {
        if (err instanceof TerminalBusinessError && err.error_code === "FILE_TOO_LARGE") {
          continue;
        }
        continue;
      }
      if (isBinaryBuffer(raw)) {
        continue;
      }
      const text = raw.toString("utf8");
      const lines = splitLines(text);
      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i]!;
        if (compiled.test(line)) {
          hits.push({ path: rel, line: i + 1, snippet: line.slice(0, 200) });
          if (hits.length >= maxHits) return hits;
        }
      }
    }
    return hits;
  }
}

export class VirtualStateFilesystem implements WorkspaceFilesystemProtocol {
  private readonly files = new Map<string, string>();
  private readonly versions = new Map<string, number>();

  private static cleanRel(relPath: string): string {
    return relPath.replace(/^[./]+/, "");
  }

  public async ls(relPath = "."): Promise<string[]> {
    const prefix =
      relPath === "" || relPath === "." ? "" : `${relPath.replace(/^\/+|\/+$/g, "")}/`;
    return [...this.files.keys()].filter((p) => p.startsWith(prefix)).sort();
  }

  public async readFile(
    relPath: string,
    options: { offsetLine?: number; limitLines?: number } = {},
  ): Promise<string> {
    const rel = VirtualStateFilesystem.cleanRel(relPath);
    if (isProtectedPath(rel)) {
      throw new PolicyDeniedError(`Protected path '${rel}' denied.`, {
        ruleId: "WORKSPACE_PROTECTED_PATH",
      });
    }
    const content = this.files.get(rel);
    if (content === undefined) {
      throw new Error(`File not found: ${rel}`);
    }
    const lines = splitLines(content);
    const start = Math.max(0, (options.offsetLine ?? 1) - 1);
    const end = Math.min(lines.length, start + Math.max(1, options.limitLines ?? 200));
    const numbered: string[] = [];
    for (let i = start; i < end; i += 1) {
      numbered.push(`${i + 1}: ${lines[i]!}`);
    }
    return numbered.join("\n");
  }

  public async writeFile(
    relPath: string,
    content: string,
    options: { expectedMtimeMs?: number | null } = {},
  ): Promise<Record<string, unknown>> {
    const rel = VirtualStateFilesystem.cleanRel(relPath);
    if (isProtectedPath(rel)) {
      throw new PolicyDeniedError(`Protected path '${rel}' denied.`, {
        ruleId: "WORKSPACE_PROTECTED_PATH",
      });
    }
    const curV = this.versions.get(rel) ?? 0;
    if (
      options.expectedMtimeMs !== undefined &&
      options.expectedMtimeMs !== null &&
      options.expectedMtimeMs !== curV
    ) {
      throw new TerminalBusinessError("Version conflict", {
        errorCode: "FILE_MTIME_CONFLICT",
      });
    }
    this.files.set(rel, content);
    this.versions.set(rel, curV + 1);
    return { path: rel, sha256: sha256Hex(content), mtime_ms: curV + 1 };
  }

  public async editFile(
    relPath: string,
    oldText: string,
    newText: string,
    options: { expectedMtimeMs?: number | null } = {},
  ): Promise<Record<string, unknown>> {
    const rel = VirtualStateFilesystem.cleanRel(relPath);
    const text = this.files.get(rel);
    if (text === undefined) throw new Error(`File not found: ${rel}`);
    const count = oldText.length === 0 ? 0 : text.split(oldText).length - 1;
    if (count !== 1) {
      throw new TerminalBusinessError("Exact match count != 1", {
        errorCode: "AMBIGUOUS_OR_MISSING_EDIT",
      });
    }
    return this.writeFile(rel, text.replace(oldText, () => newText), options);
  }

  public async delete(relPath: string): Promise<boolean> {
    const rel = VirtualStateFilesystem.cleanRel(relPath);
    return this.files.delete(rel);
  }

  public async glob(pattern: string): Promise<string[]> {
    if (pattern.includes("..")) {
      throw new PolicyDeniedError("Parent traversal forbidden in glob pattern", {
        ruleId: "GLOB_TRAVERSAL",
      });
    }
    return [...this.files.keys()]
      .filter((p) => !isProtectedPath(p) && matchGlobPath(p, pattern))
      .sort(compareCodePoint);
  }

  public async grep(
    pattern: string,
    options: { path?: string } = {},
  ): Promise<Array<Record<string, unknown>>> {
    const compiled = compileSafeGrepRegex(pattern);
    const hits: Array<Record<string, unknown>> = [];
    for (const rel of await this.ls(options.path ?? ".")) {
      if (isProtectedPath(rel)) continue;
      const content = this.files.get(rel) ?? "";
      const lines = splitLines(content);
      for (let i = 0; i < lines.length; i += 1) {
        if (compiled.test(lines[i]!)) {
          hits.push({ path: rel, line: i + 1, snippet: lines[i]!.slice(0, 200) });
        }
      }
    }
    return hits;
  }
}

const DEFAULT_MAX_WORKSPACE_SNAPSHOTS = 32;
const DEFAULT_SNAPSHOT_TTL_SECONDS = 86_400;

export class WorkspaceCheckpointer {
  private readonly root: string;
  public readonly max_snapshots: number;
  public readonly ttl_seconds: number;
  private readonly snapshots = new Map<string, Map<string, Buffer>>();
  private readonly gitRefs = new Map<string, string>();
  private readonly metadata = new Map<string, CheckpointMetadata>();

  public constructor(
    root: string,
    options: { maxSnapshots?: number; ttlSeconds?: number } = {},
  ) {
    this.root = fs.realpathSync(path.resolve(root));
    this.max_snapshots = Math.max(
      1,
      Math.trunc(options.maxSnapshots ?? DEFAULT_MAX_WORKSPACE_SNAPSHOTS),
    );
    this.ttl_seconds = Math.max(1, Number(options.ttlSeconds ?? DEFAULT_SNAPSHOT_TTL_SECONDS));
  }

  public pruneExpired(options: { nowEpochSeconds?: number } = {}): string[] {
    const now = options.nowEpochSeconds ?? Date.now() / 1000;
    const removed: string[] = [];
    for (const [cid, meta] of [...this.metadata.entries()]) {
      if (now - meta.created_at_epoch >= this.ttl_seconds) {
        this.metadata.delete(cid);
        this.snapshots.delete(cid);
        this.gitRefs.delete(cid);
        removed.push(cid);
      }
    }
    return removed;
  }

  private evictIfFull(incomingId: string): void {
    if (this.metadata.has(incomingId)) return;
    while (this.metadata.size >= this.max_snapshots) {
      const oldest = this.metadata.keys().next().value;
      if (oldest === undefined) break;
      this.metadata.delete(oldest);
      this.snapshots.delete(oldest);
      this.gitRefs.delete(oldest);
    }
  }

  public listCheckpoints(): CheckpointMetadata[] {
    return [...this.metadata.values()];
  }

  public getMetadata(checkpointId: string): CheckpointMetadata | null {
    return this.metadata.get(checkpointId) ?? null;
  }

  private async isGitRepoAsync(): Promise<boolean> {
    try {
      const gitPath = path.join(this.root, ".git");
      const st = await fsp.lstat(gitPath);
      // Reject symlinks and .git files (gitdir: external path) fail-closed.
      return st.isDirectory() && !st.isSymbolicLink();
    } catch {
      return false;
    }
  }

  private static assertValidCheckpointId(checkpointId: string): void {
    if (!SAFE_CHECKPOINT_ID_RE.test(checkpointId)) {
      throw new PolicyDeniedError(
        `Invalid checkpointId '${checkpointId}': must match /^[A-Za-z0-9_-]{1,64}$/.`,
        { ruleId: "INVALID_CHECKPOINT_ID" },
      );
    }
  }

  private hardenedGitEnv(extra: Record<string, string> = {}): NodeJS.ProcessEnv {
    return {
      PATH: process.env["PATH"] ?? "/usr/bin:/bin",
      HOME: "/nonexistent",
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_CONFIG_GLOBAL: "/dev/null",
      GIT_TERMINAL_PROMPT: "0",
      GIT_ALLOW_PROTOCOL: "",
      ...extra,
    };
  }

  private async collectFilterDisableArgs(): Promise<string[]> {
    const out: string[] = [];
    try {
      const cfgPath = path.join(this.root, ".git", "config");
      const st = await fsp.lstat(cfgPath);
      if (!st.isFile() || st.isSymbolicLink()) return out;
      const content = await fsp.readFile(cfgPath, "utf8");
      const filterNames = new Set<string>(["lfs"]);
      const re = /^\s*\[filter\s+"([^"]+)"\]/gim;
      let m: RegExpExecArray | null;
      while ((m = re.exec(content)) !== null) {
        if (m[1]) filterNames.add(m[1]);
      }
      for (const name of filterNames) {
        out.push(
          "-c",
          `filter.${name}.clean=`,
          "-c",
          `filter.${name}.smudge=`,
          "-c",
          `filter.${name}.process=`,
        );
      }
    } catch {
      // Ignore if .git/config cannot be read
    }
    return out;
  }

  private static hardenedGitArgs(args: readonly string[], extraConfig: readonly string[] = []): string[] {
    return [
      "-c",
      "core.hooksPath=/dev/null",
      "-c",
      "core.fsmonitor=false",
      "-c",
      "protocol.file.allow=never",
      "-c",
      "core.symlinks=false",
      "-c",
      "diff.external=",
      ...extraConfig,
      ...args,
    ];
  }

  public async capture(
    checkpointId: string,
    options: {
      messageIndex?: number | null;
      messageId?: string | null;
      reason?: string;
      nowEpochSeconds?: number;
    } = {},
  ): Promise<string> {
    WorkspaceCheckpointer.assertValidCheckpointId(checkpointId);
    const now = options.nowEpochSeconds ?? Date.now() / 1000;
    this.pruneExpired({ nowEpochSeconds: now });
    this.evictIfFull(checkpointId);

    if (await this.isGitRepoAsync()) {
      const indexFile = path.join(
        this.root,
        ".git",
        `meowflow_idx_${checkpointId}_${crypto.randomUUID()}`,
      );
      const env = this.hardenedGitEnv({ GIT_INDEX_FILE: indexFile });
      const filterArgs = await this.collectFilterDisableArgs();
      try {
        await execFileAsync(
          "git",
          WorkspaceCheckpointer.hardenedGitArgs(
            ["add", "-A", "--", ".", ...GIT_PROTECTED_PATHSPECS],
            filterArgs,
          ),
          {
            cwd: this.root,
            env,
            timeout: 30_000,
            maxBuffer: 16 * 1024 * 1024,
          },
        );
        const { stdout } = await execFileAsync(
          "git",
          WorkspaceCheckpointer.hardenedGitArgs(["write-tree"], filterArgs),
          {
            cwd: this.root,
            env,
            encoding: "utf8",
            timeout: 30_000,
            maxBuffer: 16 * 1024 * 1024,
          },
        );
        const tree = stdout.trim();
        this.gitRefs.set(checkpointId, tree);
        this.metadata.set(
          checkpointId,
          Object.freeze({
            checkpoint_id: checkpointId,
            tree_or_hash: tree,
            created_at_epoch: now,
            message_index: options.messageIndex ?? null,
            message_id: options.messageId ?? null,
            reason: options.reason ?? "manual",
          }),
        );
        return tree;
      } finally {
        await fsp.unlink(indexFile).catch(() => {});
      }
    }

    const files = new Map<string, Buffer>();
    const hashes: Record<string, string> = {};
    for (const p of await walkFilesRecursiveAsync(this.root)) {
      const rel = toPosixRelative(this.root, p);
      if (isProtectedPath(rel)) continue;
      const nofollowFlag = fs.constants.O_NOFOLLOW ?? 0;
      const fh = await fsp.open(p, fs.constants.O_RDONLY | nofollowFlag);
      let bytes: Buffer;
      try {
        bytes = await fh.readFile();
      } finally {
        await fh.close();
      }
      files.set(rel, bytes);
      hashes[rel] = sha256Hex(bytes);
    }
    const digest = sha256Hex(hashes);
    this.snapshots.set(checkpointId, files);
    this.metadata.set(
      checkpointId,
      Object.freeze({
        checkpoint_id: checkpointId,
        tree_or_hash: digest,
        created_at_epoch: now,
        message_index: options.messageIndex ?? null,
        message_id: options.messageId ?? null,
        reason: options.reason ?? "manual",
      }),
    );
    return digest;
  }

  public async restore(
    checkpointId: string,
    options: { nowEpochSeconds?: number } = {},
  ): Promise<Record<string, unknown>> {
    WorkspaceCheckpointer.assertValidCheckpointId(checkpointId);
    this.pruneExpired({ nowEpochSeconds: options.nowEpochSeconds });
    const gitTree = this.gitRefs.get(checkpointId);
    if (gitTree && (await this.isGitRepoAsync())) {
      const tempIdx = path.join(
        this.root,
        ".git",
        `meowflow_restore_${checkpointId}_${crypto.randomUUID()}`,
      );
      const env = this.hardenedGitEnv({ GIT_INDEX_FILE: tempIdx });
      const filterArgs = await this.collectFilterDisableArgs();
      try {
        await execFileAsync(
          "git",
          WorkspaceCheckpointer.hardenedGitArgs(["read-tree", "--reset", "-u", gitTree], filterArgs),
          {
            cwd: this.root,
            env,
            timeout: 30_000,
            maxBuffer: 16 * 1024 * 1024,
          },
        );
        const { stdout } = await execFileAsync(
          "git",
          WorkspaceCheckpointer.hardenedGitArgs(["ls-tree", "-r", "--name-only", gitTree], filterArgs),
          {
            cwd: this.root,
            env,
            encoding: "utf8",
            timeout: 30_000,
            maxBuffer: 16 * 1024 * 1024,
          },
        );
        const capturedFiles = new Set(
          stdout
            .split(/\r?\n/)
            .map((line) => line.trim())
            .filter(Boolean),
        );
        for (const p of await walkFilesRecursiveAsync(this.root)) {
          const rel = toPosixRelative(this.root, p);
          if (isProtectedPath(rel)) continue;
          if (!capturedFiles.has(rel)) {
            await fsp.unlink(p).catch(() => {});
          }
        }
      } finally {
        await fsp.unlink(tempIdx).catch(() => {});
      }
      return {
        restored: checkpointId,
        ...buildRewindBoundaryNotice({ checkpointId, mode: "code_only" }),
      };
    }
    const snapshot = this.snapshots.get(checkpointId);
    if (!snapshot) {
      throw new Error(`Workspace checkpoint '${checkpointId}' not found or expired`);
    }
    for (const p of await walkFilesRecursiveAsync(this.root)) {
      const rel = toPosixRelative(this.root, p);
      if (isProtectedPath(rel)) continue;
      if (!snapshot.has(rel)) {
        await fsp.unlink(p);
      }
    }
    for (const [rel, content] of snapshot.entries()) {
      const dest = assertPathContained(this.root, path.join(this.root, rel));
      let walk = this.root;
      for (const part of rel.split("/")) {
        if (!part || part === ".") continue;
        walk = path.join(walk, part);
        try {
          if ((await fsp.lstat(walk)).isSymbolicLink()) {
            throw new PolicyDeniedError(
              `Symlink component blocked during checkpoint restore: '${rel}'.`,
              { ruleId: "WORKSPACE_SYMLINK_DENY" },
            );
          }
        } catch (err) {
          if (err instanceof PolicyDeniedError) throw err;
        }
      }
      await writeAtomicNoFollowAsync(dest, content);
    }
    return {
      restored: checkpointId,
      ...buildRewindBoundaryNotice({ checkpointId, mode: "code_only" }),
    };
  }
}

export type RewindMode =
  | "both"
  | "conversation_only"
  | "code_only"
  | "summarize_from_here"
  | "summarize_from";

function repairOrphanedToolCallsLocal(messages: readonly Message[]): Message[] {
  const seenResultIds = new Set<string>();
  for (const m of messages) {
    if (m.tool_result !== null) {
      seenResultIds.add(m.tool_result.call_id);
    }
  }
  const repaired: Message[] = [];
  for (const msg of messages) {
    repaired.push(msg);
    if (msg.role === "assistant" && msg.tool_calls.length > 0) {
      for (const tc of msg.tool_calls) {
        if (!seenResultIds.has(tc.call_id)) {
          seenResultIds.add(tc.call_id);
          repaired.push(
            createMessage({
              message_id: `repaired_${tc.call_id}`,
              role: "tool",
              content:
                '{"status":"error","ok":false,"error_code":"ORPHAN_TOOL_CALL_REPAIRED"}',
              tool_result: createToolResult({
                call_id: tc.call_id,
                tool_name: tc.name,
                envelope: ToolResultEnvelope.failure({
                  errorCode: "ORPHAN_TOOL_CALL_REPAIRED",
                  hint: "Rewound across a pending tool call; inspect state before retrying.",
                }),
                is_error: true,
              }),
            }),
          );
        }
      }
    }
  }
  return repaired;
}

export class FourModeRewindController {
  private readonly checkpointer: WorkspaceCheckpointer | null;

  public constructor(options: { checkpointer?: WorkspaceCheckpointer | null } = {}) {
    this.checkpointer = options.checkpointer ?? null;
  }

  private static resolveCutIndex(
    messages: readonly Message[],
    options: { upToMessageIndex?: number | null; upToMessageId?: string | null },
  ): number {
    if (options.upToMessageId != null) {
      const idx = messages.findIndex((m) => m.message_id === options.upToMessageId);
      if (idx < 0) {
        throw new Error(`Rewind target message_id '${options.upToMessageId}' not found.`);
      }
      return idx;
    }
    if (options.upToMessageIndex != null) {
      if (options.upToMessageIndex < 0 || options.upToMessageIndex >= messages.length) {
        throw new Error(
          `Rewind upToMessageIndex ${options.upToMessageIndex} out of bounds (0..${messages.length - 1}).`,
        );
      }
      return options.upToMessageIndex;
    }
    return Math.max(0, messages.length - 1);
  }

  public async rewind(options: {
    mode: RewindMode;
    messages: readonly Message[];
    upToMessageIndex?: number | null;
    upToMessageId?: string | null;
    checkpointId?: string | null;
    summarizer?: ((dropped: readonly Message[]) => string) | null;
  }): Promise<{
    messages: Message[];
    code_restored: boolean;
    conversation_rewound: boolean;
    summary_injected: boolean;
    receipt: Record<string, unknown>;
  }> {
    const mode = options.mode;
    const notice = buildRewindBoundaryNotice({
      checkpointId: options.checkpointId ?? null,
      mode,
    });
    if (mode === "code_only") {
      if (!this.checkpointer || !options.checkpointId) {
        throw new Error("code_only rewind requires both checkpointer and checkpointId.");
      }
      const restoreRes = await this.checkpointer.restore(options.checkpointId);
      return {
        messages: [...options.messages],
        code_restored: true,
        conversation_rewound: false,
        summary_injected: false,
        receipt: { ...notice, ...restoreRes, mode },
      };
    }

    const cutIdx = FourModeRewindController.resolveCutIndex(options.messages, options);
    let codeRestored = false;
    let restoreExtra: Record<string, unknown> = {};
    if (mode === "both") {
      if (!this.checkpointer || !options.checkpointId) {
        throw new Error("both rewind requires both checkpointer and checkpointId.");
      }
      restoreExtra = await this.checkpointer.restore(options.checkpointId);
      codeRestored = true;
    }

    const kept = options.messages.slice(0, cutIdx + 1);
    const dropped = options.messages.slice(cutIdx + 1);

    if (mode === "summarize_from_here" || mode === "summarize_from") {
      const summaryText = options.summarizer
        ? options.summarizer(dropped)
        : dropped
            .map((m) => `[${m.role}] ${m.content.slice(0, 120)}`)
            .join("\n") || "(no trailing turns to summarize)";
      const nextMsgs = repairOrphanedToolCallsLocal([
        ...kept,
        createMessage({
          message_id: `rewind_summary_${cutIdx}`,
          role: "user",
          content: `<rewind_summary from_index="${cutIdx}" dropped_messages="${dropped.length}">\n${summaryText}\n</rewind_summary>`,
        }),
      ]);
      return {
        messages: nextMsgs,
        code_restored: false,
        conversation_rewound: true,
        summary_injected: true,
        receipt: { ...notice, mode, cut_index: cutIdx, dropped_count: dropped.length },
      };
    }

    const repaired = repairOrphanedToolCallsLocal(kept);
    return {
      messages: repaired,
      code_restored: codeRestored,
      conversation_rewound: true,
      summary_injected: false,
      receipt: {
        ...notice,
        ...restoreExtra,
        mode,
        cut_index: cutIdx,
        dropped_count: dropped.length,
      },
    };
  }
}
