/**
 * Vehicle 1A: Controlled WorkspaceFS, Model-Aware Edit Router, AST PageRank RepoMap & Git Stash.
 */

import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";

import {
  SandboxSecurityError,
  fnmatch,
  resolveWithExistingRealpath,
  splitLines,
} from "@meowai/core";

import { PolicyDeniedError, TerminalBusinessError } from "../../domain/errors.js";
import { sha256Hex } from "../../domain/ports.js";
import type { WorkspaceFilesystemProtocol } from "../../domain/protocols.js";

const execFileAsync = promisify(execFile);

const PROTECTED_PATTERNS: readonly string[] = [
  ".env",
  ".env.*",
  "*.pem",
  "id_rsa*",
  ".git",
  ".git/*",
  "*/.git",
  "*/.git/*",
];

const SAFE_STORAGE_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;

export function assertSafeStorageId(id: string, kind = "id"): string {
  if (!SAFE_STORAGE_ID_RE.test(id) || id === "." || id === "..") {
    throw new PolicyDeniedError(`Invalid ${kind} '${id}': path traversal characters forbidden.`, {
      ruleId: "INVALID_STORAGE_ID",
    });
  }
  return id;
}

function globToRegExp(glob: string): RegExp {
  let out = "^";
  for (let i = 0; i < glob.length; i += 1) {
    const ch = glob[i]!;
    if (ch === "*" && glob[i + 1] === "*") {
      if (glob[i + 2] === "/") {
        out += "(?:.*/)?";
        i += 2;
      } else {
        out += ".*";
        i += 1;
      }
    } else if (ch === "*") {
      out += "[^/]*";
    } else if (ch === "?") {
      out += "[^/]";
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  out += "$";
  return new RegExp(out);
}

export function isProtectedPath(pathText: string): boolean {
  const normalized = pathText
    .trim()
    .replace(/^["']+|["']+$/g, "")
    .replace(/\\/g, "/");
  const lower = normalized.toLowerCase();
  const lowerBase = path.posix.basename(lower);
  for (const pat of PROTECTED_PATTERNS) {
    if (fnmatch(lower, pat) || fnmatch(lowerBase, pat)) {
      return true;
    }
  }
  return `/${lower}/`.includes("/.git/");
}

function isRelativeContained(rel: string): boolean {
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
}

export function assertPathContained(root: string, candidate: string): string {
  let rootResolved: string;
  let resolved: string;
  try {
    rootResolved = resolveWithExistingRealpath(root);
    const rawTarget = path.isAbsolute(candidate)
      ? path.resolve(candidate)
      : path.resolve(rootResolved, candidate);
    resolved = resolveWithExistingRealpath(rawTarget);
  } catch (err) {
    if (err instanceof SandboxSecurityError) {
      throw new PolicyDeniedError(`Symlink loop blocked: '${candidate}'.`, {
        ruleId: "SYMLINK_DENY",
      });
    }
    throw err;
  }
  const rel = path.relative(rootResolved, resolved);
  if (!isRelativeContained(rel)) {
    throw new PolicyDeniedError(`Path traversal blocked: '${candidate}' escapes workspace root.`, {
      ruleId: "PATH_ESCAPE_DENY",
    });
  }
  return resolved;
}

/**
 * Persists Read-before-Write mtime watermarks across turns/suspends.
 */
export class ThreadStateFileReadTracker {
  public readonly read_mtimes_ms: Record<string, number> = {};

  public markRead(relPath: string, mtimeMs: number): void {
    this.read_mtimes_ms[relPath] = mtimeMs;
  }

  public assertReadAndFresh(
    relPath: string,
    options: { currentMtimeMs: number; expectedMtimeMs?: number | null },
  ): void {
    const recorded = this.read_mtimes_ms[relPath];
    if (recorded === undefined) {
      throw new TerminalBusinessError(`Read-before-Write violated for '${relPath}'.`, {
        errorCode: "READ_BEFORE_WRITE_REQUIRED",
        hint: `Call read_file('${relPath}') before modifying it.`,
      });
    }
    const ref =
      options.expectedMtimeMs !== undefined && options.expectedMtimeMs !== null
        ? options.expectedMtimeMs
        : recorded;
    if (options.currentMtimeMs !== ref) {
      throw new TerminalBusinessError(
        `Optimistic lock conflict on '${relPath}': expected mtime ${ref}, disk has ${options.currentMtimeMs}.`,
        {
          errorCode: "FILE_MTIME_CONFLICT",
          hint: `Re-read '${relPath}' and retry with updated mtime.`,
        },
      );
    }
  }
}

/**
 * Mutually exclusive edit tool selection: GPT/Codex -> apply_patch, Claude -> edit_file.
 */
export class ModelAwareEditRouter {
  public static selectEditTool(modelName: string): "apply_patch" | "edit_file" {
    const lower = modelName.toLowerCase();
    for (const k of ["gpt", "codex", "o1", "o3", "o4"]) {
      if (lower.includes(k)) {
        return "apply_patch";
      }
    }
    return "edit_file";
  }

  public static assertMutuallyExclusive(toolNames: ReadonlySet<string>): void {
    if (toolNames.has("apply_patch") && toolNames.has("edit_file")) {
      throw new Error("Never expose both apply_patch and edit_file simultaneously.");
    }
  }
}

const SKIP_WALK_DIRS: ReadonlySet<string> = new Set(["node_modules", ".git"]);

function walkFilesSync(dir: string, out: string[] = []): string[] {
  if (!fs.existsSync(dir)) return out;
  const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
    a.name.localeCompare(b.name),
  );
  for (const ent of entries) {
    const full = path.join(dir, ent.name);
    if (ent.isSymbolicLink()) continue;
    if (ent.isDirectory()) {
      if (SKIP_WALK_DIRS.has(ent.name)) continue;
      walkFilesSync(full, out);
    } else if (ent.isFile()) {
      out.push(full);
    }
  }
  return out;
}

async function walkFilesAsync(dir: string, out: string[] = []): Promise<string[]> {
  let entries: fs.Dirent[];
  try {
    entries = await fsp.readdir(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const ent of entries) {
    const full = path.join(dir, ent.name);
    if (ent.isSymbolicLink()) continue;
    if (ent.isDirectory()) {
      if (SKIP_WALK_DIRS.has(ent.name)) continue;
      await walkFilesAsync(full, out);
    } else if (ent.isFile()) {
      out.push(full);
    }
  }
  return out;
}

async function resolveWithExistingRealpathAsync(
  targetPath: string,
  maxSymlinkHops = 32,
): Promise<string> {
  let current = path.resolve(targetPath);
  for (let hop = 0; hop < maxSymlinkHops; hop += 1) {
    const partsToReattach: string[] = [];
    let cursor = current;
    let resolvedViaLink = false;

    while (true) {
      let lstat: fs.Stats | null = null;
      try {
        lstat = await fsp.lstat(cursor);
      } catch {
        lstat = null;
      }

      if (lstat !== null) {
        if (lstat.isSymbolicLink()) {
          const linkTarget = await fsp.readlink(cursor);
          const resolvedLink = path.isAbsolute(linkTarget)
            ? linkTarget
            : path.resolve(path.dirname(cursor), linkTarget);
          current =
            partsToReattach.length > 0
              ? path.join(resolvedLink, ...partsToReattach)
              : resolvedLink;
          resolvedViaLink = true;
          break;
        }
        let realBase: string;
        try {
          realBase = await fsp.realpath(cursor);
        } catch {
          realBase = cursor;
        }
        return partsToReattach.length > 0 ? path.join(realBase, ...partsToReattach) : realBase;
      }

      const parent = path.dirname(cursor);
      if (parent === cursor) {
        return partsToReattach.length > 0 ? path.join(cursor, ...partsToReattach) : cursor;
      }
      partsToReattach.unshift(path.basename(cursor));
      cursor = parent;
    }

    if (!resolvedViaLink) {
      return current;
    }
  }
  throw new SandboxSecurityError(`SYMLINK_LOOP_EXCEEDED:${targetPath}`);
}

async function assertPathContainedAsync(root: string, candidate: string): Promise<string> {
  let rootResolved: string;
  let resolved: string;
  try {
    rootResolved = await resolveWithExistingRealpathAsync(root);
    const rawTarget = path.isAbsolute(candidate)
      ? path.resolve(candidate)
      : path.resolve(rootResolved, candidate);
    resolved = await resolveWithExistingRealpathAsync(rawTarget);
  } catch (err) {
    if (err instanceof SandboxSecurityError) {
      throw new PolicyDeniedError(`Symlink loop blocked: '${candidate}'.`, {
        ruleId: "SYMLINK_DENY",
      });
    }
    throw err;
  }
  const rel = path.relative(rootResolved, resolved);
  if (!isRelativeContained(rel)) {
    throw new PolicyDeniedError(`Path traversal blocked: '${candidate}' escapes workspace root.`, {
      ruleId: "PATH_ESCAPE_DENY",
    });
  }
  return resolved;
}

/**
 * O_NOFOLLOW + symlink-safe workspace filesystem with Read-before-Write, fuzzy edit & ReDoS-safe grep.
 */
export class LocalWorkspaceFS implements WorkspaceFilesystemProtocol {
  private readonly rawRootDir: string;
  private readonly rootDir: string;
  public readonly read_tracker: ThreadStateFileReadTracker;
  private readonly maxReadBytes: number;

  public constructor(
    root: string,
    options: {
      readTracker?: ThreadStateFileReadTracker | null;
      maxReadBytes?: number;
    } = {},
  ) {
    const resolvedRoot = path.resolve(root);
    fs.mkdirSync(resolvedRoot, { recursive: true });
    this.rawRootDir = resolvedRoot;
    this.rootDir = fs.realpathSync(resolvedRoot);
    this.read_tracker = options.readTracker ?? new ThreadStateFileReadTracker();
    this.maxReadBytes = options.maxReadBytes ?? 2_000_000;
  }

  public get root(): string {
    return this.rootDir;
  }

  private async walkComponentsNoSymlinkAsync(
    parts: readonly string[],
    originalPath: string,
  ): Promise<void> {
    let walk = this.rootDir;
    for (const part of parts) {
      if (part === "" || part === ".") continue;
      if (part === "..") {
        throw new PolicyDeniedError("Parent '..' traversal blocked.", {
          ruleId: "PATH_ESCAPE_DENY",
        });
      }
      walk = path.join(walk, part);
      try {
        const lst = await fsp.lstat(walk);
        if (lst.isSymbolicLink()) {
          throw new PolicyDeniedError(`Symlink component blocked in '${originalPath}'.`, {
            ruleId: "SYMLINK_DENY",
          });
        }
      } catch (err) {
        if (err instanceof PolicyDeniedError) throw err;
        // Path segment does not exist yet (e.g. writeFile creating new dirs)
      }
    }
  }

  private async safeResolveAsync(relPath: string): Promise<readonly [string, string]> {
    if (isProtectedPath(relPath)) {
      throw new PolicyDeniedError(`Protected path '${relPath}' blocked.`, {
        ruleId: "PROTECTED_PATH",
      });
    }
    if (!path.isAbsolute(relPath)) {
      const parts = relPath.replace(/\\/g, "/").split("/");
      await this.walkComponentsNoSymlinkAsync(parts, relPath);
    } else {
      const normalizedAbs = path.resolve(relPath);
      const relFromReal = path.relative(this.rootDir, normalizedAbs);
      const relFromRaw = path.relative(this.rawRootDir, normalizedAbs);
      if (isRelativeContained(relFromReal)) {
        await this.walkComponentsNoSymlinkAsync(relFromReal.split(path.sep), relPath);
      } else if (isRelativeContained(relFromRaw)) {
        await this.walkComponentsNoSymlinkAsync(relFromRaw.split(path.sep), relPath);
      } else {
        try {
          const lst = await fsp.lstat(normalizedAbs);
          if (lst.isSymbolicLink()) {
            throw new PolicyDeniedError(`Symlink component blocked in '${relPath}'.`, {
              ruleId: "SYMLINK_DENY",
            });
          }
        } catch (err) {
          if (err instanceof PolicyDeniedError) throw err;
        }
      }
    }
    const resolved = await assertPathContainedAsync(this.rootDir, relPath);
    const rel = path.relative(this.rootDir, resolved).split(path.sep).join("/");
    await this.walkComponentsNoSymlinkAsync(rel.split("/"), relPath);
    if (isProtectedPath(rel)) {
      throw new PolicyDeniedError(`Protected path '${rel}' blocked.`, {
        ruleId: "PROTECTED_PATH",
      });
    }
    return [resolved, rel];
  }

  private async readNofollowAsync(target: string): Promise<readonly [Buffer, number]> {
    const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
    const fh = await fsp.open(target, flags);
    try {
      const st = await fh.stat();
      if (!st.isFile()) {
        throw new TerminalBusinessError("Target path is not a regular file", {
          errorCode: "NOT_A_REGULAR_FILE",
          hint: "Use ls() for directories or specify a regular workspace file.",
        });
      }
      if (st.size > this.maxReadBytes) {
        throw new TerminalBusinessError("File exceeds max_read_bytes", {
          errorCode: "FILE_TOO_LARGE",
        });
      }
      const buf = Buffer.allocUnsafe(st.size);
      let bytesRead = 0;
      while (bytesRead < st.size) {
        const res = await fh.read(buf, bytesRead, st.size - bytesRead, bytesRead);
        if (res.bytesRead <= 0) break;
        bytesRead += res.bytesRead;
      }
      return [buf.subarray(0, bytesRead), Math.floor(st.mtimeMs)];
    } finally {
      await fh.close();
    }
  }

  public async ls(targetPath = "."): Promise<string[]> {
    const base =
      targetPath === "" || targetPath === "."
        ? this.rootDir
        : (await this.safeResolveAsync(targetPath))[0];
    let st: fs.Stats;
    try {
      st = await fsp.stat(base);
    } catch {
      return [];
    }
    if (!st.isDirectory()) {
      return [];
    }
    const entries = (await fsp.readdir(base, { withFileTypes: true })).sort((a, b) =>
      a.name.localeCompare(b.name),
    );
    const items: string[] = [];
    for (const child of entries) {
      const full = path.join(base, child.name);
      const rel = path.relative(this.rootDir, full).split(path.sep).join("/");
      if (child.isSymbolicLink() || isProtectedPath(rel)) continue;
      items.push(child.isDirectory() ? `${rel}/` : rel);
    }
    return items;
  }

  public async readFile(
    targetPath: string,
    options: { offsetLine?: number; limitLines?: number } = {},
  ): Promise<string> {
    const [target, rel] = await this.safeResolveAsync(targetPath);
    const [raw, mtimeMs] = await this.readNofollowAsync(target);
    this.read_tracker.markRead(rel, mtimeMs);
    const text = raw.toString("utf8");
    const lines = splitLines(text);
    const offsetLine = options.offsetLine ?? 1;
    const limitLines = options.limitLines ?? 200;
    const start = Math.max(0, offsetLine - 1);
    const end = Math.min(lines.length, start + Math.max(1, limitLines));
    const header = `@@ lines ${start + 1}-${end} of ${lines.length} | mtime_ms=${mtimeMs} @@`;
    const body: string[] = [];
    for (let i = start; i < end; i += 1) {
      body.push(`${i + 1}: ${(lines[i] ?? "").slice(0, 5000)}`);
    }
    return [header, ...body].join("\n");
  }

  private async writeFileAsyncInternal(
    targetPath: string,
    content: string,
    expectedMtimeMs?: number | null,
  ): Promise<Record<string, unknown>> {
    const [target, rel] = await this.safeResolveAsync(targetPath);
    let existingStat: fs.Stats | null = null;
    try {
      existingStat = await fsp.stat(target);
    } catch {
      existingStat = null;
    }
    if (existingStat !== null) {
      const curMtime = Math.floor(existingStat.mtimeMs);
      this.read_tracker.assertReadAndFresh(rel, {
        currentMtimeMs: curMtime,
        expectedMtimeMs,
      });
    }
    await fsp.mkdir(path.dirname(target), { recursive: true });
    const tmp = path.join(
      path.dirname(target),
      `.${path.basename(target)}.tmp.${process.pid}.${crypto.randomBytes(8).toString("hex")}`,
    );
    try {
      await fsp.writeFile(tmp, content, { encoding: "utf8", mode: 0o600, flag: "wx" });
      await fsp.rename(tmp, target);
    } catch (err) {
      try {
        await fsp.unlink(tmp);
      } catch {
        // ignore temp cleanup failure
      }
      throw err;
    }
    const newMtime = Math.floor((await fsp.stat(target)).mtimeMs);
    this.read_tracker.markRead(rel, newMtime);
    return { path: rel, sha256: sha256Hex(content), mtime_ms: newMtime };
  }

  public async writeFile(
    targetPath: string,
    content: string,
    options: { expectedMtimeMs?: number | null } = {},
  ): Promise<Record<string, unknown>> {
    return await this.writeFileAsyncInternal(targetPath, content, options.expectedMtimeMs);
  }

  public async editFile(
    targetPath: string,
    oldText: string,
    newText: string,
    options: { expectedMtimeMs?: number | null } = {},
  ): Promise<Record<string, unknown>> {
    const [target, rel] = await this.safeResolveAsync(targetPath);
    const [raw, curMtime] = await this.readNofollowAsync(target);
    this.read_tracker.assertReadAndFresh(rel, {
      currentMtimeMs: curMtime,
      expectedMtimeMs: options.expectedMtimeMs,
    });
    const text = raw.toString("utf8");
    const literalCount = oldText.length > 0 ? text.split(oldText).length - 1 : 0;
    if (literalCount === 1) {
      const idx = text.indexOf(oldText);
      const updated = `${text.slice(0, idx)}${newText}${text.slice(idx + oldText.length)}`;
      return await this.writeFileAsyncInternal(rel, updated, curMtime);
    }

    // Tier-2 Aider-style uniform trailing-whitespace normalized fallback
    const endsWithNewline = text.endsWith("\n");
    const origLines = splitLines(text);
    const oldLines = splitLines(oldText);
    const newLines = splitLines(newText);
    const normLines = origLines.map((ln) => ln.replace(/\s+$/, ""));
    const normOld = oldLines.map((ln) => ln.replace(/\s+$/, ""));
    const matches: number[] = [];
    if (normOld.length > 0) {
      for (let idx = 0; idx <= normLines.length - normOld.length; idx += 1) {
        let eq = true;
        for (let j = 0; j < normOld.length; j += 1) {
          if (normLines[idx + j] !== normOld[j]) {
            eq = false;
            break;
          }
        }
        if (eq) matches.push(idx);
      }
    }
    if (matches.length === 1) {
      const start = matches[0]!;
      const replaced = [
        ...origLines.slice(0, start),
        ...newLines,
        ...origLines.slice(start + normOld.length),
      ];
      const suffix = endsWithNewline ? "\n" : "";
      return await this.writeFileAsyncInternal(rel, `${replaced.join("\n")}${suffix}`, curMtime);
    }

    throw new TerminalBusinessError(
      `Exact edit requires unique match (found ${literalCount} literal, ${matches.length} normalized) in '${rel}'.`,
      {
        errorCode: "EDIT_MATCH_NOT_UNIQUE",
        hint: "Provide more surrounding context lines so old_text uniquely identifies one block.",
      },
    );
  }

  public async delete(targetPath: string): Promise<boolean> {
    const [target, rel] = await this.safeResolveAsync(targetPath);
    let st: fs.Stats;
    try {
      st = await fsp.stat(target);
    } catch {
      return false;
    }
    if (!st.isFile()) {
      return false;
    }
    const curMtime = Math.floor(st.mtimeMs);
    this.read_tracker.assertReadAndFresh(rel, { currentMtimeMs: curMtime });
    await fsp.unlink(target);
    delete this.read_tracker.read_mtimes_ms[rel];
    return true;
  }

  public async glob(pattern: string): Promise<string[]> {
    if (pattern.includes("..")) {
      throw new PolicyDeniedError("Traversal forbidden in glob", { ruleId: "GLOB_TRAVERSAL" });
    }
    const re = globToRegExp(pattern);
    const files = await walkFilesAsync(this.rootDir);
    const out: string[] = [];
    for (const f of files) {
      const rel = path.relative(this.rootDir, f).split(path.sep).join("/");
      if (isProtectedPath(rel)) continue;
      if (re.test(rel)) out.push(rel);
    }
    return out.sort();
  }

  public async grep(
    pattern: string,
    options: { path?: string; maxHits?: number } = {},
  ): Promise<Array<Record<string, unknown>>> {
    if (pattern.length > 200 || hasNestedRegexQuantifier(pattern)) {
      throw new PolicyDeniedError("Potential ReDoS regex blocked by safe grep.", {
        ruleId: "REDOS_DENY",
      });
    }
    let compiled: RegExp;
    try {
      compiled = new RegExp(pattern);
    } catch {
      throw new TerminalBusinessError(`Invalid regular expression pattern: '${pattern}'`, {
        errorCode: "INVALID_REGEX",
        hint: "Provide a syntactically valid ECMAScript regular expression.",
      });
    }
    const targetPath = options.path ?? ".";
    const maxHits = options.maxHits ?? 50;
    const base =
      targetPath === "" || targetPath === "."
        ? this.rootDir
        : (await this.safeResolveAsync(targetPath))[0];
    let baseStat: fs.Stats | null = null;
    try {
      baseStat = await fsp.stat(base);
    } catch {
      baseStat = null;
    }
    const files = baseStat?.isFile() ? [base] : await walkFilesAsync(base);
    const hits: Array<Record<string, unknown>> = [];
    for (const f of files) {
      const rel = path.relative(this.rootDir, f).split(path.sep).join("/");
      if (isProtectedPath(rel)) continue;
      let raw: Buffer;
      try {
        [raw] = await this.readNofollowAsync(f);
      } catch {
        continue;
      }
      const lines = splitLines(raw.toString("utf8"));
      for (let i = 0; i < lines.length; i += 1) {
        const ln = lines[i]!;
        if (compiled.test(ln)) {
          hits.push({ path: rel, line: i + 1, snippet: ln.slice(0, 200) });
          if (hits.length >= maxHits) return hits;
        }
      }
    }
    return hits;
  }
}

/**
 * Zero-vector-DB global code map (Aider paradigm): Symbol graph + PageRank + binary token fit.
 * Supports Python (.py) and TypeScript/JavaScript (.ts/.tsx/.js/.mjs) source files.
 */
export class RepoMapBuilder {
  private readonly rootDir: string;
  public readonly max_map_tokens: number;

  public constructor(root: string, options: { maxMapTokens?: number } = {}) {
    this.rootDir = path.resolve(root);
    this.max_map_tokens = options.maxMapTokens ?? 1024;
  }

  private extractDefsAndRefs(filePath: string): readonly [string[], Set<string>] {
    const text = fs.readFileSync(filePath, "utf8");
    const defs: string[] = [];
    const refs = new Set<string>();
    const lines = splitLines(text);
    const ext = path.extname(filePath).toLowerCase();

    for (let idx = 0; idx < lines.length; idx += 1) {
      const line = lines[idx]!;
      const lineNo = idx + 1;
      if (ext === ".py") {
        const fnMatch = /^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/.exec(line);
        if (fnMatch) {
          defs.push(`def ${fnMatch[1]!}(...) [L${lineNo}]`);
        }
        const clsMatch = /^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)\b/.exec(line);
        if (clsMatch) {
          defs.push(`class ${clsMatch[1]!} [L${lineNo}]`);
        }
      } else {
        const fnMatch =
          /^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/.exec(
            line,
          );
        if (fnMatch) {
          defs.push(`function ${fnMatch[1]!}(...) [L${lineNo}]`);
        }
        const clsMatch =
          /^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)\b/.exec(
            line,
          );
        if (clsMatch) {
          defs.push(`class ${clsMatch[1]!} [L${lineNo}]`);
        }
      }
      const idMatches = line.match(/[A-Za-z_][A-Za-z0-9_]*/g);
      if (idMatches) {
        for (const id of idMatches) refs.add(id);
      }
    }
    return [defs, refs];
  }

  public buildMap(
    options: {
      chatFiles?: readonly string[];
      mentionedIdentifiers?: readonly string[];
    } = {},
  ): string {
    const supportedExts = new Set([".py", ".ts", ".tsx", ".js", ".mjs"]);
    const sourceFiles = walkFilesSync(this.rootDir).filter((p) => {
      const ext = path.extname(p).toLowerCase();
      if (!supportedExts.has(ext)) return false;
      const rel = path.relative(this.rootDir, p).split(path.sep).join("/");
      return !isProtectedPath(rel);
    });
    if (sourceFiles.length === 0) {
      return "(empty repository)";
    }

    const defsByFile = new Map<string, string[]>();
    const symbolOwner = new Map<string, Set<string>>();
    const refsByFile = new Map<string, Set<string>>();

    for (const p of sourceFiles) {
      const rel = path.relative(this.rootDir, p).split(path.sep).join("/");
      const [defs, refs] = this.extractDefsAndRefs(p);
      defsByFile.set(rel, defs);
      refsByFile.set(rel, refs);
      for (const d of defs) {
        const sym = d.split(/\s+/)[1]?.split("(")[0];
        if (sym) {
          const owners = symbolOwner.get(sym) ?? new Set<string>();
          owners.add(rel);
          symbolOwner.set(sym, owners);
        }
      }
    }

    const nodes = [...defsByFile.keys()].sort();
    const chatSet = new Set(options.chatFiles ?? []);
    const mentionedSet = new Set(options.mentionedIdentifiers ?? []);
    const outEdges = new Map<string, Map<string, number>>();
    for (const n of nodes) outEdges.set(n, new Map<string, number>());

    for (const src of nodes) {
      const refs = refsByFile.get(src) ?? new Set<string>();
      for (const sym of refs) {
        const owners = symbolOwner.get(sym);
        if (!owners || owners.size === 0) continue;
        let weight = 1.0 / Math.sqrt(Math.max(1, owners.size));
        if (chatSet.has(src)) weight *= 50.0;
        if (mentionedSet.has(sym)) weight *= 10.0;
        for (const dst of owners) {
          if (dst !== src) {
            const edges = outEdges.get(src)!;
            edges.set(dst, (edges.get(dst) ?? 0.0) + weight);
          }
        }
      }
    }

    let rank = new Map<string, number>();
    for (const n of nodes) {
      rank.set(n, (chatSet.has(n) ? 2.0 : 1.0) / nodes.length);
    }
    const damping = 0.85;
    for (let iter = 0; iter < 15; iter += 1) {
      const nextRank = new Map<string, number>();
      for (const n of nodes) {
        nextRank.set(n, (1.0 - damping) / nodes.length);
      }
      for (const [src, edges] of outEdges.entries()) {
        let totalW = 0.0;
        for (const w of edges.values()) totalW += w;
        if (totalW <= 0) continue;
        const srcRank = rank.get(src) ?? 0.0;
        for (const [dst, w] of edges.entries()) {
          nextRank.set(dst, (nextRank.get(dst) ?? 0.0) + damping * srcRank * (w / totalW));
        }
      }
      rank = nextRank;
    }

    const ordered = [...nodes].sort((a, b) => {
      const diff = (rank.get(b) ?? 0) - (rank.get(a) ?? 0);
      return diff !== 0 ? diff : a.localeCompare(b);
    });

    const renderedBlocks = ordered
      .filter((rel) => (defsByFile.get(rel)?.length ?? 0) > 0)
      .map((rel) => `${rel}:\n${defsByFile.get(rel)!.map((d) => `  - ${d}`).join("\n")}`);

    if (renderedBlocks.length === 0) {
      return ordered.join("\n");
    }

    const budgetChars = this.max_map_tokens * 4;
    let lo = 1;
    let hi = renderedBlocks.length;
    let best = renderedBlocks[0]!.slice(0, budgetChars);
    while (lo <= hi) {
      const mid = Math.floor((lo + hi) / 2);
      const candidate = renderedBlocks.slice(0, mid).join("\n");
      if (candidate.length <= budgetChars) {
        best = candidate;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    return best;
  }
}

/**
 * 3-Parent Git Stash / content-addressed transactional rollback covering Shell + File edits.
 */
function hasNestedRegexQuantifier(pattern: string): boolean {
  let inCharClass = false;
  let escaped = false;
  const groupHasQuantifier: boolean[] = [];

  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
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
      groupHasQuantifier.push(false);
      continue;
    }
    if (ch === ")") {
      const innerHadQuant = groupHasQuantifier.pop() ?? false;
      const next = pattern[i + 1];
      const isQuant = next === "+" || next === "*" || next === "{";
      if (innerHadQuant && isQuant) {
        return true;
      }
      if ((innerHadQuant || isQuant) && groupHasQuantifier.length > 0) {
        groupHasQuantifier[groupHasQuantifier.length - 1] = true;
      }
      continue;
    }
    if (ch === "+" || ch === "*" || ch === "{") {
      if (groupHasQuantifier.length > 0) {
        groupHasQuantifier[groupHasQuantifier.length - 1] = true;
      }
    }
  }
  return false;
}

export class WorkspaceCheckpointer {
  private readonly rootDir: string;
  private readonly snapshots = new Map<string, Map<string, Buffer>>();
  private readonly gitTrees = new Map<string, string>();

  public constructor(root: string) {
    this.rootDir = path.resolve(root);
  }

  public async capture(checkpointId: string): Promise<string> {
    const safeId = assertSafeStorageId(checkpointId, "checkpoint_id");
    const gitDir = path.join(this.rootDir, ".git");
    if (fs.existsSync(gitDir)) {
      const idxFile = assertPathContained(gitDir, path.join(gitDir, `mh_idx_${safeId}`));
      const env = { ...process.env, GIT_INDEX_FILE: idxFile };
      try {
        await execFileAsync("git", ["add", "-A"], { cwd: this.rootDir, env });
        const { stdout } = await execFileAsync("git", ["write-tree"], {
          cwd: this.rootDir,
          env,
          encoding: "utf8",
        });
        const tree = stdout.trim();
        this.gitTrees.set(safeId, tree);
        return tree;
      } finally {
        if (fs.existsSync(idxFile)) {
          fs.unlinkSync(idxFile);
        }
      }
    }

    const files = new Map<string, Buffer>();
    const hashes: Record<string, string> = {};
    for (const p of walkFilesSync(this.rootDir)) {
      const rel = path.relative(this.rootDir, p).split(path.sep).join("/");
      if (isProtectedPath(rel)) continue;
      const content = fs.readFileSync(p);
      files.set(rel, content);
      hashes[rel] = sha256Hex(content);
    }
    this.snapshots.set(safeId, files);
    return sha256Hex(hashes);
  }

  public async restore(checkpointId: string): Promise<void> {
    const gitTree = this.gitTrees.get(checkpointId);
    if (gitTree !== undefined && fs.existsSync(path.join(this.rootDir, ".git"))) {
      await execFileAsync("git", ["read-tree", "--reset", "-u", gitTree], {
        cwd: this.rootDir,
      });
      await execFileAsync("git", ["clean", "-fd"], {
        cwd: this.rootDir,
      });
      return;
    }
    const target = this.snapshots.get(checkpointId);
    if (!target) {
      throw new Error(`Unknown checkpoint '${checkpointId}'`);
    }
    for (const p of walkFilesSync(this.rootDir)) {
      const rel = path.relative(this.rootDir, p).split(path.sep).join("/");
      if (!isProtectedPath(rel) && !target.has(rel)) {
        fs.unlinkSync(p);
      }
    }
    for (const [rel, content] of target.entries()) {
      const dest = path.join(this.rootDir, rel);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, Buffer.from(content));
    }
  }
}
