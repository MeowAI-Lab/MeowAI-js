/**
 * Immutable `raw/` Source Security Guard: `fnmatch` Secret Exclusions & Safe Path Resolution.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { MeowWikiError } from "../domain/errors.js";

export const DEFAULT_EXCLUDED_GLOBS: readonly string[] = Object.freeze([
  ".env",
  ".env.*",
  "*.env",
  "*.pem",
  "*.key",
  "*.p12",
  "*.pfx",
  "id_rsa*",
  "id_ed25519*",
  ".git",
  ".git/*",
  ".claude/*",
  ".husky/*",
  "node_modules/*",
  "__pycache__/*",
  "*.sqlite*",
  "*.db",
  ".DS_Store",
]);

export class RawPathSecurityError extends MeowWikiError {
  public override readonly code = "WIKI_RAW_PATH_SECURITY_VIOLATION";

  public constructor(message: string) {
    super(message, {
      safePublicMessage: "Requested Wiki source path rejected by security policy.",
    });
  }
}

function globToRegex(pattern: string): RegExp {
  let out = "^";
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i]!;
    if (ch === "*") {
      out += ".*";
    } else if (ch === "?") {
      out += ".";
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  out += "$";
  return new RegExp(out);
}

function fnmatch(str: string, pattern: string): boolean {
  return globToRegex(pattern).test(str);
}

export function isSensitiveOrExcludedPath(
  relPath: string,
  options: { excludedGlobs?: readonly string[] } = {},
): boolean {
  const excludedGlobs = options.excludedGlobs ?? DEFAULT_EXCLUDED_GLOBS;
  const normalized = relPath.replaceAll("\\", "/").replace(/^\/+|\/+$/g, "");
  if (!normalized) {
    return true;
  }
  const parts = normalized.split("/").filter(Boolean);
  for (const pattern of excludedGlobs) {
    if (fnmatch(normalized, pattern)) {
      return true;
    }
    if (parts.some((seg) => fnmatch(seg, pattern))) {
      return true;
    }
  }
  return false;
}

const MAX_SYMLINK_HOPS = 40;

function resolveCanonicalPath(targetPath: string): string {
  let current = path.resolve(targetPath);

  for (let hop = 0; hop <= MAX_SYMLINK_HOPS; hop += 1) {
    const tail: string[] = [];
    let cursor = current;
    let stat: fs.Stats | null = null;

    while (true) {
      try {
        stat = fs.lstatSync(cursor);
        break;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code === "ELOOP") {
          throw new RawPathSecurityError(
            `Symlink loop detected while resolving path: ${JSON.stringify(targetPath)}`,
          );
        }
        if (code !== "ENOENT" && code !== "ENOTDIR") {
          throw new RawPathSecurityError(
            `Unable to inspect path safely: ${JSON.stringify(targetPath)}`,
          );
        }
        const parent = path.dirname(cursor);
        if (parent === cursor) {
          break;
        }
        tail.unshift(path.basename(cursor));
        cursor = parent;
      }
    }

    if (stat === null) {
      return tail.length > 0 ? path.join(cursor, ...tail) : cursor;
    }

    if (stat.isSymbolicLink()) {
      if (hop === MAX_SYMLINK_HOPS) {
        throw new RawPathSecurityError(
          `Too many symlink hops while resolving path: ${JSON.stringify(targetPath)}`,
        );
      }
      try {
        const realTarget = fs.realpathSync(cursor);
        return tail.length > 0 ? path.join(realTarget, ...tail) : realTarget;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code === "ELOOP") {
          throw new RawPathSecurityError(
            `Symlink loop detected while resolving path: ${JSON.stringify(targetPath)}`,
          );
        }
        const linkTarget = fs.readlinkSync(cursor);
        const parentDir = path.dirname(cursor);
        let realParent: string;
        try {
          realParent = fs.realpathSync(parentDir);
        } catch {
          realParent = parentDir;
        }
        const nextBase = path.resolve(realParent, linkTarget);
        current = tail.length > 0 ? path.join(nextBase, ...tail) : nextBase;
        continue;
      }
    }

    const realBase = fs.realpathSync(cursor);
    return tail.length > 0 ? path.join(realBase, ...tail) : realBase;
  }

  throw new RawPathSecurityError(
    `Too many symlink hops while resolving path: ${JSON.stringify(targetPath)}`,
  );
}

export function resolveWithinRoot(rootDir: string, relPath: string): string {
  if (relPath.includes("\0") || relPath.includes("\\") || relPath.startsWith("/")) {
    throw new RawPathSecurityError(`Unsafe relative path: ${JSON.stringify(relPath)}`);
  }
  const parts = relPath.split("/").filter((p) => p.length > 0 && p !== ".");
  if (parts.includes("..")) {
    throw new RawPathSecurityError(`Path traversal blocked: ${JSON.stringify(relPath)}`);
  }

  const resolvedRoot = resolveCanonicalPath(rootDir);
  const candidate = path.resolve(resolvedRoot, ...parts);
  const resolvedCandidate = resolveCanonicalPath(candidate);
  const rel = path.relative(resolvedRoot, resolvedCandidate);
  const isContained =
    rel === "" || (rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
  if (!isContained) {
    throw new RawPathSecurityError(`Path escapes root boundary: ${JSON.stringify(relPath)}`);
  }
  return resolvedCandidate;
}

export function safeUtf8Filename(
  name: string,
  options: { suffix?: string; maxBytes?: number } = {},
): string {
  const suffix = options.suffix ?? ".md";
  const maxBytes = options.maxBytes ?? 200;
  // eslint-disable-next-line no-control-regex
  let cleaned = name.replace(/[/\\:*?"<>|\x00-\x1f]+/g, "_").replace(/^[ ._]+|[ ._]+$/g, "");
  if (!cleaned) {
    cleaned = "source";
  }
  const stem =
    suffix.length > 0 && cleaned.endsWith(suffix) ? cleaned.slice(0, -suffix.length) : cleaned;
  const raw = `${stem}${suffix}`;
  if (Buffer.byteLength(raw, "utf8") <= maxBytes) {
    return raw;
  }

  const digest = crypto.createHash("sha256").update(name, "utf8").digest("hex").slice(0, 12);
  const budget = Math.max(16, maxBytes - Buffer.byteLength(`_${digest}${suffix}`, "utf8"));
  let lo = 0;
  let hi = stem.length;
  while (lo < hi) {
    const mid = Math.floor((lo + hi + 1) / 2);
    if (Buffer.byteLength(stem.slice(0, mid), "utf8") <= budget) {
      lo = mid;
    } else {
      hi = mid - 1;
    }
  }
  while (lo > 0) {
    const code = stem.charCodeAt(lo - 1);
    if (code >= 0xd800 && code <= 0xdbff) {
      lo -= 1;
    } else {
      break;
    }
  }
  return `${stem.slice(0, lo)}_${digest}${suffix}`;
}

export function assertRawImmutableForAgent(relPath: string): void {
  const normalized = relPath.replaceAll("\\", "/").replace(/^\/+/, "");
  if (
    normalized === "raw" ||
    normalized.startsWith("raw/") ||
    normalized === "SCHEMA.md" ||
    normalized.startsWith(".git/")
  ) {
    throw new RawPathSecurityError(
      `Automated modification of immutable path '${relPath}' is strictly forbidden.`,
    );
  }
}
