/**
 * Immutable `raw/` Source Security Guard: `fnmatch` Secret Exclusions & Safe Path Resolution.
 */

import crypto from "node:crypto";
import path from "node:path";

import { fnmatch, resolveWithExistingRealpath, truncateUtf8Safe } from "@meowai/core";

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

export function resolveWithinRoot(rootDir: string, relPath: string): string {
  if (relPath.includes("\0") || relPath.includes("\\") || relPath.startsWith("/")) {
    throw new RawPathSecurityError(`Unsafe relative path: ${JSON.stringify(relPath)}`);
  }
  const parts = relPath.split("/").filter((p) => p.length > 0 && p !== ".");
  if (parts.includes("..")) {
    throw new RawPathSecurityError(`Path traversal blocked: ${JSON.stringify(relPath)}`);
  }

  let resolvedRoot: string;
  let resolvedCandidate: string;
  try {
    resolvedRoot = resolveWithExistingRealpath(rootDir);
    const candidate = path.resolve(resolvedRoot, ...parts);
    resolvedCandidate = resolveWithExistingRealpath(candidate);
  } catch (err) {
    throw new RawPathSecurityError(
      `Unable to safely resolve path ${JSON.stringify(relPath)}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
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
  const [safeStem] = truncateUtf8Safe(stem, budget);
  return `${safeStem}_${digest}${suffix}`;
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
