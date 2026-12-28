#!/usr/bin/env node
/**
 * MeowWiki Pre-Tool Security Guard Hook (Node ESM).
 *
 * Reads a JSON tool-call payload from stdin or CLI args (`--path <p> [--content <c>]`)
 * and blocks forbidden mutations to immutable `raw/`, `SCHEMA.md`, `.git/`, or
 * `<!-- human-locked -->` tampering.
 *
 * Exits with code 2 + 3-part feedback (`[VIOLATION] ... | [FIX] ... | [DOC] ...`) on block.
 */

import fs from "node:fs";
import path from "node:path";

const HUMAN_LOCKED_RE = /<!--\s*human-locked:\s*(?:start|end)\s*-->/i;

function emitBlock(violation, fix, docRef) {
  process.stderr.write(`[VIOLATION] ${violation} | [FIX] ${fix} | [DOC] ${docRef}\n`);
  process.exit(2);
}

function normalizePosix(rawPath) {
  const normalized = path.posix.normalize(String(rawPath || "").replaceAll("\\", "/"));
  return normalized.replace(/^\/+/, "");
}

function parseInput() {
  const argv = process.argv.slice(2);
  let targetPath = "";
  let content = "";
  let toolName = "";
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--path" && argv[i + 1]) {
      targetPath = argv[++i];
    } else if (argv[i] === "--content" && argv[i + 1]) {
      content = argv[++i];
    } else if (argv[i] === "--tool" && argv[i + 1]) {
      toolName = argv[++i];
    }
  }
  if (!targetPath && !process.stdin.isTTY) {
    try {
      const raw = fs.readFileSync(0, "utf8").trim();
      if (raw) {
        const parsed = JSON.parse(raw);
        toolName = String(parsed.tool_name ?? parsed.tool ?? toolName);
        const input = parsed.tool_input ?? parsed.input ?? parsed;
        targetPath = String(input.path ?? input.file_path ?? input.target_path ?? "");
        content = String(input.content ?? input.new_content ?? input.patch_body ?? "");
      }
    } catch {
      // ignore non-JSON stdin
    }
  }
  return { toolName, targetPath, content };
}

const { targetPath, content } = parseInput();
if (!targetPath) {
  process.exit(0);
}

const norm = normalizePosix(targetPath);
const low = norm.toLowerCase();

if (low.includes("..")) {
  emitBlock(
    `Path traversal segment '..' detected in target path '${targetPath}'.`,
    "Use a normalized vault-relative path inside wiki/ without '..' segments.",
    "SCHEMA.md §1",
  );
}

if (
  low === "raw" ||
  low.startsWith("raw/") ||
  low === "schema.md" ||
  low === ".git" ||
  low.startsWith(".git/")
) {
  emitBlock(
    `Automated write to immutable path '${targetPath}' is strictly forbidden.`,
    "Route new primary sources through ingest-convert or wiki_ingest_source; never mutate raw/, SCHEMA.md, or .git/.",
    "SCHEMA.md §1",
  );
}

if (content && HUMAN_LOCKED_RE.test(content)) {
  emitBlock(
    `Payload for '${targetPath}' attempts to inject or alter <!-- human-locked --> markers.`,
    "Preserve existing human-locked blocks verbatim or submit an L2 human approval proposal via wiki_propose_edit.",
    "SCHEMA.md §4",
  );
}

process.exit(0);
