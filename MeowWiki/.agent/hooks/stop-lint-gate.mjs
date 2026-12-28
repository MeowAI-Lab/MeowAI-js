#!/usr/bin/env node
/**
 * MeowWiki Stop Lint Gate Hook (Node ESM).
 *
 * Verifies vault disk consistency (`wiki/index.md` vs disk `.md` files) and
 * `raw/manifest.jsonl` SHA-256 tamper integrity before allowing an agent run to stop.
 *
 * Usage: node .agent/hooks/stop-lint-gate.mjs [--vault-dir <dir>]
 * Exits with code 2 + 3-part feedback (`[VIOLATION] ... | [FIX] ... | [DOC] ...`) on violations.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const WIKILINK_RE = /\[\[([^[\]|]+)(?:\|[^[\]]+)?\]\]/g;
const GENERATED_ROOT_FILES = new Set(["index.md", "overview.md", "log.md", "_dashboard.md"]);

function parseVaultDir() {
  const argv = process.argv.slice(2);
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--vault-dir" && argv[i + 1]) {
      return argv[++i];
    }
  }
  return process.env.MEOWWIKI_VAULT_DIR || "";
}

function walkMd(dir) {
  if (!fs.existsSync(dir)) return [];
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkMd(full));
    } else if (entry.isFile() && entry.name.endsWith(".md")) {
      out.push(full);
    }
  }
  return out;
}

function extractLinks(md) {
  const links = new Set();
  for (const m of md.matchAll(WIKILINK_RE)) {
    const target = (m[1] ?? "").trim().replace(/^\/+|\/+$/g, "");
    if (target) links.add(target);
  }
  return links;
}

const vaultDir = parseVaultDir();
if (!vaultDir || !fs.existsSync(vaultDir)) {
  process.exit(0);
}

const root = fs.realpathSync(path.resolve(vaultDir));
const wikiRoot = path.join(root, "wiki");
const violations = [];

if (fs.existsSync(wikiRoot)) {
  const diskSlugs = new Set();
  for (const fp of walkMd(wikiRoot)) {
    const rel = path.relative(wikiRoot, fp).split(path.sep).join("/");
    if (GENERATED_ROOT_FILES.has(rel) || rel.startsWith("sub-index/")) continue;
    diskSlugs.add(rel.replace(/\.md$/, ""));
  }

  const indexPath = path.join(wikiRoot, "index.md");
  const indexedSlugs = new Set();
  if (!fs.existsSync(indexPath)) {
    violations.push(
      "[VIOLATION] wiki/index.md is missing from vault. | [FIX] Run `meowwiki rebuild-subindex` or exportVault to regenerate wiki/index.md. | [DOC] SCHEMA.md §2",
    );
  } else {
    const indexLinks = extractLinks(fs.readFileSync(indexPath, "utf8"));
    for (const link of indexLinks) {
      if (link.startsWith("sub-index/")) {
        const subFile = path.join(wikiRoot, `${link}.md`);
        if (fs.existsSync(subFile)) {
          for (const sl of extractLinks(fs.readFileSync(subFile, "utf8"))) {
            if (!sl.startsWith("sub-index/")) indexedSlugs.add(sl);
          }
        }
      } else {
        indexedSlugs.add(link);
      }
    }
    for (const s of diskSlugs) {
      if (!indexedSlugs.has(s)) {
        violations.push(
          `[VIOLATION] Disk page 'wiki/${s}.md' is unindexed in wiki/index.md. | [FIX] Re-index '${s}' via rebuild-subindex or exportVault. | [DOC] SCHEMA.md §2`,
        );
      }
    }
    for (const s of indexedSlugs) {
      if (!diskSlugs.has(s)) {
        violations.push(
          `[VIOLATION] wiki/index.md references missing disk page 'wiki/${s}.md'. | [FIX] Restore 'wiki/${s}.md' or regenerate wiki/index.md. | [DOC] SCHEMA.md §2`,
        );
      }
    }
  }
}

const manifestPath = path.join(root, "raw", "manifest.jsonl");
if (fs.existsSync(manifestPath)) {
  const lines = fs
    .readFileSync(manifestPath, "utf8")
    .split(/\r?\n/)
    .filter((l) => l.trim().length > 0);
  for (let i = 0; i < lines.length; i += 1) {
    try {
      const rec = JSON.parse(lines[i]);
      const rel = String(rec.rel_path ?? "").trim();
      const expected = String(rec.sha256 ?? "").trim().toLowerCase();
      if (!rel || !expected) continue;
      const abs = path.resolve(root, rel);
      if (!abs.startsWith(root + path.sep) || !fs.existsSync(abs)) {
        violations.push(
          `[VIOLATION] Manifest file '${rel}' is missing on disk. | [FIX] Restore immutable '${rel}' under raw/. | [DOC] SCHEMA.md §1`,
        );
        continue;
      }
      const actual = crypto.createHash("sha256").update(fs.readFileSync(abs)).digest("hex");
      if (actual !== expected) {
        violations.push(
          `[VIOLATION] Immutable raw file '${rel}' failed SHA-256 tamper check. | [FIX] Restore '${rel}' from primary source; never mutate raw/ files. | [DOC] SCHEMA.md §1`,
        );
      }
    } catch {
      violations.push(
        `[VIOLATION] Malformed JSONL at raw/manifest.jsonl line ${i + 1}. | [FIX] Repair or regenerate raw/manifest.jsonl from trusted export. | [DOC] SCHEMA.md §1`,
      );
    }
  }
}

if (violations.length > 0) {
  for (const v of violations) {
    process.stderr.write(`${v}\n`);
  }
  process.exit(2);
}

process.exit(0);
