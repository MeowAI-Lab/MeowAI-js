#!/usr/bin/env node
/**
 * Strict Zero-Example & Zero-Domain-Leak Purity Gate for the MeowAI-js pure template suite.
 *
 * Enforces three invariants across all 9 repos in MeowAI-js:
 * 1. Structural invariant: ZERO example/demo packages, ZERO sample corpora, ZERO sample .jsonl datasets.
 * 2. Lexical invariant: ZERO vertical-lighting terms AND ZERO fictional company / hardware demo remnants.
 * 3. Single-repo isolation invariant (ADR-001): ZERO cross-sibling JS/TS imports (`@meowai/<sibling>`).
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, "..");

const FORBIDDEN_DIR_SUFFIXES = [
  "/src/examples",
  "/src/demo",
  "/src/server/demo",
  "/src/meowflow/examples",
  "/src/meowharness/examples",
  "/src/meowgate/examples",
  "/src/meowvoice/demo",
  "/src/meowhub/demo",
];

const FORBIDDEN_FILE_SUFFIXES = [
  "/data/sample_corpus.ts",
  "/data/sample_corpus.js",
  "/data/sample-corpus.ts",
  "/data/sample-corpus.js",
  "/rules/hardware-bus-rules.md",
];

const FORBIDDEN_TERMS = [
  // Vertical lighting domain
  "meowlux",
  "\u5149\u55b5",
  "\u706f\u5177",
  "\u7167\u660e",
  "\u9762\u677f\u706f",
  "\u7b52\u706f",
  "\u8f68\u9053\u5c04\u706f",
  "\u661f\u5149\u5e7f\u573a",
  "\u661f\u6d77\u5e7f\u573a",
  "\u661f\u6d77\u8d2d\u7269\u4e2d\u5fc3",
  "ML-PNL",
  "ML-GW",
  "ML-HB",
  "ML-PANEL",
  "ML-TRK",
  "ML-SNS",
  "ML-SEN",
  "ERR-DALI",
  "\u8282\u80fd\u706f",
  "\u5e94\u6025\u706f",
  "\u7167\u5ea6",
  "\u5149\u6548",
  "\u8272\u6e29",
  "\u5907\u4ef6\u53d1\u8fd0",
  "luminaire",
  // Fictional company & hardware demo remnants
  "acmetech",
  "acmeos",
  "acme-",
  "orgalpha",
  "err-bus-402",
  "err_bus_",
  "bus-2",
  "\u5317\u533a\u56ed\u533a",
  "\u4e1c\u533a\u56ed\u533a",
  "\u5907\u4ef6\u8c03\u62e8",
  "\u6beb\u7c73\u6ce2",
  "\u5fae\u6ce2\u96f7\u8fbe",
  "250mA",
  "IEC 62386",
  "GB 50034",
  "bus_guard.py",
  "bus-guard.ts",
  "\u4e03\u6298",
  "roi-calculator",
  "MEOW_DEMO_MODE",
  "sample_corpus",
  "sample_golden",
  "sample_wiki_20q",
  "sample_dirty_adversarial",
  "holdout_hidden",
  "generic-demo",
  "generic_system1_demo",
  "generic_codefix_demo",
  "generic_scenarios",
  "generic_platform_demo",
  "generic_ontology",
  "generic_workflow",
  "bus-gateway-v3",
  "scenario-chip-",
  "16V\u00b12V",
];

function escapeRegex(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

const PATTERN = new RegExp(
  [...FORBIDDEN_TERMS.map(escapeRegex), "(?<![a-zA-Z])dali(?![a-zA-Z])"].join("|"),
  "i",
);

const SKIP_DIRS = new Set([
  "node_modules",
  "dist",
  "build",
  ".next",
  "coverage",
  ".git",
  ".meow-runtime",
  "test-results",
  "playwright-report",
]);

const CHECK_EXTS = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".mjs",
  ".cjs",
  ".json",
  ".jsonl",
  ".yaml",
  ".yml",
  ".md",
  ".sql",
  ".sh",
  ".txt",
  ".example",
  ".conf",
  ".html",
  ".css",
  ".toml",
]);

const CHECK_BASENAMES = new Set(["Dockerfile", "Makefile", ".gitleaks.toml"]);

const SIBLING_PACKAGES = {
  MeowRAG: "@meowai/rag",
  MeowWiki: "@meowai/wiki",
  MeowOntology: "@meowai/ontology",
  MeowFlow: "@meowai/flow",
  MeowHarness: "@meowai/harness",
  MeowGate: "@meowai/gate",
  MeowVoice: "@meowai/voice",
  MeowHub: "@meowai/hub",
};

const JS_IMPORT_RE =
  /(?:from\s+["'](@meowai\/[a-z0-9_-]+)(?:\/[^"']*)?["']|import\s+["'](@meowai\/[a-z0-9_-]+)(?:\/[^"']*)?["']|import\s*\(\s*["'](@meowai\/[a-z0-9_-]+)(?:\/[^"']*)?["']\s*\)|require\s*\(\s*["'](@meowai\/[a-z0-9_-]+)(?:\/[^"']*)?["']\s*\))/g;

function walkFiles(dir, onDir, onFile) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      const fullDir = path.join(dir, entry.name);
      onDir?.(fullDir);
      walkFiles(fullDir, onDir, onFile);
    } else if (entry.isFile()) {
      onFile(path.join(dir, entry.name));
    }
  }
}

function checkSingleRepoIsolation() {
  const isoViolations = [];
  const allPkgs = new Set(Object.values(SIBLING_PACKAGES));
  const siblingRepoNames = Object.keys(SIBLING_PACKAGES);
  const allRepoEntries = [
    ...Object.entries(SIBLING_PACKAGES),
    ["MeowCore", "@meowai/core"],
    ["MeowConsole", "meowconsole"],
  ];

  const RELATIVE_SIBLING_RE =
    /(?:from|import|require)\s*(?:\(\s*)?["'](?:\.\.\/)+(Meow(?:RAG|Wiki|Ontology|Flow|Harness|Gate|Voice|Hub|Console))(\/[^"']*)?["']/g;

  for (const [repoName, ownPkg] of allRepoEntries) {
    const repoRoot = path.join(ROOT, repoName);
    const forbidden = new Set([...allPkgs].filter((p) => p !== ownPkg));

    // Check package.json dependencies for illegal cross-sibling declarations
    const pkgPath = path.join(repoRoot, "package.json");
    if (fs.existsSync(pkgPath)) {
      try {
        const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf-8"));
        for (const section of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
          const deps = pkg[section];
          if (!deps || typeof deps !== "object") continue;
          for (const depName of Object.keys(deps)) {
            if (forbidden.has(depName)) {
              isoViolations.push(
                `[CROSS_REPO_DEP:${depName}] ${repoName}/package.json (${section}) illegally declares sibling '${depName}'`,
              );
            }
          }
        }
      } catch {
        // ignore parse errors; verified by npm/tsc
      }
    }

    const srcDir = path.join(repoRoot, "src");
    if (!fs.existsSync(srcDir)) continue;
    walkFiles(srcDir, null, (filePath) => {
      const ext = path.extname(filePath);
      if (![".ts", ".tsx", ".js", ".mjs", ".cjs"].includes(ext)) return;
      const text = fs.readFileSync(filePath, "utf-8");
      JS_IMPORT_RE.lastIndex = 0;
      let m;
      while ((m = JS_IMPORT_RE.exec(text)) !== null) {
        const pkg = m[1] || m[2] || m[3] || m[4];
        if (pkg && forbidden.has(pkg)) {
          isoViolations.push(
            `[CROSS_REPO_IMPORT:${pkg}] ${path.relative(ROOT, filePath)} illegally imports sibling '${pkg}'`,
          );
        }
      }
      RELATIVE_SIBLING_RE.lastIndex = 0;
      let rm;
      while ((rm = RELATIVE_SIBLING_RE.exec(text)) !== null) {
        const targetRepo = rm[1];
        if (targetRepo && targetRepo !== repoName && siblingRepoNames.includes(targetRepo)) {
          isoViolations.push(
            `[CROSS_REPO_RELATIVE_IMPORT:${targetRepo}] ${path.relative(ROOT, filePath)} illegally imports sibling path '${targetRepo}'`,
          );
        }
      }
    });
  }
  return isoViolations;
}

const FORBIDDEN_ORCHESTRATION_FRAMEWORKS = [
  "langchain",
  "@langchain/core",
  "@langchain/langgraph",
  "@langchain/openai",
  "@langchain/anthropic",
  "crewai",
  "autogen",
];

const FRAMEWORK_IMPORT_RE =
  /(?:from\s+["'](@langchain\/[^"']+|langchain(?:\/[^"']*)?|crewai|autogen)["']|import\s*\(\s*["'](@langchain\/[^"']+|langchain(?:\/[^"']*)?|crewai|autogen)["']\s*\)|require\s*\(\s*["'](@langchain\/[^"']+|langchain(?:\/[^"']*)?|crewai|autogen)["']\s*\))/g;

const DUPLICATED_CORE_PRIMITIVE_DEF_RE =
  /\b(?:export\s+)?(?:async\s+)?(?:function\s+registerStreamingBodyLimitHook|class\s+(?:_?StreamingBodyLimitMiddleware|StandardKillSwitchController|CoreShellAstGuard|CoreWorkflowJournal))\b/g;

function checkSharedFoundationAntiDrift() {
  const driftViolations = [];

  // 1. Forbid external orchestration frameworks in MeowCore, MeowHarness, and Option-B MeowFlow
  for (const repoName of ["MeowCore", "MeowHarness", "MeowFlow"]) {
    const repoRoot = path.join(ROOT, repoName);
    const pkgPath = path.join(repoRoot, "package.json");
    if (fs.existsSync(pkgPath)) {
      try {
        const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf-8"));
        for (const section of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
          const deps = pkg[section];
          if (!deps || typeof deps !== "object") continue;
          for (const depName of Object.keys(deps)) {
            const lower = depName.toLowerCase();
            if (
              lower.startsWith("@langchain/") ||
              FORBIDDEN_ORCHESTRATION_FRAMEWORKS.includes(lower)
            ) {
              driftViolations.push(
                `[FORBIDDEN_FRAMEWORK_DEP:${depName}] ${repoName}/package.json (${section}) must not depend on '${depName}'`,
              );
            }
          }
        }
      } catch {
        // ignore parse errors; verified by npm/tsc
      }
    }

    for (const sub of ["src", "tests"]) {
      const subDir = path.join(repoRoot, sub);
      if (!fs.existsSync(subDir)) continue;
      walkFiles(subDir, null, (filePath) => {
        const ext = path.extname(filePath);
        if (![".ts", ".tsx", ".js", ".mjs", ".cjs"].includes(ext)) return;
        const text = fs.readFileSync(filePath, "utf-8");
        FRAMEWORK_IMPORT_RE.lastIndex = 0;
        let m;
        while ((m = FRAMEWORK_IMPORT_RE.exec(text)) !== null) {
          const fw = m[1] || m[2] || m[3];
          driftViolations.push(
            `[FORBIDDEN_FRAMEWORK_IMPORT:${fw}] ${path.relative(ROOT, filePath)} must not import '${fw}'`,
          );
        }
      });
    }
  }

  // 2. Forbid duplicated local definitions of @meowai/core shared foundation primitives outside MeowCore
  for (const repoName of [...Object.keys(SIBLING_PACKAGES), "MeowConsole"]) {
    const srcDir = path.join(ROOT, repoName, "src");
    if (!fs.existsSync(srcDir)) continue;
    walkFiles(srcDir, null, (filePath) => {
      const ext = path.extname(filePath);
      if (![".ts", ".tsx", ".js", ".mjs", ".cjs"].includes(ext)) return;
      const text = fs.readFileSync(filePath, "utf-8");
      DUPLICATED_CORE_PRIMITIVE_DEF_RE.lastIndex = 0;
      let m;
      while ((m = DUPLICATED_CORE_PRIMITIVE_DEF_RE.exec(text)) !== null) {
        driftViolations.push(
          `[DUPLICATED_CORE_PRIMITIVE] ${path.relative(ROOT, filePath)} redefines '${m[0]}' instead of importing from @meowai/core`,
        );
      }
    });
  }

  return driftViolations;
}

function main() {
  const selfReal = path.resolve(__filename);
  const violations = [...checkSingleRepoIsolation(), ...checkSharedFoundationAntiDrift()];

  walkFiles(
    ROOT,
    (fullDir) => {
      const relDir = "/" + path.relative(ROOT, fullDir).split(path.sep).join("/");
      for (const badDir of FORBIDDEN_DIR_SUFFIXES) {
        if (relDir.endsWith(badDir)) {
          violations.push(`[FORBIDDEN_DIR] ${path.relative(ROOT, fullDir)}`);
        }
      }
    },
    (fullFile) => {
      if (path.resolve(fullFile) === selfReal) return;
      const relPosix = "/" + path.relative(ROOT, fullFile).split(path.sep).join("/");
      const relDisplay = path.relative(ROOT, fullFile);
      const ext = path.extname(fullFile);
      const base = path.basename(fullFile);

      for (const badFile of FORBIDDEN_FILE_SUFFIXES) {
        if (relPosix.endsWith(badFile)) {
          violations.push(`[FORBIDDEN_FILE] ${relDisplay}`);
        }
      }
      if (relPosix.includes("/evals/datasets/") && ext === ".jsonl") {
        violations.push(`[FORBIDDEN_DATASET] ${relDisplay}`);
      }

      if (!CHECK_EXTS.has(ext) && !CHECK_BASENAMES.has(base) && !base.startsWith(".env")) return;
      const text = fs.readFileSync(fullFile, "utf-8");
      const lines = text.split(/\r?\n/);
      for (let i = 0; i < lines.length; i += 1) {
        const m = PATTERN.exec(lines[i]);
        if (m) {
          violations.push(
            `[LEAK:${m[0]}] ${relDisplay}:${i + 1}: ${lines[i].trim().slice(0, 120)}`,
          );
        }
      }
    },
  );

  if (violations.length > 0) {
    console.error(
      `[FAIL] Strict Zero-Example Purity Gate found ${violations.length} violation(s) in MeowAI-js:`,
    );
    for (const item of violations.slice(0, 50)) {
      console.error(`  ${item}`);
    }
    process.exit(1);
  }

  console.log(
    "[OK] Strict Zero-Example & Zero-Domain-Leak Purity Gate passed " +
      "(0 example/demo dirs, 0 sample corpora/datasets, 0 cross-sibling imports, 0 domain/brand leaks across MeowAI-js)",
  );
}

main();
