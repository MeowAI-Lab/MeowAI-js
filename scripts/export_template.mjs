#!/usr/bin/env node
/**
 * Export a standalone single-template or custom multi-template repository from MeowAI-js.
 *
 * Pure Node.js 24 standard library implementation (zero external dependencies).
 *
 * Usage:
 *   node scripts/export_template.mjs --templates MeowHarness,MeowWiki,MeowConsole --out /tmp/my-agent
 *   node scripts/export_template.mjs --templates MeowOntology,MeowConsole --out /tmp/my-ontology-app --force
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, "..");

const VALID_TEMPLATES = {
  MeowRAG: { service: "meowrag", port: 8000, backendKind: "meowrag" },
  MeowWiki: { service: "meowwiki", port: 8020, backendKind: "meowwiki" },
  MeowOntology: { service: "meowontology", port: 8050, backendKind: "meowontology" },
  MeowFlow: { service: "meowflow", port: 8010, backendKind: "meowflow" },
  MeowHarness: { service: "meowharness", port: 8090, backendKind: "meowharness" },
  MeowGate: { service: "meowgate", port: 8095, backendKind: "meowgate" },
  MeowVoice: { service: "meowvoice", port: 8030, backendKind: "meowvoice" },
  MeowHub: { service: "meowhub", port: 8040, backendKind: "meowhub" },
  MeowConsole: { service: "meowconsole", port: 3000, backendKind: null },
};

const EXCLUDED_DIRS = new Set([
  "node_modules",
  "dist",
  ".next",
  ".git",
  "coverage",
  "test-results",
  "playwright-report",
  ".meow-runtime",
]);

const EXCLUDED_FILE_EXACT = new Set([".DS_Store"]);
const EXCLUDED_FILE_EXTS = new Set([".db", ".db-wal", ".db-shm"]);

function shouldCopy(srcPath) {
  const base = path.basename(srcPath);
  if (EXCLUDED_DIRS.has(base)) {
    return false;
  }
  if (EXCLUDED_FILE_EXACT.has(base)) {
    return false;
  }
  for (const ext of EXCLUDED_FILE_EXTS) {
    if (base.endsWith(ext)) {
      return false;
    }
  }
  return true;
}

function copyTreeFiltered(srcDir, destDir) {
  fs.cpSync(srcDir, destDir, {
    recursive: true,
    filter: (src) => {
      if (src === srcDir) return true;
      return shouldCopy(src);
    },
  });
}

function renderStandaloneCompose(selected) {
  const enabledBackends = selected
    .map((t) => VALID_TEMPLATES[t].backendKind)
    .filter((k) => k !== null);

  const lines = [
    "# Auto-generated standalone docker-compose.yml by MeowAI-js scripts/export_template.mjs",
    "services:",
  ];

  for (const tmpl of selected) {
    const meta = VALID_TEMPLATES[tmpl];
    if (tmpl === "MeowConsole") {
      lines.push(
        "  meowconsole-sandbox:",
        "    build:",
        "      context: ./MeowConsole",
        "      dockerfile: Dockerfile",
        '    command: ["node", "sandbox-proxy/server.mjs"]',
        "    ports:",
        '      - "${BIND_ADDR:-127.0.0.1}:3001:3001"',
        "    environment:",
        "      MEOWCONSOLE_PROCESS_ROLE: sandbox-proxy",
        "      SANDBOX_PROXY_HOST: 0.0.0.0",
        '      SANDBOX_PROXY_PORT: "3001"',
        "      SANDBOX_ALLOWED_ANCESTORS: ${SANDBOX_ALLOWED_ANCESTORS:-http://127.0.0.1:3000 http://localhost:3000}",
        "",
        "  meowconsole:",
        "    build:",
        "      context: ./MeowConsole",
        "      dockerfile: Dockerfile",
        "      args:",
        "        NEXT_PUBLIC_SANDBOX_PROXY_ORIGIN: ${NEXT_PUBLIC_SANDBOX_PROXY_ORIGIN:-http://127.0.0.1:3001}",
        "    ports:",
        '      - "${BIND_ADDR:-127.0.0.1}:3000:3000"',
        "    environment:",
        "      NODE_ENV: ${NODE_ENV:-development}",
        "      MEOW_ENV: ${MEOW_ENV:-dev}",
        "      MEOWCONSOLE_RUNTIME_MODE: ${MEOWCONSOLE_RUNTIME_MODE:-local_demo}",
        `      MEOWCONSOLE_ENABLED_BACKENDS: \${MEOWCONSOLE_ENABLED_BACKENDS:-${enabledBackends.join(",")}}`,
        "      MEOWRAG_URL: http://meowrag:8000",
        "      MEOWWIKI_URL: http://meowwiki:8020",
        "      MEOWONTOLOGY_URL: http://meowontology:8050",
        "      MEOWFLOW_URL: http://meowflow:8010",
        "      MEOWHARNESS_URL: http://meowharness:8090",
        "      MEOWGATE_URL: http://meowgate:8095",
        "      MEOWVOICE_URL: http://meowvoice:8030",
        "      MEOWHUB_URL: http://meowhub:8040",
        "      MEOWONTOLOGY_JWT_SECRET: ${MEOWONTOLOGY_JWT_SECRET:-meowontology-dev-only-hmac-secret-change-in-production-32b}",
        "      NEXT_PUBLIC_APP_ORIGIN: ${NEXT_PUBLIC_APP_ORIGIN:-http://127.0.0.1:3000}",
        "      NEXT_PUBLIC_SANDBOX_PROXY_ORIGIN: ${NEXT_PUBLIC_SANDBOX_PROXY_ORIGIN:-http://127.0.0.1:3001}",
      );
    } else if (tmpl === "MeowHub") {
      lines.push(
        "  meowhub-proxy:",
        "    build:",
        "      context: .",
        "      dockerfile: MeowHub/Dockerfile",
        '    command: ["serve-proxy", "--host", "0.0.0.0", "--port", "8041"]',
        "    ports:",
        '      - "${BIND_ADDR:-127.0.0.1}:8041:8041"',
        "    environment:",
        "      NODE_ENV: ${NODE_ENV:-development}",
        "      MEOW_ENV: ${MEOW_ENV:-dev}",
        "      MEOW_ALLOWED_HOSTS: localhost,127.0.0.1,host.docker.internal,meowhub-proxy",
        '      MEOWHUB_HEALTH_PORT: "8041"',
        "",
        "  meowhub:",
        "    build:",
        "      context: .",
        "      dockerfile: MeowHub/Dockerfile",
        "    depends_on:",
        "      - meowhub-proxy",
        "    ports:",
        '      - "${BIND_ADDR:-127.0.0.1}:8040:8040"',
        "    environment:",
        "      NODE_ENV: ${NODE_ENV:-development}",
        "      MEOW_ENV: ${MEOW_ENV:-dev}",
        "      MEOW_ALLOWED_HOSTS: localhost,127.0.0.1,host.docker.internal,meowhub",
        "      MEOWHUB_EGRESS_PROXY_HOST: meowhub-proxy",
        '      MEOWHUB_EGRESS_PROXY_PORT: "8041"',
        "      MEOWONTOLOGY_URL: http://meowontology:8050",
        "      MEOWONTOLOGY_JWT_SECRET: ${MEOWONTOLOGY_JWT_SECRET:-meowontology-dev-only-hmac-secret-change-in-production-32b}",
      );
    } else {
      lines.push(
        `  ${meta.service}:`,
        "    build:",
        "      context: .",
        `      dockerfile: ${tmpl}/Dockerfile`,
        "    ports:",
        `      - "\${BIND_ADDR:-127.0.0.1}:${meta.port}:${meta.port}"`,
        "    environment:",
        "      NODE_ENV: ${NODE_ENV:-development}",
        "      MEOW_ENV: ${MEOW_ENV:-dev}",
        `      MEOW_ALLOWED_HOSTS: localhost,127.0.0.1,host.docker.internal,${meta.service}`,
        "      MEOWONTOLOGY_URL: http://meowontology:8050",
        "      MEOWONTOLOGY_JWT_SECRET: ${MEOWONTOLOGY_JWT_SECRET:-meowontology-dev-only-hmac-secret-change-in-production-32b}",
      );
    }
  }

  return `${lines.join("\n")}\n`;
}

function renderEnvExample(enabledBackends) {
  return [
    "NODE_ENV=development",
    "MEOW_ENV=dev",
    "MEOWCONSOLE_RUNTIME_MODE=local_demo",
    `MEOWCONSOLE_ENABLED_BACKENDS=${enabledBackends.join(",")}`,
    "MEOWONTOLOGY_URL=http://127.0.0.1:8050",
    "MEOWONTOLOGY_JWT_SECRET=meowontology-dev-only-hmac-secret-change-in-production-32b",
    "",
  ].join("\n");
}

function renderReadme(selected, needsCore) {
  const backends = selected.filter((t) => t !== "MeowConsole");
  const hasConsole = selected.includes("MeowConsole");

  const lines = [
    `# Standalone MeowAI-js Bundle (${selected.join(", ")})`,
    "",
    `Generated by \`scripts/export_template.mjs\`. Includes only the selected templates${needsCore ? " plus shared `MeowCore` (`@meowai/core`)." : "."}`,
    "",
    "## Quickstart (Docker Compose)",
    "",
    "```bash",
    "cp .env.example .env",
    "docker compose up --build",
    "```",
    "",
    "## Local Node.js 24+ Build & CI",
    "",
    "```bash",
  ];

  if (needsCore) {
    lines.push("cd MeowCore && npm ci && npm run ci && cd ..");
  }
  for (const tmpl of backends) {
    lines.push(`cd ${tmpl} && npm ci && npm run ci && cd ..`);
  }
  if (hasConsole) {
    lines.push("cd MeowConsole && npm ci && npm run dev");
  }

  lines.push("```", "");
  return lines.join("\n");
}

function exportTemplates({ templates, outDir, force }) {
  const nameMap = new Map(
    Object.keys(VALID_TEMPLATES).map((name) => [name.toLowerCase(), name]),
  );

  const canonical = [];
  for (const raw of templates) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const matched = nameMap.get(trimmed.toLowerCase());
    if (!matched) {
      throw new Error(
        `Unknown template '${raw}'. Valid templates: ${Object.keys(VALID_TEMPLATES).join(", ")}`,
      );
    }
    if (!canonical.includes(matched)) {
      canonical.push(matched);
    }
  }

  if (canonical.length === 0) {
    throw new Error("At least one template must be specified via --templates.");
  }

  const resolvedOut = path.resolve(outDir);
  if (fs.existsSync(resolvedOut)) {
    if (!force) {
      throw new Error(
        `Output directory '${resolvedOut}' already exists. Pass --force to overwrite.`,
      );
    }
    fs.rmSync(resolvedOut, { recursive: true, force: true });
  }
  fs.mkdirSync(resolvedOut, { recursive: true });

  // Always include MeowCore when any Node/TS backend template is selected
  const needsCore = canonical.some((t) => t !== "MeowConsole");
  if (needsCore) {
    copyTreeFiltered(path.join(ROOT_DIR, "MeowCore"), path.join(resolvedOut, "MeowCore"));
  }

  for (const tmpl of canonical) {
    copyTreeFiltered(path.join(ROOT_DIR, tmpl), path.join(resolvedOut, tmpl));
  }

  const enabledBackends = canonical
    .map((t) => VALID_TEMPLATES[t].backendKind)
    .filter((k) => k !== null);

  fs.writeFileSync(
    path.join(resolvedOut, "docker-compose.yml"),
    renderStandaloneCompose(canonical),
    "utf-8",
  );
  fs.writeFileSync(
    path.join(resolvedOut, ".env.example"),
    renderEnvExample(enabledBackends),
    "utf-8",
  );
  fs.writeFileSync(
    path.join(resolvedOut, "README.md"),
    renderReadme(canonical, needsCore),
    "utf-8",
  );

  return { resolvedOut, canonical, needsCore, enabledBackends };
}

function printUsage() {
  console.log(
    [
      "Usage: node scripts/export_template.mjs --templates <T1,T2,...> --out <dir> [--force]",
      "",
      "Options:",
      "  --templates  Comma-separated template names (e.g. MeowHarness,MeowWiki,MeowConsole)",
      "  --out        Target output directory",
      "  --force      Overwrite target output directory if it already exists",
      "  --help       Show this help message",
      "",
      `Valid templates: ${Object.keys(VALID_TEMPLATES).join(", ")}`,
    ].join("\n"),
  );
}

function main() {
  let parsed;
  try {
    parsed = parseArgs({
      args: process.argv.slice(2),
      strict: true,
      options: {
        templates: { type: "string" },
        out: { type: "string" },
        force: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
    });
  } catch (err) {
    console.error(`[export_template] ERROR: ${err.message}`);
    printUsage();
    process.exit(1);
  }

  if (parsed.values.help) {
    printUsage();
    process.exit(0);
  }

  if (!parsed.values.templates || !parsed.values.out) {
    console.error("[export_template] ERROR: Both --templates and --out are required.");
    printUsage();
    process.exit(1);
  }

  try {
    const result = exportTemplates({
      templates: parsed.values.templates.split(","),
      outDir: parsed.values.out,
      force: Boolean(parsed.values.force),
    });
    console.log(
      `[export_template] Exported standalone bundle (${result.canonical.join(", ")}) to: ${result.resolvedOut}`,
    );
  } catch (err) {
    console.error(`[export_template] ERROR: ${err.message}`);
    process.exit(1);
  }
}

main();
