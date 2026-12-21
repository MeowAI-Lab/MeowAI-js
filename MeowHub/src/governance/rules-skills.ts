/**
 * Anti-PR-Poisoning `AGENTS.md` Loader (`git cat-file` from Trusted `baseRef`) & Skills Cache Router.
 */

import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import { isPathRelativeTo } from "@meowai/core";

const execFileAsync = promisify(execFile);

export const CODEX_AGENTS_MD_MAX_BYTES = 32 * 1024;
const SAFE_GIT_REF_RE = /^[A-Za-z0-9._/@^~-]+$/;

export interface LoadedRulesResult {
  readonly source_ref: string;
  readonly path: string;
  readonly content: string;
  readonly sha256: string;
  readonly pr_poisoning_mitigated: boolean;
  readonly within_codex_32k_budget: boolean;
}

/** Read rules from trusted `base_ref` via async `git cat-file -p --` when checking out untrusted PRs. */
export async function loadTrustedRulesFromBaseRef(
  repoDir: string,
  options: {
    rules_path?: string;
    base_ref?: string;
    is_untrusted_pr?: boolean;
  } = {},
): Promise<LoadedRulesResult> {
  const rulesPath = options.rules_path ?? "AGENTS.md";
  const baseRef = options.base_ref ?? "main";
  const isUntrustedPr = options.is_untrusted_pr ?? true;
  const resolvedRepo = path.resolve(repoDir);
  let repo = resolvedRepo;
  try {
    repo = await fs.realpath(resolvedRepo);
  } catch {
    // Non-existent repoDir fails closed below
  }

  let content = "";
  let sourceRef = baseRef;

  if (isUntrustedPr) {
    const safeRef =
      SAFE_GIT_REF_RE.test(baseRef) && !baseRef.startsWith("-") && !baseRef.includes("..");
    const safeRulesPath =
      rulesPath.length > 0 &&
      !rulesPath.startsWith("-") &&
      !rulesPath.startsWith("/") &&
      !rulesPath.includes("\0") &&
      !rulesPath.includes("\\") &&
      !rulesPath.split("/").some((seg) => seg === ".." || seg === ".");
    if (safeRef && safeRulesPath) {
      try {
        const { stdout } = await execFileAsync(
          "git",
          ["-C", repo, "cat-file", "-p", "--", `${baseRef}:${rulesPath}`],
          {
            encoding: "utf8",
            timeout: 5000,
            maxBuffer: 1024 * 1024,
          },
        );
        content = typeof stdout === "string" ? stdout : "";
      } catch {
        content = "";
      }
    }
  } else {
    sourceRef = "working_tree_trusted";
    const candidate = path.resolve(repo, rulesPath);
    try {
      const realFp = await fs.realpath(candidate);
      const st = await fs.stat(realFp);
      if (isPathRelativeTo(realFp, repo) && st.isFile()) {
        content = await fs.readFile(realFp, "utf8");
      }
    } catch {
      // Missing file, broken symlink, or ELOOP fails closed with empty content
    }
  }

  const rawBytes = Buffer.from(content, "utf8");
  return Object.freeze({
    source_ref: sourceRef,
    path: rulesPath,
    content,
    sha256: crypto.createHash("sha256").update(rawBytes).digest("hex"),
    pr_poisoning_mitigated: isUntrustedPr,
    within_codex_32k_budget: rawBytes.byteLength <= CODEX_AGENTS_MD_MAX_BYTES,
  });
}

export type KnowledgeInjectionStrategy =
  | "static_prompt_prefix_for_cache"
  | "lazy_agents_skills_catalog";

/** Apply Ch07 §7.5 Caching Paradox decision rule (avoids 87%->1% cache hit +70% cost trap). */
export function chooseKnowledgeInjectionStrategy(input: {
  sop_count: number;
  has_executable_scripts: boolean;
  high_frequency_single_turn: boolean;
}): KnowledgeInjectionStrategy {
  if (input.has_executable_scripts || input.sop_count > 12) {
    return "lazy_agents_skills_catalog";
  }
  if (input.high_frequency_single_turn && input.sop_count <= 12) {
    return "static_prompt_prefix_for_cache";
  }
  return "lazy_agents_skills_catalog";
}
