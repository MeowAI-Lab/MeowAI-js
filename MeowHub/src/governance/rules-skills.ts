/**
 * Anti-PR-Poisoning `AGENTS.md` Loader (`git cat-file` from Trusted `baseRef`) & Skills Cache Router.
 */

import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { isPathRelativeTo } from "@meowai/core";

export const CODEX_AGENTS_MD_MAX_BYTES = 32 * 1024;

export interface LoadedRulesResult {
  readonly source_ref: string;
  readonly path: string;
  readonly content: string;
  readonly sha256: string;
  readonly pr_poisoning_mitigated: boolean;
  readonly within_codex_32k_budget: boolean;
}

/** Read rules from trusted `base_ref` via `git cat-file` when checking out untrusted PRs. */
export function loadTrustedRulesFromBaseRef(
  repoDir: string,
  options: {
    rules_path?: string;
    base_ref?: string;
    is_untrusted_pr?: boolean;
  } = {},
): LoadedRulesResult {
  const rulesPath = options.rules_path ?? "AGENTS.md";
  const baseRef = options.base_ref ?? "main";
  const isUntrustedPr = options.is_untrusted_pr ?? true;
  const resolvedRepo = path.resolve(repoDir);
  let repo = resolvedRepo;
  try {
    repo = fs.realpathSync(resolvedRepo);
  } catch {
    // Non-existent repoDir fails closed below
  }

  let content = "";
  let sourceRef = baseRef;

  if (isUntrustedPr) {
    const proc = spawnSync("git", ["-C", repo, "cat-file", "-p", `${baseRef}:${rulesPath}`], {
      encoding: "utf8",
      timeout: 5000,
    });
    content = proc.status === 0 && typeof proc.stdout === "string" ? proc.stdout : "";
  } else {
    sourceRef = "working_tree_trusted";
    const candidate = path.resolve(repo, rulesPath);
    try {
      const realFp = fs.realpathSync(candidate);
      if (isPathRelativeTo(realFp, repo) && fs.statSync(realFp).isFile()) {
        content = fs.readFileSync(realFp, "utf8");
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
