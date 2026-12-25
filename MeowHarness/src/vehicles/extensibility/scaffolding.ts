/**
 * Vehicle 4B: Long-Horizon Engineering Scaffolding (init.sh / features.json / progress.txt)
 * & Entropy Doc-Gardening Verification (AGENTS.md <= 100 lines, GOALS.md, PROMPTS.md, relative links).
 */

import fs from "node:fs";
import path from "node:path";

import { runInIsolatedProcessGroup, splitLines } from "@meowai/core";

export interface ScaffoldInitResult {
  readonly workspace_root: string;
  readonly files_created: readonly string[];
}

export class LongHorizonScaffolder {
  public initWorkspace(
    workspaceRoot: string,
    options: { projectName?: string; smokeCommand?: string } = {},
  ): ScaffoldInitResult {
    const root = path.resolve(workspaceRoot);
    fs.mkdirSync(root, { recursive: true });
    const projectName = options.projectName ?? path.basename(root);
    const smokeCommand = options.smokeCommand ?? "echo 'smoke-ok'";
    const created: string[] = [];

    const initSh = path.join(root, "init.sh");
    if (!fs.existsSync(initSh)) {
      fs.writeFileSync(
        initSh,
        `#!/usr/bin/env sh\nset -eu\n# Long-horizon smoke harness for ${projectName}\n${smokeCommand}\n`,
        { encoding: "utf8", mode: 0o755 },
      );
      created.push("init.sh");
    }

    const featuresJson = path.join(root, "features.json");
    if (!fs.existsSync(featuresJson)) {
      fs.writeFileSync(
        featuresJson,
        `${JSON.stringify(
          {
            project: projectName,
            features: [
              { id: "feat-001", title: "Baseline smoke test passes", passes: false },
            ],
          },
          null,
          2,
        )}\n`,
        "utf8",
      );
      created.push("features.json");
    }

    const progressTxt = path.join(root, "progress.txt");
    if (!fs.existsSync(progressTxt)) {
      fs.writeFileSync(
        progressTxt,
        `# Progress Log (${projectName})\n- Initialized long-horizon workspace scaffold.\n`,
        "utf8",
      );
      created.push("progress.txt");
    }

    return { workspace_root: root, files_created: created };
  }

  public async runSmoke(
    workspaceRoot: string,
    options: { timeoutSeconds?: number } = {},
  ): Promise<Record<string, unknown>> {
    const root = path.resolve(workspaceRoot);
    const initSh = path.join(root, "init.sh");
    if (!fs.existsSync(initSh)) {
      return {
        passed: false,
        exit_code: 1,
        stdout: "",
        stderr: "Missing init.sh; run scaffold init first.",
      };
    }
    const res = await runInIsolatedProcessGroup(["/bin/sh", initSh], {
      cwd: root,
      timeoutSeconds: options.timeoutSeconds ?? 15.0,
    });
    return {
      passed: res.exit_code === 0 && !res.timed_out,
      exit_code: res.exit_code,
      stdout: res.stdout.trim(),
      stderr: res.stderr.trim(),
      timed_out: res.timed_out,
    };
  }
}

export interface DocGardeningReport {
  readonly workspace_root: string;
  readonly healthy: boolean;
  readonly agents_md_lines: number | null;
  readonly findings: readonly string[];
}

const MD_LINK_RE = /\[[^\]]+\]\(([^)\s]+)\)/g;

/**
 * Entropy doc-gardening check ensuring AGENTS.md <= 100 lines, GOALS.md & PROMPTS.md exist,
 * and relative markdown links in constitution docs resolve to existing files on disk.
 */
export function runEntropyDocGardeningCheck(workspaceRoot: string): DocGardeningReport {
  const root = path.resolve(workspaceRoot);
  const findings: string[] = [];
  let agentsLines: number | null = null;

  const agentsPath = path.join(root, "AGENTS.md");
  if (!fs.existsSync(agentsPath)) {
    findings.push("MISSING_DOC:AGENTS.md");
  } else {
    const text = fs.readFileSync(agentsPath, "utf8");
    agentsLines = splitLines(text).length;
    if (agentsLines > 100) {
      findings.push(`AGENTS_MD_TOO_LONG:${agentsLines}>100`);
    }
  }

  for (const requiredDoc of ["GOALS.md", "PROMPTS.md"] as const) {
    const p = path.join(root, requiredDoc);
    if (!fs.existsSync(p)) {
      findings.push(`MISSING_DOC:${requiredDoc}`);
    }
  }

  for (const docName of ["AGENTS.md", "GOALS.md", "PROMPTS.md"] as const) {
    const docPath = path.join(root, docName);
    if (!fs.existsSync(docPath)) continue;
    const content = fs.readFileSync(docPath, "utf8");
    MD_LINK_RE.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = MD_LINK_RE.exec(content)) !== null) {
      const target = (match[1] ?? "").trim();
      if (
        !target ||
        target.startsWith("#") ||
        target.startsWith("http://") ||
        target.startsWith("https://") ||
        target.startsWith("mailto:")
      ) {
        continue;
      }
      const cleanRel = target.split("#")[0]!.split("?")[0]!;
      if (!cleanRel) continue;
      const resolved = path.resolve(root, cleanRel);
      if (!fs.existsSync(resolved)) {
        findings.push(`BROKEN_LINK:${docName}->${cleanRel}`);
      }
    }
  }

  return {
    workspace_root: root,
    healthy: findings.length === 0,
    agents_md_lines: agentsLines,
    findings,
  };
}
