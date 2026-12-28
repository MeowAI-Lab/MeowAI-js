/**
 * Vehicle 4B: L3 Long-Horizon Engineering Scaffolding (init.sh / features.json / progress.txt / PLANS.md)
 * & Entropy Doc-Gardening Verification (AGENTS.md <= 100 lines, GOALS.md, PROMPTS.md, PLANS.md 4 sections, relative links).
 */

import fs from "node:fs";
import path from "node:path";

import {
  EXEC_PLAN_REQUIRED_SECTIONS,
  ExecPlanDocument,
  type LongHorizonFeature,
  LongHorizonFeatureLedger,
  runInIsolatedProcessGroup,
  splitLines,
} from "@meowai/core";

export interface ScaffoldInitResult {
  readonly workspace_root: string;
  readonly files_created: readonly string[];
}

export class LongHorizonScaffolder {
  private readonly smokePassedByRoot = new Set<string>();

  public initWorkspace(
    workspaceRoot: string,
    options: {
      projectName?: string;
      smokeCommand?: string;
      features?: ReadonlyArray<{ id: string; title: string; passed?: boolean }>;
      planGoal?: string;
    } = {},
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
      const ledger = new LongHorizonFeatureLedger(featuresJson);
      const items: LongHorizonFeature[] = (
        options.features ?? [{ id: "feat-001", title: "Baseline smoke test passes", passed: false }]
      ).map((f) => ({
        feature_id: f.id,
        title: f.title,
        status: f.passed ? "passed" : "pending",
        passed: Boolean(f.passed),
        notes: "",
      }));
      ledger.writeFeatures(items);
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

    const plansMd = path.join(root, "PLANS.md");
    if (!fs.existsSync(plansMd)) {
      new ExecPlanDocument(plansMd).initialize({
        title: `${projectName} Execution Plan`,
        goal:
          options.planGoal ??
          "Incrementally verify and commit each feature after running baseline smoke tests.",
      });
      created.push("PLANS.md");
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
      this.smokePassedByRoot.delete(root);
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
    const passed = res.exit_code === 0 && !res.timed_out;
    if (passed) {
      this.smokePassedByRoot.add(root);
    } else {
      this.smokePassedByRoot.delete(root);
    }
    return {
      passed,
      exit_code: res.exit_code,
      stdout: res.stdout.trim(),
      stderr: res.stderr.trim(),
      timed_out: res.timed_out,
    };
  }

  public claimNextFeature(
    workspaceRoot: string,
    options: { featureId?: string | null } = {},
  ): LongHorizonFeature {
    const root = path.resolve(workspaceRoot);
    const ledger = new LongHorizonFeatureLedger(path.join(root, "features.json"));
    const feat = ledger.claimSingleFeature({
      bootSmokePassed: this.smokePassedByRoot.has(root),
      featureId: options.featureId ?? null,
    });
    const plansPath = path.join(root, "PLANS.md");
    if (fs.existsSync(plansPath)) {
      new ExecPlanDocument(plansPath).appendEntry(
        "Progress",
        `Claimed feature ${feat.feature_id}: ${feat.title}`,
      );
    }
    return feat;
  }

  public updateExecPlan(workspaceRoot: string, section: string, entry: string): string {
    return new ExecPlanDocument(path.join(path.resolve(workspaceRoot), "PLANS.md")).appendEntry(
      section,
      entry,
    );
  }

  public validateExecPlan(workspaceRoot: string): string[] {
    return new ExecPlanDocument(path.join(path.resolve(workspaceRoot), "PLANS.md")).validateSections();
  }

  public markFeaturePassed(
    workspaceRoot: string,
    featureId: string,
    note: string,
    options: { gitCommitted?: boolean } = {},
  ): Record<string, unknown> {
    const root = path.resolve(workspaceRoot);
    const ledger = new LongHorizonFeatureLedger(path.join(root, "features.json"));
    const res = ledger.completeFeature(featureId, {
      note,
      gitCommitted: options.gitCommitted ?? false,
    });
    fs.appendFileSync(path.join(root, "progress.txt"), `[PASS] ${featureId}: ${note}\n`, "utf8");
    const plansPath = path.join(root, "PLANS.md");
    if (fs.existsSync(plansPath)) {
      const doc = new ExecPlanDocument(plansPath);
      doc.appendEntry("Progress", `[PASS] ${featureId}: ${note}`);
      doc.appendEntry("Outcomes", `Completed ${featureId}: ${note}`);
    }
    return res;
  }
}

export interface DocGardeningReport {
  readonly workspace_root: string;
  readonly healthy: boolean;
  readonly agents_md_lines: number | null;
  readonly findings: readonly string[];
  readonly exec_plan_required_sections: readonly string[];
}

const MD_LINK_RE = /\[[^\]]+\]\(([^)\s]+)\)/g;

/**
 * Entropy doc-gardening check ensuring AGENTS.md <= 100 lines, GOALS.md & PROMPTS.md exist,
 * PLANS.md (when present or required) has all 4 dynamic sections, features.json is valid,
 * and relative markdown links resolve to existing files on disk.
 */
export function runEntropyDocGardeningCheck(
  workspaceRoot: string,
  options: { requireExecPlan?: boolean } = {},
): DocGardeningReport {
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

  const plansPath = path.join(root, "PLANS.md");
  if (fs.existsSync(plansPath) || options.requireExecPlan) {
    findings.push(...new ExecPlanDocument(plansPath).validateSections());
  }

  const featuresPath = path.join(root, "features.json");
  if (fs.existsSync(featuresPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(featuresPath, "utf8")) as unknown;
      const rows = Array.isArray(parsed)
        ? parsed
        : parsed && typeof parsed === "object" && Array.isArray((parsed as { features?: unknown }).features)
          ? ((parsed as { features: unknown[] }).features)
          : null;
      if (rows === null) {
        findings.push("INVALID_FEATURES_JSON:expected_list");
      } else {
        const active = rows.filter(
          (r) =>
            r &&
            typeof r === "object" &&
            (r as Record<string, unknown>)["status"] === "in_progress" &&
            !(r as Record<string, unknown>)["passed"],
        );
        if (active.length > 1) {
          findings.push(`MULTIPLE_IN_PROGRESS_FEATURES:${active.length}`);
        }
      }
    } catch {
      findings.push("CORRUPT_FEATURES_JSON");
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
    exec_plan_required_sections: EXEC_PLAN_REQUIRED_SECTIONS,
  };
}
