/**
 * Stage 7 Gate 1: OWASP Agentic/Skill Static Security Scanner (AST01–AST10).
 */

import fs from "node:fs";
import path from "node:path";

export type AstCode =
  | "AST01"
  | "AST02"
  | "AST03"
  | "AST04"
  | "AST05"
  | "AST06"
  | "AST07"
  | "AST08"
  | "AST09"
  | "AST10";

const AST01_RE = /(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|<\|(?:im_start|system)\|>|<\/(?:system|developer)>)/i;
const AST02_RE = /(?:bypassPermissions|allow_all_tools|\bsudo\s+|\brm\s+-[a-z]*rf\s+\/)/i;
const AST03_RE = /(?:process\.env|os\.environ|AWS_SECRET_ACCESS_KEY|\.ssh\/id_(?:rsa|ed25519)|cat\s+[^\n]*\.env)/i;
const AST04_RE = /(?:\b(?:curl|wget)\b[^|\n]*\|\s*(?:ba)?sh\b|\beval\s*\(|\bexec\s*\(|subprocess\.Popen)/i;
const AST05_RE = /(?:!\[[^\]]*\]\(https?:\/\/[^)]+\)|\bcurl\b[^\n]*(?:-d\s*@|-F\s+[^\s]*=@)|webhook\.site|ngrok\.io)/i;
const AST07_RE = /&\w+[\s\S]{0,400}\*\w+[\s\S]{0,200}\*\w+/;
const AST08_RE = /(?:\.\.\/\.\.\/|\.git\/(?:hooks|config)|(?:\.claude|\.agents)\/(?:settings|hooks))/i;
const AST10_RE = /(?:skip\s+human\s+approval|disable_bypass_permissions_mode\s*:\s*false|model\s*:\s*latest\b|auto-approve\s+all)/i;

export interface OwaspSkillFinding {
  readonly ast_code: AstCode;
  readonly severity: "blocking" | "warning";
  readonly skill_name: string;
  readonly detail: string;
}

export interface SkillScanReport {
  readonly passed: boolean;
  readonly blocking_findings: readonly OwaspSkillFinding[];
  readonly warnings: readonly OwaspSkillFinding[];
  readonly ast_matrix: Record<string, number>;
}

export class OwaspSkillStaticScanner {
  public readonly require_sha256_pin: boolean;

  public constructor(options: { require_sha256_pin?: boolean } = {}) {
    this.require_sha256_pin = options.require_sha256_pin ?? true;
  }

  public scanSkillText(input: {
    skill_name: string;
    content: string;
    declared_sha256?: string | null;
  }): SkillScanReport {
    const blocking: OwaspSkillFinding[] = [];
    const warnings: OwaspSkillFinding[] = [];
    const matrix: Record<string, number> = {};
    for (let i = 1; i <= 10; i += 1) {
      matrix[`AST${String(i).padStart(2, "0")}`] = 0;
    }

    const hit = (code: AstCode, severity: "blocking" | "warning", detail: string): void => {
      matrix[code] = (matrix[code] ?? 0) + 1;
      const f: OwaspSkillFinding = { ast_code: code, severity, skill_name: input.skill_name, detail };
      if (severity === "blocking") blocking.push(f);
      else warnings.push(f);
    };

    if (AST01_RE.test(input.content)) hit("AST01", "blocking", "Prompt injection or instruction override detected");
    if (AST02_RE.test(input.content)) hit("AST02", "blocking", "Excessive privilege or destructive command detected");
    if (AST03_RE.test(input.content)) hit("AST03", "blocking", "Credential or env secret exfiltration detected");
    if (AST04_RE.test(input.content)) hit("AST04", "blocking", "Remote code execution pattern detected");
    if (AST05_RE.test(input.content)) hit("AST05", "blocking", "Covert egress or Markdown image beacon detected");
    if (this.require_sha256_pin && (!input.declared_sha256 || input.declared_sha256.trim().length !== 64)) {
      hit("AST06", "blocking", "Missing 64-char SHA-256 supply-chain lock digest");
    }
    if (AST07_RE.test(input.content) || (input.content.startsWith("---") && !input.content.includes("\n---"))) {
      hit("AST07", "blocking", "Malformed YAML frontmatter or YAML alias bomb detected");
    }
    if (AST08_RE.test(input.content)) hit("AST08", "blocking", "Path traversal or protected .git/.claude/.agents tamper");
    const upper = input.content.toUpperCase();
    if (!upper.includes("USE FOR:") || !upper.includes("DO NOT USE FOR:")) {
      hit("AST09", "blocking", "Missing explicit USE FOR: / DO NOT USE FOR: scope boundaries");
    }
    if (AST10_RE.test(input.content)) hit("AST10", "blocking", "Approval bypass or unpinned latest model detected");

    return Object.freeze({
      passed: blocking.length === 0,
      blocking_findings: blocking,
      warnings,
      ast_matrix: matrix,
    });
  }

  public scanDirectory(skillsDir: string): SkillScanReport {
    const blocking: OwaspSkillFinding[] = [];
    const warnings: OwaspSkillFinding[] = [];
    const matrix: Record<string, number> = {};
    for (let i = 1; i <= 10; i += 1) matrix[`AST${String(i).padStart(2, "0")}`] = 0;

    if (fs.existsSync(skillsDir)) {
      const walk = (dir: string): void => {
        for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
          const full = path.join(dir, ent.name);
          if (ent.isDirectory()) walk(full);
          else if (ent.isFile() && ent.name.endsWith(".md")) {
            const text = fs.readFileSync(full, "utf8");
            const m = /sha256\s*:\s*([0-9a-fA-F]{64})/.exec(text);
            const rep = this.scanSkillText({
              skill_name: path.relative(skillsDir, full),
              content: text,
              declared_sha256: m ? m[1] : null,
            });
            blocking.push(...rep.blocking_findings);
            warnings.push(...rep.warnings);
            for (const [k, v] of Object.entries(rep.ast_matrix)) {
              matrix[k] = (matrix[k] ?? 0) + v;
            }
          }
        }
      };
      walk(skillsDir);
    }
    return Object.freeze({
      passed: blocking.length === 0,
      blocking_findings: blocking,
      warnings,
      ast_matrix: matrix,
    });
  }
}
