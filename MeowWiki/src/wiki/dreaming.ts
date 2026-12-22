/**
 * Nightly Sleep-Time Compute `WikiDreamingEngine` (Ch 06 / Ch 12).
 */

import type { RequestContext } from "../domain/context.js";
import { MemoryWriteGate } from "../memory/write-gate.js";
import { deriveConservativeCallerAcl } from "./ingest.js";
import {
  WikiSchemaError,
  createWikiFrontmatter,
  createWikiLogEntry,
  createWikiPageRecord,
  createWikiReviewItem,
} from "./models.js";
import type { SQLiteWikiStore } from "./store.js";

export const SAFE_BIZ_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

function assertValidBizDate(raw: string): void {
  if (!SAFE_BIZ_DATE_RE.test(raw)) {
    throw new WikiSchemaError(
      `Invalid biz_date ${JSON.stringify(raw)}; expected strict YYYY-MM-DD format.`,
    );
  }
  const [y, m, d] = raw.split("-").map((part) => Number.parseInt(part, 10)) as [
    number,
    number,
    number,
  ];
  const parsed = new Date(Date.UTC(y, m - 1, d));
  if (
    parsed.getUTCFullYear() !== y ||
    parsed.getUTCMonth() + 1 !== m ||
    parsed.getUTCDate() !== d
  ) {
    throw new WikiSchemaError(`Invalid calendar biz_date: ${JSON.stringify(raw)}.`);
  }
}

function utcTodayYmd(): string {
  return new Date().toISOString().slice(0, 10);
}

export class WikiDreamingEngine {
  private readonly store: SQLiteWikiStore;
  private readonly writeGate: MemoryWriteGate;
  private readonly completedWindows = new Set<string>();
  private readonly inFlightLocks = new Map<string, Promise<void>>();
  private readonly maxCompletedWindows: number;

  public constructor(
    store: SQLiteWikiStore,
    options: { writeGate?: MemoryWriteGate | null; maxCompletedWindows?: number } = {},
  ) {
    this.store = store;
    this.writeGate = options.writeGate ?? new MemoryWriteGate();
    this.maxCompletedWindows = Math.max(32, Math.trunc(options.maxCompletedWindows ?? 2000));
  }

  private recordCompletedWindow(lockKey: string): void {
    this.completedWindows.add(lockKey);
    while (this.completedWindows.size > this.maxCompletedWindows) {
      const oldest = this.completedWindows.values().next();
      if (oldest.done) break;
      this.completedWindows.delete(oldest.value);
    }
  }

  private async runSerializedWindow<T>(lockKey: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.inFlightLocks.get(lockKey) ?? Promise.resolve();
    let release!: () => void;
    const current = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tail = prev.then(() => current);
    this.inFlightLocks.set(lockKey, tail);
    await prev;
    try {
      return await fn();
    } finally {
      release();
      if (this.inFlightLocks.get(lockKey) === tail) {
        this.inFlightLocks.delete(lockKey);
      }
    }
  }

  public async runNightlyDream(
    ctx: RequestContext,
    options: {
      sessionNotes: readonly string[];
      bizDate?: string | null;
      dryRun?: boolean;
      aclRoles?: readonly string[] | null;
    },
  ): Promise<Record<string, unknown>> {
    const window = options.bizDate || utcTodayYmd();
    assertValidBizDate(window);
    const dryRun = options.dryRun ?? true;
    const lockKey = `${ctx.tenant_id}\0${window}`;

    return this.runSerializedWindow(lockKey, async () => {
      const slug = `syntheses/dream-${window}`;
      if (!dryRun) {
        const existingDream = await this.store.getPage(ctx, slug);
        if (this.completedWindows.has(lockKey) || existingDream !== null) {
          this.recordCompletedWindow(lockKey);
          return {
            biz_date: window,
            dry_run: false,
            action: "skipped_already_completed_window",
            accepted_notes: 0,
            rejected_notes: 0,
          };
        }
      }

      const resolvedAclRoles = deriveConservativeCallerAcl(ctx, options.aclRoles);
      const existingPages = await this.store.listPages(ctx);
      const existingSlugs = existingPages.map((p) => p.frontmatter.slug);

      const accepted: string[] = [];
      let rejected = 0;
      for (const note of options.sessionNotes) {
        const decision = await this.writeGate.evaluate(note, { scope: "app:" });
        if (decision.allowed && decision.cleaned_content) {
          accepted.push(decision.cleaned_content);
        } else {
          rejected += 1;
        }
      }

      if (accepted.length === 0) {
        return {
          biz_date: window,
          dry_run: dryRun,
          action: "noop_no_durable_notes",
          accepted_notes: 0,
          rejected_notes: rejected,
          existing_wiki_pages: existingSlugs.length,
        };
      }

      const body =
        `# 夜间知识蒸馏提案 (${window})\n\n` +
        "## 蒸馏要点 ([inferred] — 待知识主理人审阅)\n" +
        `${accepted.map((item) => `- [inferred] ${item}`).join("\n")}\n`;

      if (dryRun) {
        return {
          biz_date: window,
          dry_run: true,
          action: "dry_run_preview",
          proposed_slug: slug,
          accepted_notes: accepted.length,
          rejected_notes: rejected,
          existing_wiki_pages: existingSlugs.length,
          preview_markdown: body,
        };
      }

      const fm = createWikiFrontmatter({
        slug,
        title: `夜间知识蒸馏提案 (${window})`,
        type: "synthesis",
        summary: `${window} 离线蒸馏 ${accepted.length} 条业务经验（待审）`,
        tags: ["dreaming", "draft"],
        status: "draft",
        confidence: "medium",
        tenant_id: ctx.tenant_id,
        acl_roles: resolvedAclRoles,
      });
      const saved = await this.store.savePage(createWikiPageRecord({ frontmatter: fm, body }), {
        reason: `nightly_dream:${window}`,
        authorId: "wiki_dreaming_agent",
        callerCtx: ctx,
      });
      const review = await this.store.createReview(
        createWikiReviewItem({
          tenant_id: ctx.tenant_id,
          kind: "dream_pr",
          slug: saved.frontmatter.slug,
          severity: "MEDIUM",
          summary: `夜间 Dreaming (${window}) 汇总 ${accepted.length} 条经验待人工 Diff 审阅`,
          diff_preview: body.slice(0, 400),
          acl_roles: fm.acl_roles,
        }),
      );
      await this.store.appendLog(
        createWikiLogEntry({
          tenant_id: ctx.tenant_id,
          operation: "dream",
          summary: `Nightly dreaming (${window}) distilled ${accepted.length} note(s) into draft PR`,
          affected_slugs: [saved.frontmatter.slug],
          acl_roles: fm.acl_roles,
        }),
      );
      this.recordCompletedWindow(lockKey);

      return {
        biz_date: window,
        dry_run: false,
        action: "draft_pr_created",
        proposed_slug: saved.frontmatter.slug,
        review_id: review.review_id,
        accepted_notes: accepted.length,
        rejected_notes: rejected,
      };
    });
  }
}
