/**
 * Unified Standalone Zero-RAG `WikiService` Facade.
 */

import { DEFAULT_TENANT_ID } from "../data/index.js";
import { RequestContext } from "../domain/context.js";
import { OptimisticLockConflictError, WikiPageNotFoundError } from "../domain/errors.js";
import type { Document } from "../domain/models.js";
import {
  ApprovalManager,
  type ApprovalTicket,
  PinnedKeyRegistry,
  type SignedReceipt,
} from "../security/approval.js";
import { RuntimeControlPlane } from "../security/kill-switch.js";
import { unifiedDiff } from "./difflib.js";
import { WikiDreamingEngine } from "./dreaming.js";
import { WikiIngestEngine } from "./ingest.js";
import { WikiLinter } from "./linter.js";
import {
  assertHumanLockedBlocksIntact,
  createRawSource,
  createWikiLogEntry,
  createWikiPageRecord,
  createWikiReviewItem,
  splitLines,
} from "./models.js";
import { WikiQueryEngine, type WikiQueryResponse } from "./query-engine.js";
import { safeUtf8Filename } from "./raw-store.js";
import { WikiSearchEngine } from "./search.js";
import { SQLiteWikiStore } from "./store.js";
import { ObsidianVaultSync } from "./vault.js";
import { verifyRewriteQuality, verifyTableRowPreservation } from "./write-guards.js";

export interface WikiContinuationEntry {
  readonly tenantId: string;
  readonly userId: string;
  readonly task: Promise<WikiQueryResponse>;
  readonly createdAt: number;
}

export interface WikiServiceOptions {
  store: SQLiteWikiStore;
  controlPlane?: RuntimeControlPlane | null;
  approvalManager?: ApprovalManager | null;
  defaultMcpCtx?: RequestContext | null;
  mcpChunkTimeoutSeconds?: number;
  continuationTtlMs?: number;
  maxContinuationTasks?: number;
}

export class WikiService {
  public readonly store: SQLiteWikiStore;
  public readonly control_plane: RuntimeControlPlane;
  public readonly approval_manager: ApprovalManager;
  public readonly ingest_engine: WikiIngestEngine;
  public readonly search_engine: WikiSearchEngine;
  public readonly query_engine: WikiQueryEngine;
  public readonly linter: WikiLinter;
  public readonly dreamer: WikiDreamingEngine;
  public readonly vault_sync: ObsidianVaultSync;
  public readonly default_mcp_ctx: RequestContext;
  public mcp_chunk_timeout_seconds: number;
  public ready = true;
  private readonly continuationTasks = new Map<string, WikiContinuationEntry>();
  private readonly proposalReviewIds = new Map<string, string>();
  private readonly continuationTtlMs: number;
  private readonly maxContinuationTasks: number;

  public constructor(options: WikiServiceOptions) {
    this.store = options.store;
    this.control_plane = options.controlPlane ?? new RuntimeControlPlane();
    this.approval_manager =
      options.approvalManager ??
      new ApprovalManager({
        registry: new PinnedKeyRegistry(),
        controlPlane: this.control_plane,
      });
    this.ingest_engine = new WikiIngestEngine(this.store);
    this.search_engine = new WikiSearchEngine(this.store);
    this.query_engine = new WikiQueryEngine({
      store: this.store,
      searchEngine: this.search_engine,
    });
    this.linter = new WikiLinter(this.store);
    this.dreamer = new WikiDreamingEngine(this.store);
    this.vault_sync = new ObsidianVaultSync(this.store);
    this.default_mcp_ctx =
      options.defaultMcpCtx ??
      new RequestContext({
        tenant_id: DEFAULT_TENANT_ID,
        user_id: "mcp_wiki_client",
        acl_roles: ["public", "engineer", "support"],
      });
    this.mcp_chunk_timeout_seconds = options.mcpChunkTimeoutSeconds ?? 50.0;
    this.continuationTtlMs = Math.max(1000, options.continuationTtlMs ?? 10 * 60 * 1000);
    this.maxContinuationTasks = Math.max(16, options.maxContinuationTasks ?? 512);
  }

  public static async createStandalone(
    options: {
      dbPath?: string;
      initialDocuments?: readonly Document[] | null;
      controlPlane?: RuntimeControlPlane | null;
      approvalManager?: ApprovalManager | null;
      mcpChunkTimeoutSeconds?: number;
    } = {},
  ): Promise<WikiService> {
    const store = new SQLiteWikiStore(options.dbPath ?? ":memory:");
    const svc = new WikiService({
      store,
      controlPlane: options.controlPlane ?? null,
      approvalManager: options.approvalManager ?? null,
      mcpChunkTimeoutSeconds: options.mcpChunkTimeoutSeconds ?? 50.0,
    });

    for (const doc of options.initialDocuments ?? []) {
      const roles = new Set([...doc.acl_roles, "public"]);
      const docCtx = new RequestContext({
        tenant_id: doc.tenant_id,
        user_id: "wiki_seeder",
        acl_roles: roles,
      });
      const raw = createRawSource({
        source_id: doc.doc_id,
        tenant_id: doc.tenant_id,
        title: doc.title,
        rel_path: `raw/sources/${safeUtf8Filename(doc.doc_id, { suffix: ".md" })}`,
        category: doc.category,
        content: doc.content,
        acl_roles: doc.acl_roles,
      });
      await svc.ingest_engine.ingestSource(docCtx, raw);
    }
    return svc;
  }

  public async proposeEdit(
    ctx: RequestContext,
    options: {
      slug: string;
      expectedVersion: number;
      patchBody: string;
      reason: string;
      idempotencyKey: string;
    },
  ): Promise<Record<string, unknown>> {
    this.control_plane.assertToolAvailable("wiki_propose_edit");
    const page = await this.store.getPage(ctx, options.slug);
    if (!page) {
      throw new WikiPageNotFoundError(options.slug);
    }
    if (page.frontmatter.version !== options.expectedVersion) {
      throw new OptimisticLockConflictError(
        `Wiki page '${options.slug}' version conflict: expected ${options.expectedVersion}, actual ${page.frontmatter.version}.`,
      );
    }
    if (page.frontmatter.locked_by_human) {
      throw new OptimisticLockConflictError(
        `Wiki page '${options.slug}' is locked_by_human=true; human override required.`,
      );
    }

    assertHumanLockedBlocksIntact({
      slug: options.slug,
      existingMarkdown: page.body,
      candidateMarkdown: options.patchBody,
      allowHumanOverride: false,
    });

    const diffLines = unifiedDiff(
      splitLines(page.body),
      splitLines(options.patchBody),
      {
        fromfile: `a/${options.slug}@v${options.expectedVersion}`,
        tofile: `b/${options.slug}@proposed`,
      },
    );
    const diffText = diffLines.join("\n").slice(0, 4000);
    const backlinks = await this.store.getBacklinks(ctx, options.slug);

    const ticket = await this.approval_manager.createTicket(ctx, {
      idempotencyKey: options.idempotencyKey,
      targetResourceId: options.slug,
      expectedVersion: options.expectedVersion,
      actionType: "wiki_propose_edit",
      payload: {
        slug: options.slug,
        patch_body: options.patchBody,
        reason: options.reason,
        blast_radius_backlinks: backlinks,
      },
    });
    const reviewCacheKey = `${ctx.tenant_id}\0${ticket.ticket_id}`;
    let reviewId = this.proposalReviewIds.get(reviewCacheKey);
    if (!reviewId) {
      const existingReviews = await this.store.listReviews(ctx, { status: null });
      const matched = existingReviews.find(
        (r) =>
          r.kind === "edit_proposal" &&
          r.slug === options.slug &&
          r.summary.includes(`(${ticket.ticket_id})`),
      );
      if (matched) {
        reviewId = matched.review_id;
      } else {
        const review = await this.store.createReview(
          createWikiReviewItem({
            tenant_id: ctx.tenant_id,
            kind: "edit_proposal",
            slug: options.slug,
            severity: "MEDIUM",
            summary: `L2 Wiki 编辑提案 (${ticket.ticket_id}): ${options.reason.slice(0, 120)}`,
            diff_preview: diffText,
            acl_roles: page.frontmatter.acl_roles,
          }),
        );
        reviewId = review.review_id;
      }
      while (this.proposalReviewIds.size >= 2000) {
        const oldest = this.proposalReviewIds.keys().next();
        if (oldest.done) break;
        this.proposalReviewIds.delete(oldest.value);
      }
      this.proposalReviewIds.set(reviewCacheKey, reviewId);
    }

    return {
      ticket_id: ticket.ticket_id,
      review_id: reviewId,
      slug: options.slug,
      expected_version: options.expectedVersion,
      payload_sha256: ticket.payload_sha256,
      blast_radius_backlinks: backlinks,
      diff_preview: diffText,
      status: ticket.status,
    };
  }

  public async resumeApprovedEdit(
    ctx: RequestContext,
    options: {
      ticketId: string;
      humanReceipt: SignedReceipt;
      agentReceipt: SignedReceipt;
    },
  ): Promise<Record<string, unknown>> {
    return this.approval_manager.resumeApproval(ctx, {
      ticketId: options.ticketId,
      humanReceipt: options.humanReceipt,
      agentReceipt: options.agentReceipt,
      getCurrentVersion: async (_tenant, slug) => {
        const page = await this.store.getPage(ctx, slug);
        return page ? page.frontmatter.version : 0;
      },
      executeWrite: async (ticket) => this.applyApprovedEdit(ctx, ticket),
    });
  }

  public async applyApprovedEdit(
    ctx: RequestContext,
    ticket: ApprovalTicket,
  ): Promise<Record<string, unknown>> {
    const slug = String(ticket.payload["slug"]);
    const patchBody = String(ticket.payload["patch_body"]);
    const reason = String(ticket.payload["reason"] ?? "approved_edit");
    const page = await this.store.getPage(ctx, slug);
    if (!page) {
      throw new WikiPageNotFoundError(slug);
    }
    verifyTableRowPreservation({
      existingMarkdown: page.body,
      candidateMarkdown: patchBody,
    });
    verifyRewriteQuality({
      candidateText: patchBody,
      sourceInputChars: Math.max(page.body.length, patchBody.length),
    });
    const updated = createWikiPageRecord({ frontmatter: page.frontmatter, body: patchBody });
    const saved = await this.store.savePage(updated, {
      expectedVersion: ticket.expected_version,
      reason: `l2_approved:${ticket.ticket_id}:${reason}`,
      authorId: ctx.user_id,
      callerCtx: ctx,
    });

    const reviewCacheKey = `${ctx.tenant_id}\0${ticket.ticket_id}`;
    let reviewId = this.proposalReviewIds.get(reviewCacheKey);
    if (!reviewId) {
      const openReviews = await this.store.listReviews(ctx, { status: "open" });
      const matched = openReviews.find(
        (r) =>
          r.kind === "edit_proposal" &&
          r.slug === slug &&
          r.summary.includes(`(${ticket.ticket_id})`),
      );
      reviewId = matched?.review_id;
    }
    if (reviewId) {
      await this.store.resolveReview(ctx, reviewId, { status: "resolved" });
      this.proposalReviewIds.delete(reviewCacheKey);
    }

    await this.store.appendLog(
      createWikiLogEntry({
        tenant_id: ctx.tenant_id,
        operation: "edit",
        summary: `Applied L2 approved edit (${ticket.ticket_id}) to '${saved.frontmatter.slug}' -> v${saved.frontmatter.version}`,
        affected_slugs: [saved.frontmatter.slug],
        acl_roles: saved.frontmatter.acl_roles,
      }),
    );

    return {
      applied: true,
      slug: saved.frontmatter.slug,
      new_version: saved.frontmatter.version,
      resolved_review_id: reviewId ?? null,
    };
  }

  private evictExpiredContinuationTasks(nowMs = Date.now()): void {
    for (const [token, entry] of this.continuationTasks.entries()) {
      if (nowMs - entry.createdAt >= this.continuationTtlMs) {
        this.continuationTasks.delete(token);
      }
    }
  }

  public registerQueryTask(
    token: string,
    task: Promise<WikiQueryResponse>,
    ctx: RequestContext = this.default_mcp_ctx,
  ): void {
    const nowMs = Date.now();
    this.evictExpiredContinuationTasks(nowMs);
    while (this.continuationTasks.size >= this.maxContinuationTasks) {
      const oldestKey = this.continuationTasks.keys().next().value;
      if (oldestKey === undefined) break;
      this.continuationTasks.delete(oldestKey);
    }
    // Attach silent handler so background query rejections never trigger unhandledRejection in Node 24+
    void task.catch(() => undefined);
    this.continuationTasks.set(token, {
      tenantId: ctx.tenant_id,
      userId: ctx.user_id,
      task,
      createdAt: nowMs,
    });
  }

  public getQueryTask(
    token: string,
    ctx: RequestContext = this.default_mcp_ctx,
  ): Promise<WikiQueryResponse> | undefined {
    this.evictExpiredContinuationTasks();
    const entry = this.continuationTasks.get(token);
    if (!entry) {
      return undefined;
    }
    if (entry.tenantId !== ctx.tenant_id || entry.userId !== ctx.user_id) {
      return undefined;
    }
    return entry.task;
  }

  public popQueryTask(
    token: string,
    ctx?: RequestContext,
  ): Promise<WikiQueryResponse> | undefined {
    this.evictExpiredContinuationTasks();
    const entry = this.continuationTasks.get(token);
    if (!entry) {
      return undefined;
    }
    if (ctx && (entry.tenantId !== ctx.tenant_id || entry.userId !== ctx.user_id)) {
      return undefined;
    }
    this.continuationTasks.delete(token);
    return entry.task;
  }

  public async shutdown(): Promise<void> {
    this.ready = false;
    this.continuationTasks.clear();
    this.proposalReviewIds.clear();
    this.store.close();
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.shutdown();
  }
}
