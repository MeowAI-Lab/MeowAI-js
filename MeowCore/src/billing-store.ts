/**
 * Wave 4 P5: Persistent SQLite WAL FinOps Ledger Store (Exact `Rational` Arithmetic Across Restarts).
 *
 * Uses Node.js 24+ native `node:sqlite` (`DatabaseSync`).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import {
  DEFAULT_MODEL_PRICING,
  BudgetExceededError,
  UnpricedModelError,
  createBillingAttribution,
  type BillingAttribution,
  type LedgerEntry,
  type ModelPricing,
  type TeamBudgetPolicy,
} from "./billing.js";
import { utcNowIso } from "./crypto.js";
import { Rational } from "./rational.js";
import { ensureSqliteSchemaVersion } from "./schema-version.js";

interface RawPolicyRow {
  org_id: string;
  team_id: string;
  cap_num: string;
  cap_den: string;
  warn_num: string;
  warn_den: string;
  downgrade_model_id: string;
}

interface RawLedgerRow {
  entry_id: string;
  dedup_token: string | null;
  category: string;
  org_id: string;
  cost_center: string;
  team_id: string;
  project_id: string;
  user_id: string;
  harness_id: string;
  model_id: string;
  cost_num: string;
  cost_den: string;
  input_tokens: number | bigint;
  cache_read_tokens: number | bigint;
  cache_write_tokens: number | bigint;
  output_tokens: number | bigint;
  reasoning_tokens: number | bigint;
  sandbox_vcpu_seconds: number;
  sandbox_ram_gb_seconds: number;
  recorded_at: string;
}

export class SqliteTeamFinOpsStore {
  public readonly pricing: Record<string, ModelPricing>;
  private readonly db: DatabaseSync;

  public constructor(
    sqlitePath = ":memory:",
    options: { pricing?: Record<string, ModelPricing> } = {},
  ) {
    this.pricing = { ...(options.pricing ?? DEFAULT_MODEL_PRICING) };
    if (sqlitePath !== ":memory:") {
      fs.mkdirSync(path.dirname(sqlitePath), { recursive: true });
    }
    this.db = new DatabaseSync(sqlitePath);
    this.db.exec("PRAGMA busy_timeout = 5000;");
    if (sqlitePath !== ":memory:") {
      this.db.exec("PRAGMA journal_mode = WAL;");
    }
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS team_budget_policies (
          org_id TEXT NOT NULL,
          team_id TEXT NOT NULL,
          cap_num TEXT NOT NULL,
          cap_den TEXT NOT NULL,
          warn_num TEXT NOT NULL,
          warn_den TEXT NOT NULL,
          downgrade_model_id TEXT NOT NULL,
          PRIMARY KEY (org_id, team_id)
      );
      CREATE TABLE IF NOT EXISTS finops_ledger_entries (
          entry_id TEXT PRIMARY KEY,
          dedup_token TEXT UNIQUE,
          category TEXT NOT NULL,
          org_id TEXT NOT NULL,
          cost_center TEXT NOT NULL,
          team_id TEXT NOT NULL,
          project_id TEXT NOT NULL,
          user_id TEXT NOT NULL,
          harness_id TEXT NOT NULL,
          model_id TEXT NOT NULL,
          cost_num TEXT NOT NULL,
          cost_den TEXT NOT NULL,
          input_tokens INTEGER NOT NULL DEFAULT 0,
          cache_read_tokens INTEGER NOT NULL DEFAULT 0,
          cache_write_tokens INTEGER NOT NULL DEFAULT 0,
          output_tokens INTEGER NOT NULL DEFAULT 0,
          reasoning_tokens INTEGER NOT NULL DEFAULT 0,
          sandbox_vcpu_seconds REAL NOT NULL DEFAULT 0.0,
          sandbox_ram_gb_seconds REAL NOT NULL DEFAULT 0.0,
          recorded_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_finops_org_team
          ON finops_ledger_entries(org_id, team_id);
      CREATE TABLE IF NOT EXISTS finops_reservations (
          reservation_id TEXT PRIMARY KEY,
          org_id TEXT NOT NULL,
          team_id TEXT NOT NULL,
          model_id TEXT NOT NULL,
          reserved_num TEXT NOT NULL,
          reserved_den TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'held',
          reason TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_finops_res_org_team
          ON finops_reservations(org_id, team_id, status);
    `);
    ensureSqliteSchemaVersion(this.db, {
      component: "meowcore_finops",
      expectedVersion: 1,
      description: "Team FinOps policies and exact Rational ledger entries",
    });
  }

  public close(): void {
    this.db.close();
  }

  public [Symbol.dispose](): void {
    this.close();
  }

  public setTeamBudget(policy: TeamBudgetPolicy): void {
    this.db
      .prepare(
        `
        INSERT INTO team_budget_policies (
            org_id, team_id, cap_num, cap_den, warn_num, warn_den, downgrade_model_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(org_id, team_id) DO UPDATE SET
            cap_num = excluded.cap_num,
            cap_den = excluded.cap_den,
            warn_num = excluded.warn_num,
            warn_den = excluded.warn_den,
            downgrade_model_id = excluded.downgrade_model_id
        `,
      )
      .run(
        policy.org_id,
        policy.team_id,
        policy.monthly_hard_cap_usd.numerator.toString(),
        policy.monthly_hard_cap_usd.denominator.toString(),
        policy.soft_warn_ratio.numerator.toString(),
        policy.soft_warn_ratio.denominator.toString(),
        policy.downgrade_model_id,
      );
  }

  public getTeamBudget(orgId: string, teamId: string): TeamBudgetPolicy | null {
    const row = this.db
      .prepare("SELECT * FROM team_budget_policies WHERE org_id = ? AND team_id = ?")
      .get(orgId, teamId) as RawPolicyRow | undefined;
    if (!row) return null;
    return {
      org_id: String(row.org_id),
      team_id: String(row.team_id),
      monthly_hard_cap_usd: Rational.of(BigInt(row.cap_num), BigInt(row.cap_den)),
      soft_warn_ratio: Rational.of(BigInt(row.warn_num), BigInt(row.warn_den)),
      downgrade_model_id: String(row.downgrade_model_id),
    };
  }

  public getTeamSpend(orgId: string, teamId: string): Rational {
    const rows = this.db
      .prepare("SELECT cost_num, cost_den FROM finops_ledger_entries WHERE org_id = ? AND team_id = ?")
      .all(orgId, teamId) as Array<{ cost_num: string; cost_den: string }>;
    let sum = Rational.ZERO;
    for (const r of rows) {
      sum = sum.add(Rational.of(BigInt(r.cost_num), BigInt(r.cost_den)));
    }
    return sum;
  }

  public recordLlmUsage(params: {
    attribution: BillingAttribution;
    inputUncachedTokens: number;
    cacheWriteTokens?: number;
    cacheReadTokens?: number;
    outputTokens?: number;
    reasoningTokens?: number;
    dedupToken?: string | null;
    spanKind?: string;
    enforceBudget?: boolean;
    inTransaction?: boolean;
  }): [LedgerEntry | null, boolean, string | null] {
    const spanKind = params.spanKind ?? "SERVER";
    if (spanKind.toUpperCase() !== "SERVER") {
      return [null, false, null];
    }
    const outputTokens = params.outputTokens ?? 0;
    const reasoningTokens = params.reasoningTokens ?? 0;
    if (reasoningTokens > outputTokens) {
      throw new Error(
        `BILLING_INVARIANT_VIOLATION: reasoning_tokens (${reasoningTokens}) > output_tokens (${outputTokens})`,
      );
    }
    const price = this.pricing[params.attribution.model_id];
    if (!price) {
      throw new UnpricedModelError(`UNPRICED_MODEL_FAIL_CLOSED:${params.attribution.model_id}`);
    }

    const cacheWriteTokens = params.cacheWriteTokens ?? 0;
    const cacheReadTokens = params.cacheReadTokens ?? 0;
    const cost = Rational.of(Math.max(0, params.inputUncachedTokens), 1_000_000)
      .mul(price.input_per_1m)
      .add(Rational.of(Math.max(0, cacheWriteTokens), 1_000_000).mul(price.cache_write_per_1m))
      .add(Rational.of(Math.max(0, cacheReadTokens), 1_000_000).mul(price.cache_read_per_1m))
      .add(Rational.of(Math.max(0, outputTokens), 1_000_000).mul(price.output_per_1m));

    const token = params.dedupToken || `ddp_${crypto.randomBytes(6).toString("hex")}`;
    const manageTx = !params.inTransaction;
    if (manageTx) {
      this.db.exec("BEGIN IMMEDIATE");
    }
    try {
      const existing = this.db
        .prepare("SELECT * FROM finops_ledger_entries WHERE dedup_token = ?")
        .get(token) as RawLedgerRow | undefined;
      if (existing) {
        if (manageTx) {
          this.db.exec("COMMIT");
        }
        return [SqliteTeamFinOpsStore.rowToEntry(existing), false, null];
      }

      const polRow = this.db
        .prepare("SELECT * FROM team_budget_policies WHERE org_id = ? AND team_id = ?")
        .get(params.attribution.org_id, params.attribution.team_id) as RawPolicyRow | undefined;

      let softWarn = false;
      let downgradeTo: string | null = null;
      if (polRow && (params.enforceBudget ?? true)) {
        const cap = Rational.of(BigInt(polRow.cap_num), BigInt(polRow.cap_den));
        const warnRatio = Rational.of(BigInt(polRow.warn_num), BigInt(polRow.warn_den));
        const current = this.getTeamSpend(params.attribution.org_id, params.attribution.team_id);
        const projected = current.add(cost);
        if (projected.gt(cap)) {
          throw new BudgetExceededError(
            `TEAM_BUDGET_100PCT_BLOCKED:${params.attribution.org_id}/${params.attribution.team_id} ` +
              `projected=$${projected.toNumber().toFixed(4)} > cap=$${cap.toNumber().toFixed(4)}`,
          );
        }
        if (projected.gte(cap.mul(warnRatio))) {
          softWarn = true;
          downgradeTo = String(polRow.downgrade_model_id);
        }
      }

      const entry: LedgerEntry = {
        entry_id: `led_${crypto.randomBytes(5).toString("hex")}`,
        category: "llm_tokens",
        attribution: params.attribution,
        cost_usd: cost,
        input_tokens: params.inputUncachedTokens,
        cache_read_tokens: cacheReadTokens,
        cache_write_tokens: cacheWriteTokens,
        output_tokens: outputTokens,
        reasoning_tokens: reasoningTokens,
        sandbox_vcpu_seconds: 0,
        sandbox_ram_gb_seconds: 0,
        recorded_at: utcNowIso(),
      };

      this.db
        .prepare(
          `
          INSERT INTO finops_ledger_entries (
              entry_id, dedup_token, category, org_id, cost_center, team_id,
              project_id, user_id, harness_id, model_id, cost_num, cost_den,
              input_tokens, cache_read_tokens, cache_write_tokens,
              output_tokens, reasoning_tokens, recorded_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          `,
        )
        .run(
          entry.entry_id,
          token,
          entry.category,
          params.attribution.org_id,
          params.attribution.cost_center,
          params.attribution.team_id,
          params.attribution.project_id,
          params.attribution.user_id,
          params.attribution.harness_id,
          params.attribution.model_id,
          cost.numerator.toString(),
          cost.denominator.toString(),
          params.inputUncachedTokens,
          cacheReadTokens,
          cacheWriteTokens,
          outputTokens,
          reasoningTokens,
          entry.recorded_at,
        );

      if (manageTx) {
        this.db.exec("COMMIT");
      }
      return [entry, softWarn, downgradeTo];
    } catch (err) {
      if (manageTx) {
        try {
          this.db.exec("ROLLBACK");
        } catch {
          // ignore rollback error if transaction already aborted
        }
      }
      throw err;
    }
  }

  public getTeamHeld(orgId: string, teamId: string): Rational {
    const rows = this.db
      .prepare(
        "SELECT reserved_num, reserved_den FROM finops_reservations WHERE org_id = ? AND team_id = ? AND status IN ('held', 'locked_fail_closed')",
      )
      .all(orgId, teamId) as Array<{ reserved_num: string; reserved_den: string }>;
    let sum = Rational.ZERO;
    for (const r of rows) {
      sum = sum.add(Rational.of(BigInt(r.reserved_num), BigInt(r.reserved_den)));
    }
    return sum;
  }

  public reserveBudget(params: {
    orgId: string;
    teamId: string;
    modelId: string;
    worstCaseUsd: Rational;
    reservationId?: string;
  }): { reservation_id: string; reserved_usd: Rational; status: "held" } {
    const rid = params.reservationId || `res_${crypto.randomBytes(6).toString("hex")}`;
    const now = utcNowIso();
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const pol = this.getTeamBudget(params.orgId, params.teamId);
      if (pol) {
        const committed = this.getTeamSpend(params.orgId, params.teamId);
        const held = this.getTeamHeld(params.orgId, params.teamId);
        const projected = committed.add(held).add(params.worstCaseUsd);
        if (projected.gt(pol.monthly_hard_cap_usd)) {
          throw new BudgetExceededError(
            `TEAM_RESERVATION_BLOCKED:${params.orgId}/${params.teamId} projected=$${projected.toNumber().toFixed(4)} > cap=$${pol.monthly_hard_cap_usd.toNumber().toFixed(4)}`,
          );
        }
      }
      this.db
        .prepare(
          `INSERT INTO finops_reservations (reservation_id, org_id, team_id, model_id, reserved_num, reserved_den, status, reason, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, 'held', '', ?, ?)`,
        )
        .run(
          rid,
          params.orgId,
          params.teamId,
          params.modelId,
          params.worstCaseUsd.numerator.toString(),
          params.worstCaseUsd.denominator.toString(),
          now,
          now,
        );
      this.db.exec("COMMIT");
      return { reservation_id: rid, reserved_usd: params.worstCaseUsd, status: "held" };
    } catch (err) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        // ignore
      }
      throw err;
    }
  }

  public commitReservation(params: {
    reservationId: string;
    attribution: BillingAttribution;
    inputUncachedTokens: number;
    cacheWriteTokens?: number;
    cacheReadTokens?: number;
    outputTokens?: number;
    reasoningTokens?: number;
  }): LedgerEntry | null {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const row = this.db
        .prepare(
          "SELECT status, org_id, team_id, model_id FROM finops_reservations WHERE reservation_id = ?",
        )
        .get(params.reservationId) as
        | { status: string; org_id: string; team_id: string; model_id: string }
        | undefined;
      if (!row) {
        throw new Error(`UNKNOWN_RESERVATION:${params.reservationId}`);
      }
      if (row.status !== "held") {
        this.db.exec("COMMIT");
        return null;
      }
      if (
        row.org_id !== params.attribution.org_id ||
        row.team_id !== params.attribution.team_id ||
        (row.model_id && params.attribution.model_id && row.model_id !== params.attribution.model_id)
      ) {
        throw new Error(
          `RESERVATION_CONTEXT_MISMATCH:${params.reservationId} expected=${row.org_id}/${row.team_id}/${row.model_id}`,
        );
      }
      const [entry] = this.recordLlmUsage({
        attribution: params.attribution,
        inputUncachedTokens: params.inputUncachedTokens,
        cacheWriteTokens: params.cacheWriteTokens,
        cacheReadTokens: params.cacheReadTokens,
        outputTokens: params.outputTokens,
        reasoningTokens: params.reasoningTokens,
        dedupToken: `res_commit_${params.reservationId}`,
        enforceBudget: false,
        inTransaction: true,
      });
      if (entry !== null) {
        this.db
          .prepare(
            "UPDATE finops_reservations SET status = 'committed', updated_at = ? WHERE reservation_id = ? AND status = 'held'",
          )
          .run(utcNowIso(), params.reservationId);
      }
      this.db.exec("COMMIT");
      return entry;
    } catch (err) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        // ignore
      }
      throw err;
    }
  }

  public lockReservationFailClosed(reservationId: string, reason = "upstream_timeout"): boolean {
    const res = this.db
      .prepare(
        "UPDATE finops_reservations SET status = 'locked_fail_closed', reason = ?, updated_at = ? WHERE reservation_id = ? AND status = 'held'",
      )
      .run(reason, utcNowIso(), reservationId);
    return Number(res.changes ?? 0) > 0;
  }

  public chargebackReport(options: { orgId?: string | null } = {}): Record<string, unknown> {
    const rows = (
      options.orgId == null
        ? this.db.prepare("SELECT * FROM finops_ledger_entries").all()
        : this.db.prepare("SELECT * FROM finops_ledger_entries WHERE org_id = ?").all(options.orgId)
    ) as unknown as RawLedgerRow[];

    let total = Rational.ZERO;
    const byTeam: Record<string, Rational> = {};
    const byModel: Record<string, Rational> = {};

    for (const r of rows) {
      const cost = Rational.of(BigInt(r.cost_num), BigInt(r.cost_den));
      total = total.add(cost);
      const tk = `${r.org_id}/${r.team_id}`;
      byTeam[tk] = (byTeam[tk] ?? Rational.ZERO).add(cost);
      const mk = String(r.model_id);
      byModel[mk] = (byModel[mk] ?? Rational.ZERO).add(cost);
    }

    return {
      total_usd_fraction: total.toString(),
      total_usd_float: total.toRoundedNumber(6),
      by_team_usd: Object.fromEntries(Object.entries(byTeam).map(([k, v]) => [k, v.toString()])),
      by_model_usd: Object.fromEntries(Object.entries(byModel).map(([k, v]) => [k, v.toString()])),
      entries_count: rows.length,
    };
  }

  private static rowToEntry(row: RawLedgerRow): LedgerEntry {
    const cat = row.category === "sandbox_tco" ? "sandbox_tco" : "llm_tokens";
    return {
      entry_id: String(row.entry_id),
      category: cat,
      attribution: createBillingAttribution({
        org_id: String(row.org_id),
        cost_center: String(row.cost_center),
        team_id: String(row.team_id),
        project_id: String(row.project_id),
        user_id: String(row.user_id),
        harness_id: String(row.harness_id),
        model_id: String(row.model_id),
      }),
      cost_usd: Rational.of(BigInt(row.cost_num), BigInt(row.cost_den)),
      input_tokens: Number(row.input_tokens),
      cache_read_tokens: Number(row.cache_read_tokens),
      cache_write_tokens: Number(row.cache_write_tokens),
      output_tokens: Number(row.output_tokens),
      reasoning_tokens: Number(row.reasoning_tokens),
      sandbox_vcpu_seconds: Number(row.sandbox_vcpu_seconds),
      sandbox_ram_gb_seconds: Number(row.sandbox_ram_gb_seconds),
      recorded_at: String(row.recorded_at),
    };
  }
}
