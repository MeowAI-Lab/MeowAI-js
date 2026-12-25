/**
 * M5 Shared Foundation: Crash-Safe WorkflowJournal (fsync + torn-tail recovery + SHA-256 semantic keys),
 * deterministic Idempotency Key minting & TOCTOU drift verification.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { canonicalizeJcs, sha256JcsHex, utcNowIso } from "./crypto.js";
import { resolveContainedPath } from "./security.js";

export class ToctouDriftError extends Error {
  public readonly expectedDigest: string;
  public readonly actualDigest: string;

  public constructor(expectedDigest: string, actualDigest: string) {
    super(`TOCTOU state drift detected: expected=${expectedDigest}, actual=${actualDigest}`);
    this.name = "ToctouDriftError";
    this.expectedDigest = expectedDigest;
    this.actualDigest = actualDigest;
  }
}

export function makeIdempotencyKey(params: {
  tenantId: string;
  namespace: string;
  payload: unknown;
}): string {
  const digest = sha256JcsHex({
    tenant_id: params.tenantId,
    namespace: params.namespace,
    payload: params.payload,
  });
  return `idem_${params.namespace.replace(/[^a-zA-Z0-9_-]/g, "_")}_${digest.slice(0, 24)}`;
}

export function verifyToctouState(expectedDigest: string, currentPayload: unknown): string {
  const actual = sha256JcsHex(currentPayload);
  if (actual !== expectedDigest) {
    throw new ToctouDriftError(expectedDigest, actual);
  }
  return actual;
}

export interface JournalRecord {
  readonly semantic_key: string;
  readonly payload: Record<string, unknown>;
  readonly written_at: string;
}

export class CoreWorkflowJournal {
  public readonly journalDir: string;
  public readonly journalPath: string;

  public constructor(journalDir: string, options: { filename?: string } = {}) {
    this.journalDir = path.resolve(journalDir);
    fs.mkdirSync(this.journalDir, { recursive: true, mode: 0o700 });
    this.journalPath = resolveContainedPath(this.journalDir, options.filename ?? "workflow.journal.jsonl");
  }

  public static semanticKey(namespace: string, payload: unknown): string {
    const raw = canonicalizeJcs({ ns: namespace, payload });
    return crypto.createHash("sha256").update(raw, "utf8").digest("hex");
  }

  public append(semanticKey: string, payload: Record<string, unknown>): JournalRecord {
    const rec: JournalRecord = {
      semantic_key: semanticKey,
      payload: { ...payload },
      written_at: utcNowIso(),
    };
    const line = `${JSON.stringify(rec)}\n`;
    const fd = fs.openSync(this.journalPath, "a", 0o600);
    try {
      fs.writeSync(fd, line, undefined, "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    return rec;
  }

  public loadAll(): Map<string, Record<string, unknown>> {
    const out = new Map<string, Record<string, unknown>>();
    if (!fs.existsSync(this.journalPath)) return out;
    const raw = fs.readFileSync(this.journalPath, "utf8");
    const lines = raw.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const ln = lines[i]!.trim();
      if (!ln) continue;
      try {
        const parsed = JSON.parse(ln) as Partial<JournalRecord>;
        if (typeof parsed.semantic_key === "string" && parsed.payload && typeof parsed.payload === "object") {
          out.set(parsed.semantic_key, { ...(parsed.payload as Record<string, unknown>) });
        }
      } catch {
        // Torn-tail crash tolerance: ignore corrupt final line only
        if (i < lines.length - 1) {
          throw new Error(`CORRUPT_JOURNAL_LINE:${i + 1}`);
        }
      }
    }
    return out;
  }
}
