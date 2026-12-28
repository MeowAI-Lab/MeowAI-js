/**
 * Bi-Temporal Ontology Support (`valid_at` / `invalid_at` / `expired_at` / `git_commit_sha`),
 * Point-in-Time `as_of` Filtering, and `InvalidationAgent` for Dynamic Single-Valued Links.
 */

import type { LinkType, ObjectLink } from "./domain/models.js";

export interface TemporalRecord {
  valid_at?: string | null;
  invalid_at?: string | null;
  expired_at?: string | null;
  git_commit_sha?: string | null;
}

export function parseTemporalMs(val: string | Date | null | undefined): number | null {
  if (val === undefined || val === null) return null;
  if (val instanceof Date) {
    const ms = val.getTime();
    return Number.isFinite(ms) ? ms : null;
  }
  const trimmed = val.trim();
  if (!trimmed) return null;
  const ms = Date.parse(trimmed);
  return Number.isFinite(ms) ? ms : null;
}

/**
 * Checks whether a bi-temporal record is valid at a given point-in-time `asOf`.
 * If `asOf` is omitted/null, checks whether the record is currently active (not invalidated and not expired).
 */
export function isActiveAt(
  record: TemporalRecord,
  asOf?: string | Date | null,
): boolean {
  const validMs = parseTemporalMs(record.valid_at);
  const invalidMs = parseTemporalMs(record.invalid_at);
  const expiredMs = parseTemporalMs(record.expired_at);

  if (asOf === undefined || asOf === null) {
    if (invalidMs !== null) {
      return false;
    }
    if (expiredMs !== null && expiredMs <= Date.now()) {
      return false;
    }
    return true;
  }

  const targetMs = parseTemporalMs(asOf);
  if (targetMs === null) {
    return true;
  }
  if (validMs !== null && targetMs < validMs) {
    return false;
  }
  if (invalidMs !== null && targetMs >= invalidMs) {
    return false;
  }
  if (expiredMs !== null && targetMs >= expiredMs) {
    return false;
  }
  return true;
}

export interface InvalidationResult {
  invalidatedLinks: ObjectLink[];
  conflictCount: number;
  effectiveAt: string;
}

/**
 * Automatically invalidates conflicting active `dynamic` single-valued edges
 * instead of throwing cardinality errors, preserving full historical lineage for `as_of` queries.
 */
export class InvalidationAgent {
  public resolveDynamicConflicts(
    linkType: LinkType,
    incomingLink: ObjectLink,
    existingLinks: Iterable<ObjectLink>,
    nowIso: string = new Date().toISOString(),
  ): InvalidationResult {
    if (linkType.temporality !== "dynamic") {
      return { invalidatedLinks: [], conflictCount: 0, effectiveAt: nowIso };
    }

    const effectiveAt = incomingLink.valid_at ?? nowIso;
    const invalidatedLinks: ObjectLink[] = [];

    for (const existing of existingLinks) {
      if (existing.link_id === incomingLink.link_id) continue;
      if (existing.link_name !== incomingLink.link_name) continue;
      if (!isActiveAt(existing, null)) continue;

      const sourceConflict =
        (linkType.cardinality === "1:1" || linkType.cardinality === "N:1") &&
        existing.source_id === incomingLink.source_id;
      const targetConflict =
        (linkType.cardinality === "1:1" || linkType.cardinality === "1:N") &&
        existing.target_id === incomingLink.target_id;

      if (sourceConflict || targetConflict) {
        invalidatedLinks.push({
          ...existing,
          invalid_at: effectiveAt,
          expired_at: nowIso,
        });
      }
    }

    return {
      invalidatedLinks,
      conflictCount: invalidatedLinks.length,
      effectiveAt,
    };
  }
}
