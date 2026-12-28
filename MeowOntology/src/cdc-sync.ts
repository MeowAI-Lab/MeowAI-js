/**
 * CDC Sync Engine (`OntologyCdcSyncEngine`) & Schema-Constrained Extractor (`SchemaConstrainedExtractor`):
 * - `content_hash` idempotency (skip identical payloads via RFC 8785 JCS SHA-256)
 * - Strictly monotonic `fencing_token` per `(tenant_id, entity_id)`
 * - Tenant-isolated Dead Letter Queue (DLQ)
 */

import { sha256JcsHex } from "@meowai/core/crypto";

import type { OntologyContext } from "./domain/context.js";
import type { ObjectInstance, ObjectType } from "./domain/models.js";

export interface CdcEvent {
  event_id: string;
  tenant_id: string;
  source_system: string;
  entity_id: string;
  type_name: string;
  display_name?: string;
  operation: "UPSERT" | "DELETE";
  fencing_token: number;
  payload: Record<string, unknown>;
  acl_roles?: string[];
  occurred_at?: string;
  git_commit_sha?: string | null;
}

export interface CdcApplyResult {
  event_id: string;
  status: "APPLIED" | "SKIPPED_IDEMPOTENT" | "REJECTED_STALE_TOKEN" | "DLQ";
  content_hash: string;
  reason?: string;
}

export interface DlqEntry {
  event_id: string;
  tenant_id: string;
  source_system: string;
  entity_id: string;
  fencing_token: number;
  error_message: string;
  raw_event: CdcEvent;
  recorded_at: string;
}

export interface CdcSink {
  upsertObject(ctx: OntologyContext, obj: ObjectInstance): ObjectInstance;
  deleteObject(ctx: OntologyContext, objectId: string): boolean;
  getObjectType?(ctx: OntologyContext, typeName: string): ObjectType | null;
}

export interface ExtractionResult {
  valid: boolean;
  extracted: Record<string, unknown>;
  dropped_fields: string[];
  errors: string[];
}

export class SchemaConstrainedExtractor {
  public extract(
    objectType: ObjectType,
    rawPayload: Record<string, unknown>,
    opts?: { strict?: boolean },
  ): ExtractionResult {
    const strict = opts?.strict ?? true;
    const extracted: Record<string, unknown> = {};
    const droppedFields: string[] = [];
    const errors: string[] = [];
    const schema = objectType.properties_schema;
    const hasSchema = Object.keys(schema).length > 0;

    for (const [key, val] of Object.entries(rawPayload)) {
      if (hasSchema && !Object.hasOwn(schema, key)) {
        if (strict) {
          droppedFields.push(key);
          continue;
        }
        extracted[key] = val;
        continue;
      }
      const expectedType = schema[key]?.trim().toLowerCase();
      if (!expectedType || val === null || val === undefined) {
        extracted[key] = val;
        continue;
      }

      if (expectedType === "string" || expectedType === "str") {
        if (typeof val === "string") extracted[key] = val;
        else if (typeof val === "number" || typeof val === "boolean") extracted[key] = String(val);
        else errors.push(`Field ${key} expects string, got ${typeof val}.`);
      } else if (
        expectedType === "number" ||
        expectedType === "float" ||
        expectedType === "double" ||
        expectedType === "int" ||
        expectedType === "integer"
      ) {
        const num = typeof val === "number" ? val : typeof val === "string" && val.trim() ? Number(val) : NaN;
        if (!Number.isFinite(num)) {
          errors.push(`Field ${key} expects finite ${expectedType}, got ${JSON.stringify(val)}.`);
        } else if ((expectedType === "int" || expectedType === "integer") && !Number.isInteger(num)) {
          errors.push(`Field ${key} expects integer, got ${num}.`);
        } else {
          extracted[key] = num;
        }
      } else if (expectedType === "boolean" || expectedType === "bool") {
        if (typeof val === "boolean") extracted[key] = val;
        else if (val === "true" || val === "false") extracted[key] = val === "true";
        else errors.push(`Field ${key} expects boolean, got ${JSON.stringify(val)}.`);
      } else {
        extracted[key] = val;
      }
    }

    return {
      valid: errors.length === 0,
      extracted,
      dropped_fields: droppedFields,
      errors,
    };
  }
}

interface EntitySyncState {
  fencingToken: number;
  contentHash: string;
}

export class OntologyCdcSyncEngine {
  private readonly stateByTenant = new Map<string, Map<string, EntitySyncState>>();
  private readonly dlqByTenant = new Map<string, DlqEntry[]>();
  private readonly extractor: SchemaConstrainedExtractor;

  public constructor(extractor?: SchemaConstrainedExtractor) {
    this.extractor = extractor ?? new SchemaConstrainedExtractor();
  }

  private getTenantState(tenantId: string): Map<string, EntitySyncState> {
    let m = this.stateByTenant.get(tenantId);
    if (!m) {
      m = new Map<string, EntitySyncState>();
      this.stateByTenant.set(tenantId, m);
    }
    return m;
  }

  private pushDlq(event: CdcEvent, errorMessage: string): void {
    let list = this.dlqByTenant.get(event.tenant_id);
    if (!list) {
      list = [];
      this.dlqByTenant.set(event.tenant_id, list);
    }
    list.push({
      event_id: event.event_id,
      tenant_id: event.tenant_id,
      source_system: event.source_system,
      entity_id: event.entity_id,
      fencing_token: event.fencing_token,
      error_message: errorMessage,
      raw_event: event,
      recorded_at: new Date().toISOString(),
    });
  }

  public getTenantDlq(tenantId: string): DlqEntry[] {
    return [...(this.dlqByTenant.get(tenantId) ?? [])];
  }

  public drainTenantDlq(tenantId: string): DlqEntry[] {
    const items = this.getTenantDlq(tenantId);
    this.dlqByTenant.delete(tenantId);
    return items;
  }

  public applyEvent(ctx: OntologyContext, sink: CdcSink, event: CdcEvent): CdcApplyResult {
    const contentHash = sha256JcsHex({
      operation: event.operation,
      type_name: event.type_name,
      display_name: event.display_name ?? event.entity_id,
      payload: event.payload,
    });

    if (event.tenant_id !== ctx.tenantId) {
      this.pushDlq(event, "Cross-tenant CDC event rejected.");
      return {
        event_id: event.event_id,
        status: "DLQ",
        content_hash: contentHash,
        reason: "Cross-tenant CDC event rejected.",
      };
    }

    if (!Number.isInteger(event.fencing_token) || event.fencing_token < 1) {
      this.pushDlq(event, "Invalid fencing_token: must be a positive integer.");
      return {
        event_id: event.event_id,
        status: "DLQ",
        content_hash: contentHash,
        reason: "Invalid fencing_token: must be a positive integer.",
      };
    }

    const tenantState = this.getTenantState(ctx.tenantId);
    const prev = tenantState.get(event.entity_id);
    if (prev) {
      if (event.fencing_token < prev.fencingToken) {
        return {
          event_id: event.event_id,
          status: "REJECTED_STALE_TOKEN",
          content_hash: contentHash,
          reason: `Stale fencing_token ${event.fencing_token} < ${prev.fencingToken}.`,
        };
      }
      if (event.fencing_token === prev.fencingToken && prev.contentHash === contentHash) {
        return {
          event_id: event.event_id,
          status: "SKIPPED_IDEMPOTENT",
          content_hash: contentHash,
          reason: "Duplicate event with identical content_hash.",
        };
      }
      if (event.fencing_token === prev.fencingToken) {
        return {
          event_id: event.event_id,
          status: "REJECTED_STALE_TOKEN",
          content_hash: contentHash,
          reason: `Non-monotonic fencing_token ${event.fencing_token} == ${prev.fencingToken}.`,
        };
      }
      if (prev.contentHash === contentHash) {
        tenantState.set(event.entity_id, {
          fencingToken: event.fencing_token,
          contentHash,
        });
        return {
          event_id: event.event_id,
          status: "SKIPPED_IDEMPOTENT",
          content_hash: contentHash,
          reason: "Identical content_hash; advanced fencing_token without write.",
        };
      }
    }

    try {
      if (event.operation === "DELETE") {
        sink.deleteObject(ctx, event.entity_id);
      } else {
        let props = event.payload;
        const ot = sink.getObjectType?.(ctx, event.type_name) ?? null;
        if (ot) {
          const ext = this.extractor.extract(ot, event.payload, { strict: true });
          if (!ext.valid) {
            throw new Error(`Schema extraction failed: ${ext.errors.join("; ")}`);
          }
          props = ext.extracted;
        }
        sink.upsertObject(ctx, {
          object_id: event.entity_id,
          tenant_id: event.tenant_id,
          type_name: event.type_name,
          display_name: event.display_name ?? event.entity_id,
          properties: props,
          acl_roles: event.acl_roles ?? ["admin"],
          version: event.fencing_token,
          updated_at: event.occurred_at ?? new Date().toISOString(),
          metadata: {
            cdc_event_id: event.event_id,
            content_hash: contentHash,
            fencing_token: event.fencing_token,
          },
          valid_at: event.occurred_at ?? new Date().toISOString(),
          source_system: event.source_system,
          git_commit_sha: event.git_commit_sha ?? null,
        });
      }

      tenantState.set(event.entity_id, {
        fencingToken: event.fencing_token,
        contentHash,
      });
      return {
        event_id: event.event_id,
        status: "APPLIED",
        content_hash: contentHash,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.pushDlq(event, msg);
      return {
        event_id: event.event_id,
        status: "DLQ",
        content_hash: contentHash,
        reason: msg,
      };
    }
  }
}
