/**
 * Stage 5 Compute Isolation: WFQ Weighted Fair Queue, Single-Tenant Inflight Cap & GPU MIG/vGPU <=8 Slices.
 */

import crypto from "node:crypto";
import { utcNowIso } from "../models.js";

export const MAX_MIG_SLICES_PER_GPU = 8;

export const STANDARD_MIG_PROFILE_SLICES: Readonly<Record<string, number>> = Object.freeze({
  "1g.10gb": 1,
  "1g.20gb": 2,
  "2g.20gb": 2,
  "3g.40gb": 4,
  "4g.40gb": 4,
  "7g.80gb": 7,
});

export class FairSchedulingDeniedError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "FairSchedulingDeniedError";
  }
}

export interface TenantQueuePolicy {
  readonly org_id: string;
  readonly weight: number;
  readonly max_inflight: number;
}

export interface QueuedTenantTask {
  readonly virtual_finish_time: number;
  readonly seq: number;
  readonly request_id: string;
  readonly org_id: string;
  readonly estimated_cost: number;
  readonly payload: Record<string, unknown>;
}

export class WeightedFairQueueScheduler {
  private readonly _defaultWeight: number;
  private readonly _defaultMaxInflight: number;
  private readonly _policies = new Map<string, TenantQueuePolicy>();
  private readonly _queue: QueuedTenantTask[] = [];
  private _virtualClock = 0;
  private readonly _lastVftByOrg = new Map<string, number>();
  private readonly _inflightByOrg = new Map<string, number>();
  private _seq = 0;

  public constructor(options: { default_weight?: number; default_max_inflight?: number } = {}) {
    this._defaultWeight = Math.max(0.1, options.default_weight ?? 1.0);
    this._defaultMaxInflight = Math.max(1, options.default_max_inflight ?? 16);
  }

  public setTenantPolicy(
    orgId: string,
    options: { weight?: number; max_inflight?: number } = {},
  ): TenantQueuePolicy {
    const weight = options.weight ?? 1.0;
    const maxInflight = options.max_inflight ?? 16;
    if (weight <= 0) throw new Error("WFQ_WEIGHT_MUST_BE_POSITIVE");
    if (maxInflight < 1) throw new Error("WFQ_MAX_INFLIGHT_MUST_BE_GE_1");
    const pol: TenantQueuePolicy = Object.freeze({
      org_id: orgId,
      weight,
      max_inflight: maxInflight,
    });
    this._policies.set(orgId, pol);
    return pol;
  }

  private policyFor(orgId: string): TenantQueuePolicy {
    return (
      this._policies.get(orgId) ?? {
        org_id: orgId,
        weight: this._defaultWeight,
        max_inflight: this._defaultMaxInflight,
      }
    );
  }

  public acquireInflightSlot(orgId: string): number {
    const pol = this.policyFor(orgId);
    const cur = this._inflightByOrg.get(orgId) ?? 0;
    if (cur >= pol.max_inflight) {
      throw new FairSchedulingDeniedError(
        `TENANT_INFLIGHT_CAP_EXCEEDED:${orgId}:${cur}/${pol.max_inflight}`,
      );
    }
    this._inflightByOrg.set(orgId, cur + 1);
    return cur + 1;
  }

  public releaseInflightSlot(orgId: string): number {
    const cur = Math.max(0, (this._inflightByOrg.get(orgId) ?? 0) - 1);
    this._inflightByOrg.set(orgId, cur);
    return cur;
  }

  public enqueue(input: {
    org_id: string;
    request_id?: string;
    estimated_cost?: number;
    payload?: Record<string, unknown>;
  }): QueuedTenantTask {
    const cost = input.estimated_cost ?? 1.0;
    if (cost <= 0) throw new Error("WFQ_ESTIMATED_COST_MUST_BE_POSITIVE");
    const pol = this.policyFor(input.org_id);
    const startVt = Math.max(this._virtualClock, this._lastVftByOrg.get(input.org_id) ?? 0);
    const vft = startVt + cost / pol.weight;
    this._lastVftByOrg.set(input.org_id, vft);
    this._seq += 1;
    const task: QueuedTenantTask = Object.freeze({
      virtual_finish_time: vft,
      seq: this._seq,
      request_id: input.request_id ?? `wfq_${crypto.randomBytes(4).toString("hex")}`,
      org_id: input.org_id,
      estimated_cost: cost,
      payload: { ...(input.payload ?? {}) },
    });
    this._queue.push(task);
    this._queue.sort((a, b) =>
      a.virtual_finish_time !== b.virtual_finish_time
        ? a.virtual_finish_time - b.virtual_finish_time
        : a.seq - b.seq,
    );
    return task;
  }

  public dequeueNext(): QueuedTenantTask | null {
    for (let i = 0; i < this._queue.length; i += 1) {
      const task = this._queue[i]!;
      const pol = this.policyFor(task.org_id);
      const cur = this._inflightByOrg.get(task.org_id) ?? 0;
      if (cur < pol.max_inflight) {
        this._queue.splice(i, 1);
        this._inflightByOrg.set(task.org_id, cur + 1);
        this._virtualClock = Math.max(this._virtualClock, task.virtual_finish_time);
        return task;
      }
    }
    return null;
  }

  public tenantInflight(orgId: string): number {
    return this._inflightByOrg.get(orgId) ?? 0;
  }

  public queueDepth(): number {
    return this._queue.length;
  }
}

export interface MigSliceAllocation {
  readonly allocation_id: string;
  readonly gpu_id: string;
  readonly org_id: string;
  readonly profile: string;
  readonly slices: number;
  readonly allocated_at: string;
}

export class GpuMigSliceAllocator {
  private readonly _gpuCapacity = new Map<string, number>();
  private readonly _allocations = new Map<string, MigSliceAllocation>();

  public registerGpu(gpuId: string, maxSlices = 7): void {
    if (maxSlices < 1 || maxSlices > MAX_MIG_SLICES_PER_GPU) {
      throw new Error(
        `GPU_MIG_SLICE_LIMIT_VIOLATION:max_slices=${maxSlices} must be in [1, ${MAX_MIG_SLICES_PER_GPU}]`,
      );
    }
    this._gpuCapacity.set(gpuId, maxSlices);
  }

  public allocateSlice(input: {
    gpu_id: string;
    org_id: string;
    profile?: string;
    slices?: number;
  }): MigSliceAllocation {
    const profile = input.profile ?? "1g.10gb";
    const reqSlices = input.slices ?? STANDARD_MIG_PROFILE_SLICES[profile] ?? 1;
    if (reqSlices < 1 || reqSlices > MAX_MIG_SLICES_PER_GPU) {
      throw new Error(`INVALID_MIG_SLICE_COUNT:${reqSlices}`);
    }
    const cap = this._gpuCapacity.get(input.gpu_id);
    if (cap === undefined) {
      throw new Error(`UNKNOWN_GPU_DEVICE:${input.gpu_id}`);
    }
    let used = 0;
    for (const a of this._allocations.values()) {
      if (a.gpu_id === input.gpu_id) used += a.slices;
    }
    if (used + reqSlices > cap) {
      throw new FairSchedulingDeniedError(
        `GPU_MIG_CAPACITY_EXHAUSTED:${input.gpu_id}:used=${used}+req=${reqSlices}>cap=${cap}`,
      );
    }
    const alloc: MigSliceAllocation = Object.freeze({
      allocation_id: `mig_${crypto.randomBytes(5).toString("hex")}`,
      gpu_id: input.gpu_id,
      org_id: input.org_id,
      profile,
      slices: reqSlices,
      allocated_at: utcNowIso(),
    });
    this._allocations.set(alloc.allocation_id, alloc);
    return alloc;
  }

  public releaseSlice(allocationId: string): boolean {
    return this._allocations.delete(allocationId);
  }

  public verifySliceOwner(allocationId: string, orgId: string): MigSliceAllocation {
    const alloc = this._allocations.get(allocationId);
    if (!alloc) throw new Error(`UNKNOWN_MIG_ALLOCATION:${allocationId}`);
    if (alloc.org_id !== orgId) {
      throw new Error(`CROSS_TENANT_GPU_SLICE_FORBIDDEN:owner=${alloc.org_id} caller=${orgId}`);
    }
    return alloc;
  }
}
