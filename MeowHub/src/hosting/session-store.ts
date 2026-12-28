/**
 * Local-First `SessionStore` with Non-Fatal Async External Mirroring (S3 / PG / Redis).
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { utcNowIso } from "../models.js";
import { resolveContainedPath } from "../sandbox/fs-archive-git.js";

export interface MirrorErrorEvent {
  readonly event_type: "mirror_error";
  readonly session_id: string;
  readonly tenant_id: string;
  readonly rel_path: string;
  readonly backend: string;
  readonly error: string;
  readonly timestamp: string;
}

export interface ExternalMirrorBackendProtocol {
  readonly backend_name: string;
  putMirror(input: {
    tenant_id: string;
    session_id: string;
    rel_path: string;
    data: Buffer;
  }): Promise<void>;
  getMirror(input: {
    tenant_id: string;
    session_id: string;
    rel_path: string;
  }): Promise<Buffer | null>;
}

export class InMemoryExternalMirrorBackend implements ExternalMirrorBackendProtocol {
  public readonly backend_name: string;
  public fail_writes: boolean;
  private readonly _objects = new Map<string, Buffer>();

  public constructor(options: { backend_name?: string; fail_writes?: boolean } = {}) {
    this.backend_name = options.backend_name ?? "memory_s3_mirror";
    this.fail_writes = options.fail_writes ?? false;
  }

  private _k(tenantId: string, sessionId: string, relPath: string): string {
    return `${tenantId}::${sessionId}::${relPath}`;
  }

  public async putMirror(input: {
    tenant_id: string;
    session_id: string;
    rel_path: string;
    data: Buffer;
  }): Promise<void> {
    if (this.fail_writes) {
      throw new Error(`MIRROR_BACKEND_UNAVAILABLE:${this.backend_name}`);
    }
    this._objects.set(
      this._k(input.tenant_id, input.session_id, input.rel_path),
      Buffer.from(input.data),
    );
  }

  public async getMirror(input: {
    tenant_id: string;
    session_id: string;
    rel_path: string;
  }): Promise<Buffer | null> {
    const raw = this._objects.get(this._k(input.tenant_id, input.session_id, input.rel_path));
    return raw ? Buffer.from(raw) : null;
  }
}

export interface SessionStoreWriteReceipt {
  readonly local_path: string;
  readonly bytes_written: number;
  readonly mirror_scheduled: boolean;
  readonly mirror_backend: string;
}

export class LocalFirstMirroredSessionStore {
  public readonly local_root: string;
  public readonly mirror_backend: ExternalMirrorBackendProtocol;
  private readonly _onMirrorError: ((evt: MirrorErrorEvent) => void) | null;
  private readonly _maxErrorHistory: number;
  private readonly _mirrorErrors: MirrorErrorEvent[] = [];
  private _mirrorSuccessCount = 0;
  private readonly _pendingMirrors = new Set<Promise<void>>();

  public constructor(
    options: {
      local_root?: string | null;
      mirror_backend?: ExternalMirrorBackendProtocol;
      on_mirror_error?: (evt: MirrorErrorEvent) => void;
      max_error_history?: number;
    } = {},
  ) {
    if (options.local_root) {
      this.local_root = path.resolve(options.local_root);
      fs.mkdirSync(this.local_root, { recursive: true });
    } else {
      this.local_root = fs.mkdtempSync(path.join(os.tmpdir(), "meowhub-session-store-"));
    }
    this.mirror_backend = options.mirror_backend ?? new InMemoryExternalMirrorBackend();
    this._onMirrorError = options.on_mirror_error ?? null;
    this._maxErrorHistory = Math.max(16, options.max_error_history ?? 500);
  }

  private _safeLocalTarget(tenantId: string, sessionId: string, relPath: string): string {
    const safeTenant = tenantId.replace(/[^a-zA-Z0-9_-]/g, "_") || "default";
    const safeSession = sessionId.replace(/[^a-zA-Z0-9_-]/g, "_") || "session";
    const sessionRoot = path.resolve(this.local_root, safeTenant, safeSession);
    fs.mkdirSync(sessionRoot, { recursive: true });
    return resolveContainedPath(sessionRoot, relPath);
  }

  private _recordMirrorError(
    tenantId: string,
    sessionId: string,
    relPath: string,
    err: unknown,
  ): MirrorErrorEvent {
    const evt: MirrorErrorEvent = Object.freeze({
      event_type: "mirror_error",
      session_id: sessionId,
      tenant_id: tenantId,
      rel_path: relPath,
      backend: this.mirror_backend.backend_name,
      error: err instanceof Error ? `${err.name}: ${err.message}` : String(err),
      timestamp: utcNowIso(),
    });
    if (this._mirrorErrors.length >= this._maxErrorHistory) {
      this._mirrorErrors.shift();
    }
    this._mirrorErrors.push(evt);
    if (this._onMirrorError) {
      try {
        this._onMirrorError(evt);
      } catch {
        // Non-fatal alert hook
      }
    }
    return evt;
  }

  public writeArtifact(input: {
    tenant_id: string;
    session_id: string;
    rel_path: string;
    data: Uint8Array | Buffer;
  }): SessionStoreWriteReceipt {
    const target = this._safeLocalTarget(input.tenant_id, input.session_id, input.rel_path);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    const buf = Buffer.from(input.data);
    const tmp = `${target}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, buf);
    fs.renameSync(tmp, target);

    const task = (async () => {
      try {
        await this.mirror_backend.putMirror({
          tenant_id: input.tenant_id,
          session_id: input.session_id,
          rel_path: input.rel_path,
          data: buf,
        });
        this._mirrorSuccessCount += 1;
      } catch (err) {
        this._recordMirrorError(input.tenant_id, input.session_id, input.rel_path, err);
      }
    })();
    this._pendingMirrors.add(task);
    void task.finally(() => {
      this._pendingMirrors.delete(task);
    });

    return Object.freeze({
      local_path: target,
      bytes_written: buf.byteLength,
      mirror_scheduled: true,
      mirror_backend: this.mirror_backend.backend_name,
    });
  }

  public async readArtifact(input: {
    tenant_id: string;
    session_id: string;
    rel_path: string;
  }): Promise<Buffer | null> {
    const target = this._safeLocalTarget(input.tenant_id, input.session_id, input.rel_path);
    if (fs.existsSync(target) && fs.statSync(target).isFile()) {
      return fs.readFileSync(target);
    }
    try {
      const mirrored = await this.mirror_backend.getMirror(input);
      if (mirrored !== null) {
        fs.mkdirSync(path.dirname(target), { recursive: true });
        fs.writeFileSync(target, mirrored);
      }
      return mirrored;
    } catch (err) {
      this._recordMirrorError(input.tenant_id, input.session_id, input.rel_path, err);
      return null;
    }
  }

  public async flushMirrors(): Promise<void> {
    if (this._pendingMirrors.size > 0) {
      await Promise.allSettled(Array.from(this._pendingMirrors));
    }
  }

  public get mirror_errors(): MirrorErrorEvent[] {
    return [...this._mirrorErrors];
  }

  public get mirror_error_count(): number {
    return this._mirrorErrors.length;
  }

  public statusSnapshot(): Record<string, unknown> {
    return {
      local_root: this.local_root,
      mirror_backend: this.mirror_backend.backend_name,
      mirror_success_count: this._mirrorSuccessCount,
      mirror_error_count: this._mirrorErrors.length,
      pending_mirror_tasks: this._pendingMirrors.size,
    };
  }
}
