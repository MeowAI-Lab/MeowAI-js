/**
 * 8-Encoding Streaming Secret DLP Redactor with ref-counted secret unregistration
 * so closed/offboarded session secrets are reclaimed instead of leaking unboundedly.
 */

import { EightEncodingStreamRedactor as CoreEightEncodingStreamRedactor } from "@meowai/core";

export {
  redactByokTelemetryCopy,
  scrubUrlsForLogs,
  stripInvisibleUnicode,
} from "@meowai/core";

export class EightEncodingStreamRedactor extends CoreEightEncodingStreamRedactor {
  private readonly _secretRefCounts = new Map<string, number>();
  private _delegate: CoreEightEncodingStreamRedactor;

  public constructor(secretsToGuard: readonly string[] = []) {
    super();
    this._delegate = new CoreEightEncodingStreamRedactor();
    for (const sec of secretsToGuard) {
      this.registerSecret(sec);
    }
  }

  public override registerSecret(secret: string): void {
    if (!secret || secret.length < 6) return;
    const prev = this._secretRefCounts.get(secret) ?? 0;
    this._secretRefCounts.set(secret, prev + 1);
    if (prev === 0) {
      this._delegate.registerSecret(secret);
    }
  }

  /** Decrement refcount for a registered secret and reclaim all 8-encoding variants once unused. */
  public unregisterSecret(secret: string): boolean {
    if (!secret) return false;
    const prev = this._secretRefCounts.get(secret);
    if (prev === undefined) return false;
    if (prev > 1) {
      this._secretRefCounts.set(secret, prev - 1);
      return false;
    }
    this._secretRefCounts.delete(secret);
    this._delegate = new CoreEightEncodingStreamRedactor([...this._secretRefCounts.keys()]);
    return true;
  }

  /** Batch-unregister multiple secrets, rebuilding the underlying matcher at most once. */
  public unregisterSecrets(secrets: Iterable<string>): number {
    let removed = 0;
    for (const secret of secrets) {
      if (!secret) continue;
      const prev = this._secretRefCounts.get(secret);
      if (prev === undefined) continue;
      if (prev > 1) {
        this._secretRefCounts.set(secret, prev - 1);
      } else {
        this._secretRefCounts.delete(secret);
        removed += 1;
      }
    }
    if (removed > 0) {
      this._delegate = new CoreEightEncodingStreamRedactor([...this._secretRefCounts.keys()]);
    }
    return removed;
  }

  public get trackedSecretCount(): number {
    return this._secretRefCounts.size;
  }

  public override redactText(text: string): [string, number] {
    return this._delegate.redactText(text);
  }

  public override feedChunk(chunk: string): string {
    return this._delegate.feedChunk(chunk);
  }

  public override flush(): string {
    return this._delegate.flush();
  }
}
