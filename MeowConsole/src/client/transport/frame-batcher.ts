/**
 * High-Frequency Stream Frame Batcher (Stage 5 Backpressure Guard).
 *
 * Coalesces 200+ frames/s `token_delta` & multi-subagent streams using a combined
 * 50ms time-slice + `requestAnimationFrame` schedule so React commits stay smooth
 * (~20fps max) without main-thread starvation or dropped frames.
 */

export interface FrameBatcherMetrics {
  readonly receivedFrames: number;
  readonly committedFlushes: number;
  readonly maxBatchSize: number;
}

export interface FrameBatcher<T> {
  push(item: T): void;
  flushNow(): void;
  cancel(): void;
  getMetrics(): FrameBatcherMetrics;
}

export function createFrameBatcher<T>(
  onFlush: (batch: T[]) => void,
  options?: { readonly sliceMs?: number },
): FrameBatcher<T> {
  const sliceMs = Math.max(0, options?.sliceMs ?? 50);
  let queue: T[] = [];
  let timerId: ReturnType<typeof setTimeout> | null = null;
  let rafId: number | null = null;
  let receivedFrames = 0;
  let committedFlushes = 0;
  let maxBatchSize = 0;

  const commit = () => {
    timerId = null;
    rafId = null;
    if (queue.length === 0) return;
    const batch = queue;
    queue = [];
    committedFlushes += 1;
    if (batch.length > maxBatchSize) {
      maxBatchSize = batch.length;
    }
    onFlush(batch);
  };

  const scheduleCommit = () => {
    if (timerId !== null || rafId !== null) return;
    timerId = setTimeout(() => {
      timerId = null;
      if (typeof window !== "undefined" && typeof window.requestAnimationFrame === "function") {
        rafId = window.requestAnimationFrame(() => {
          commit();
        });
      } else {
        commit();
      }
    }, sliceMs);
  };

  return {
    push(item: T) {
      receivedFrames += 1;
      queue.push(item);
      scheduleCommit();
    },
    flushNow() {
      if (timerId !== null) {
        clearTimeout(timerId);
        timerId = null;
      }
      if (
        rafId !== null &&
        typeof window !== "undefined" &&
        typeof window.cancelAnimationFrame === "function"
      ) {
        window.cancelAnimationFrame(rafId);
        rafId = null;
      }
      commit();
    },
    cancel() {
      if (timerId !== null) {
        clearTimeout(timerId);
        timerId = null;
      }
      if (
        rafId !== null &&
        typeof window !== "undefined" &&
        typeof window.cancelAnimationFrame === "function"
      ) {
        window.cancelAnimationFrame(rafId);
        rafId = null;
      }
      queue = [];
    },
    getMetrics(): FrameBatcherMetrics {
      return {
        receivedFrames,
        committedFlushes,
        maxBatchSize,
      };
    },
  };
}
