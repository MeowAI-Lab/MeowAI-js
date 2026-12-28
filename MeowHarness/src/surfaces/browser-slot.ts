/**
 * Optional Multimodal Browser/Vision Slot: API-first, AXTree 80/20, Dual CDP & Absolute-Pixel Crop.
 */

import {
  computeServerResizedSize,
  mapCropToOriginal,
  validateAbsolutePixelBox,
} from "@meowai/core";

import { PolicyDeniedError, ToolResultEnvelope } from "../domain/errors.js";
import { PermissionTier, type Principal } from "../domain/models.js";
import { type ToolProtocol, ToolSpec } from "../domain/protocols.js";

const SOFT_BLOCK_MARKERS = [
  "captcha",
  "cloudflare",
  "access denied",
  "verify you are human",
  "blocked",
] as const;

export function truncateAxTree8020(
  lines: readonly string[],
  options: { maxLines?: number } = {},
): string[] {
  const maxLines = options.maxLines ?? 100;
  if (lines.length <= maxLines) {
    return [...lines];
  }
  const head = Math.floor(maxLines * 0.8);
  const tail = Math.max(1, maxLines - head);
  return [...lines.slice(0, head), "...[AX_TRUNCATED]...", ...lines.slice(-tail)];
}

export function isRealBrowserSuccess(options: {
  htmlOrText: string;
  statusCode?: number;
}): boolean {
  if ((options.statusCode ?? 200) >= 400) {
    return false;
  }
  const low = options.htmlOrText.toLowerCase();
  return !SOFT_BLOCK_MARKERS.some((marker) => low.includes(marker));
}

export function cropAbsolutePixelBox(options: {
  imageWidth: number;
  imageHeight: number;
  x1: number;
  y1: number;
  x2: number;
  y2: number;
}): readonly [number, number, number, number] {
  return validateAbsolutePixelBox(options);
}

export function cropWithServerPrescale(options: {
  originalWidth: number;
  originalHeight: number;
  x1: number;
  y1: number;
  x2: number;
  y2: number;
  maxEdge?: number;
  maxTokens?: number;
  patchSize?: number;
}): {
  readonly resized_dims: readonly [number, number];
  readonly resized_crop_box: readonly [number, number, number, number];
  readonly original_crop_box: readonly [number, number, number, number];
} {
  const resized = computeServerResizedSize(options.originalWidth, options.originalHeight, {
    maxEdge: options.maxEdge,
    maxTokens: options.maxTokens,
    patchSize: options.patchSize,
  });
  const resizedBox = validateAbsolutePixelBox({
    imageWidth: resized[0],
    imageHeight: resized[1],
    x1: options.x1,
    y1: options.y1,
    x2: options.x2,
    y2: options.y2,
  });
  const origBox = mapCropToOriginal({
    cropBoxAbs: resizedBox,
    resizedDims: resized,
    originalDims: [options.originalWidth, options.originalHeight],
    requireIntegerPixels: true,
  });
  return {
    resized_dims: resized,
    resized_crop_box: resizedBox,
    original_crop_box: origBox,
  };
}

const VALID_DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export class DualCdpDomainGuard {
  public readonly allowed_domains: ReadonlySet<string>;

  public constructor(allowedDomains: Iterable<string>) {
    this.allowed_domains = new Set(
      Array.from(allowedDomains, (d) => DualCdpDomainGuard.normalizeRule(d)).filter(Boolean),
    );
  }

  private static isValidHostname(host: string): boolean {
    if (!host || host.length > 253 || /[\s@/:?#\\]/.test(host) || host.includes("..")) {
      return false;
    }
    const labels = host.split(".");
    return labels.every((lbl) => VALID_DNS_LABEL_RE.test(lbl));
  }

  private static normalizeRule(rule: string): string {
    const trimmed = rule.trim().toLowerCase().replace(/\.+$/, "");
    if (!trimmed) return "";
    if (trimmed.startsWith("*.")) {
      const base = trimmed.slice(2);
      return DualCdpDomainGuard.isValidHostname(base) ? `*.${base}` : "";
    }
    return DualCdpDomainGuard.isValidHostname(trimmed) ? trimmed : "";
  }

  private static normalizeHost(host: string): string {
    const trimmed = host.trim().toLowerCase().replace(/\.+$/, "");
    return DualCdpDomainGuard.isValidHostname(trimmed) ? trimmed : "";
  }

  private matches(host: string): boolean {
    for (const rule of this.allowed_domains) {
      if (rule.startsWith("*.")) {
        const suffix = rule.slice(1);
        if (host.endsWith(suffix) && host.length > suffix.length) return true;
      } else if (host === rule) {
        return true;
      }
    }
    return false;
  }

  public assertNavigationAllowed(hostname: string): void {
    const norm = DualCdpDomainGuard.normalizeHost(hostname);
    if (!norm || !this.matches(norm)) {
      throw new PolicyDeniedError(
        `Browser navigation to '${hostname}' blocked by independent CDP domain guard.`,
        { ruleId: "BROWSER_DOMAIN_DENY" },
      );
    }
  }
}

export interface BrowserNavigateResult {
  readonly url: string;
  readonly status_code: number;
  readonly html_or_text: string;
  readonly ax_tree_lines?: readonly string[];
  readonly screenshot_bytes?: Uint8Array;
}

/**
 * Pluggable browser runtime backend protocol (e.g. optional peer `playwright` or mocked test backend).
 */
export interface BrowserBackendProtocol {
  readonly backend_name: string;
  navigate(options: {
    url: string;
    timeoutMs?: number;
    signal?: AbortSignal;
  }): Promise<BrowserNavigateResult>;
  close?(): Promise<void>;
}

/**
 * Governed multimodal Browser/Vision slot tool (disabled by default via `enableBrowserSlot = false`).
 */
export class BrowserSlotTool implements ToolProtocol {
  public readonly spec = new ToolSpec({
    name: "browser_slot",
    description:
      "Governed browser/vision slot: Dual CDP domain check, optional Playwright navigation, AXTree 80/20 truncation, and absolute-pixel crop.",
    permission_tier: PermissionTier.L0_READ,
    mutates_workspace: false,
    is_egress: true,
    strict: false,
    input_schema: {
      type: "object",
      properties: {
        action: {
          type: "string",
          enum: ["check_url", "navigate", "ax_truncate", "crop"],
        },
        url: { type: "string" },
        lines: { type: "array", items: { type: "string" } },
        max_lines: { type: "integer" },
        image_width: { type: "integer" },
        image_height: { type: "integer" },
        x1: { type: "integer" },
        y1: { type: "integer" },
        x2: { type: "integer" },
        y2: { type: "integer" },
        prescale: { type: "boolean" },
      },
      required: ["action"],
      additionalProperties: false,
    },
  });

  public readonly domain_guard: DualCdpDomainGuard;
  public readonly backend: BrowserBackendProtocol | null;
  public readonly visual_window: VisualContextWindow;

  public constructor(
    options: {
      allowedDomains?: Iterable<string>;
      backend?: BrowserBackendProtocol | null;
      maxAxLines?: number;
      visualWindow?: VisualContextWindow | null;
    } = {},
  ) {
    this.domain_guard = new DualCdpDomainGuard(options.allowedDomains ?? []);
    this.backend = options.backend ?? null;
    this.visual_window =
      options.visualWindow ?? new VisualContextWindow({ maxAxLines: options.maxAxLines ?? 100 });
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
    signal?: AbortSignal;
  }): Promise<ToolResultEnvelope> {
    const action = String(options.arguments["action"] ?? "");
    if (action === "check_url" || action === "navigate") {
      const rawUrl = String(options.arguments["url"] ?? "").trim();
      let parsed: URL;
      try {
        parsed = new URL(rawUrl);
      } catch {
        return ToolResultEnvelope.failure({
          errorCode: "BROWSER_INVALID_URL",
          hint: "Provide a valid http(s) URL.",
        });
      }
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return ToolResultEnvelope.failure({
          errorCode: "BROWSER_SCHEME_DENY",
          hint: "Only http:// and https:// URLs are permitted.",
        });
      }
      this.domain_guard.assertNavigationAllowed(parsed.hostname);
      if (action === "check_url") {
        return ToolResultEnvelope.success({
          allowed: true,
          url: parsed.toString(),
          hostname: parsed.hostname,
        });
      }
      if (!this.backend) {
        return ToolResultEnvelope.failure({
          errorCode: "BROWSER_BACKEND_NOT_CONFIGURED",
          hint: "Configure a BrowserBackendProtocol (e.g. optional peer playwright) before navigating.",
        });
      }
      const nav = await this.backend.navigate({
        url: parsed.toString(),
        signal: options.signal,
      });
      const realSuccess = isRealBrowserSuccess({
        htmlOrText: nav.html_or_text,
        statusCode: nav.status_code,
      });
      const axLines = truncateAxTree8020(nav.ax_tree_lines ?? [], {
        maxLines: this.visual_window.max_ax_lines,
      });
      const obs = this.visual_window.ingest({
        frameId: `frame_${Date.now()}`,
        url: nav.url,
        summary: nav.html_or_text.slice(0, 200),
        axTreeLines: axLines,
        imageBytes: nav.screenshot_bytes,
      });
      return ToolResultEnvelope.success({
        url: nav.url,
        status_code: nav.status_code,
        real_success: realSuccess,
        ax_tree_lines: axLines,
        frame_ingested: obs !== null,
      });
    }
    if (action === "ax_truncate") {
      const rawLines = Array.isArray(options.arguments["lines"])
        ? options.arguments["lines"].map((x) => String(x))
        : [];
      const maxLines =
        typeof options.arguments["max_lines"] === "number"
          ? options.arguments["max_lines"]
          : 100;
      const truncated = truncateAxTree8020(rawLines, { maxLines });
      return ToolResultEnvelope.success({
        before_lines: rawLines.length,
        after_lines: truncated.length,
        truncated: truncated.length < rawLines.length,
        lines: truncated,
      });
    }
    if (action === "crop") {
      const w = Number(options.arguments["image_width"]);
      const h = Number(options.arguments["image_height"]);
      const x1 = Number(options.arguments["x1"]);
      const y1 = Number(options.arguments["y1"]);
      const x2 = Number(options.arguments["x2"]);
      const y2 = Number(options.arguments["y2"]);
      if (options.arguments["prescale"]) {
        return ToolResultEnvelope.success({
          mode: "prescale",
          ...cropWithServerPrescale({
            originalWidth: w,
            originalHeight: h,
            x1,
            y1,
            x2,
            y2,
          }),
        });
      }
      return ToolResultEnvelope.success({
        mode: "absolute",
        crop_box: cropAbsolutePixelBox({
          imageWidth: w,
          imageHeight: h,
          x1,
          y1,
          x2,
          y2,
        }),
      });
    }
    return ToolResultEnvelope.failure({
      errorCode: "BROWSER_UNKNOWN_ACTION",
      hint: "Supported actions: check_url, navigate, ax_truncate, crop.",
    });
  }
}

function computeVisualPhash(
  data: Uint8Array,
  options: { lumaPixels?: readonly number[] | null; bits?: number } = {},
): string {
  const bits = options.bits ?? 64;
  const seq: ArrayLike<number> =
    options.lumaPixels && options.lumaPixels.length > 0 ? options.lumaPixels : data;
  if (seq.length === 0) return "0".repeat(Math.floor(bits / 4));
  const n = seq.length;
  const buckets: number[] = [];
  for (let i = 0; i < bits; i += 1) {
    const start = Math.floor((i * n) / bits);
    const end = Math.max(start + 1, Math.floor(((i + 1) * n) / bits));
    let sum = 0;
    for (let j = start; j < end; j += 1) sum += seq[j]!;
    buckets.push(sum / (end - start));
  }
  const meanV = buckets.reduce((a, b) => a + b, 0) / buckets.length;
  let val = 0n;
  for (let i = 0; i < buckets.length; i += 1) {
    if (buckets[i]! >= meanV) val |= 1n << BigInt(i);
  }
  return val.toString(16).padStart(16, "0");
}

function visualPhashSimilarity(a: string, b: string): number {
  if (a.length !== b.length) return 0.0;
  let xorVal = BigInt(`0x${a}`) ^ BigInt(`0x${b}`);
  let diff = 0;
  while (xorVal > 0n) {
    xorVal &= xorVal - 1n;
    diff += 1;
  }
  return 1.0 - diff / Math.max(1, a.length * 4);
}

export interface VisualFrameObservation {
  readonly frame_id: string;
  readonly url: string;
  readonly summary: string;
  readonly ax_tree_lines: readonly string[];
  readonly has_raw_image: boolean;
  readonly phash: string;
  readonly image_size_bytes: number;
}

export class VisualContextWindow {
  public readonly max_raw_frames: number;
  public readonly dedup_similarity_threshold: number;
  public readonly max_ax_lines: number;
  public readonly max_evicted_summaries: number;
  private readonly window: VisualFrameObservation[] = [];
  private evictedSummaries: string[] = [];
  private lastPhash: string | null = null;
  private dedupedFrames = 0;

  public constructor(
    options: {
      maxRawFrames?: number;
      dedupSimilarityThreshold?: number;
      maxAxLines?: number;
      maxEvictedSummaries?: number;
    } = {},
  ) {
    this.max_raw_frames = Math.max(1, Math.min(4, options.maxRawFrames ?? 2));
    this.dedup_similarity_threshold = options.dedupSimilarityThreshold ?? 0.98;
    this.max_ax_lines = options.maxAxLines ?? 100;
    this.max_evicted_summaries = options.maxEvictedSummaries ?? 64;
  }

  public ingest(options: {
    frameId: string;
    url: string;
    summary: string;
    axTreeLines?: readonly string[];
    imageBytes?: Uint8Array;
    lumaPixels?: readonly number[] | null;
    requireVisual?: boolean;
  }): VisualFrameObservation | null {
    const truncatedAx = truncateAxTree8020(options.axTreeLines ?? [], {
      maxLines: this.max_ax_lines,
    });
    const imgBytes = options.imageBytes ?? new Uint8Array(0);
    const keepRawImage =
      imgBytes.length > 0 && (Boolean(options.requireVisual) || truncatedAx.length === 0);
    const phash =
      imgBytes.length > 0
        ? computeVisualPhash(imgBytes, { lumaPixels: options.lumaPixels })
        : "";

    if (
      keepRawImage &&
      this.lastPhash !== null &&
      phash &&
      visualPhashSimilarity(this.lastPhash, phash) >= this.dedup_similarity_threshold
    ) {
      this.dedupedFrames += 1;
      return null;
    }

    if (keepRawImage && this.window.length >= this.max_raw_frames) {
      const evicted = this.window.shift()!;
      this.evictedSummaries.push(
        `[${evicted.frame_id}] url=${evicted.url} summary=${evicted.summary.slice(0, 160)}`,
      );
      if (this.evictedSummaries.length > this.max_evicted_summaries) {
        this.evictedSummaries = this.evictedSummaries.slice(-this.max_evicted_summaries);
      }
    }

    const obs: VisualFrameObservation = Object.freeze({
      frame_id: options.frameId,
      url: options.url,
      summary: options.summary,
      ax_tree_lines: Object.freeze(truncatedAx),
      has_raw_image: keepRawImage,
      phash,
      image_size_bytes: keepRawImage ? imgBytes.length : 0,
    });

    if (keepRawImage) {
      this.window.push(obs);
      this.lastPhash = phash;
    } else {
      this.evictedSummaries.push(
        `[${obs.frame_id}] url=${obs.url} ax_lines=${truncatedAx.length} summary=${obs.summary.slice(0, 160)}`,
      );
      if (this.evictedSummaries.length > this.max_evicted_summaries) {
        this.evictedSummaries = this.evictedSummaries.slice(-this.max_evicted_summaries);
      }
    }
    return obs;
  }

  public get active_raw_frames(): VisualFrameObservation[] {
    return [...this.window];
  }

  public get evicted_frame_summaries(): string[] {
    return [...this.evictedSummaries];
  }

  public get deduped_frames_count(): number {
    return this.dedupedFrames;
  }
}
