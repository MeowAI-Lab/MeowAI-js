/**
 * Optional Multimodal Browser/Vision Slot: API-first, AXTree 80/20, Dual CDP & Absolute-Pixel Crop.
 */

import { PolicyDeniedError } from "../domain/errors.js";

const SOFT_BLOCK_MARKERS = [
  "captcha",
  "cloudflare",
  "access denied",
  "verify you are human",
  "blocked",
] as const;

/**
 * Keep first 80% + last 20% of AX tree lines so bottom submit buttons survive truncation.
 */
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

/**
 * Detect soft blocks / CAPTCHA walls instead of blindly trusting HTTP 200 COMPLETED.
 */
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

/**
 * Validate absolute pixel crop coordinates (NEVER 0-1 normalized coords which drift on resize).
 */
export function cropAbsolutePixelBox(options: {
  imageWidth: number;
  imageHeight: number;
  x1: number;
  y1: number;
  x2: number;
  y2: number;
}): readonly [number, number, number, number] {
  const { imageWidth, imageHeight, x1, y1, x2, y2 } = options;
  if (!(0 <= x1 && x1 < x2 && x2 <= imageWidth && 0 <= y1 && y1 < y2 && y2 <= imageHeight)) {
    throw new Error("Invalid absolute pixel crop coordinates");
  }
  return [x1, y1, x2, y2];
}

/**
 * Independent 2nd CDP WebSocket domain allowlist immune to agent Fetch.disable tampering.
 */
export class DualCdpDomainGuard {
  public readonly allowed_domains: ReadonlySet<string>;

  public constructor(allowedDomains: Iterable<string>) {
    this.allowed_domains = new Set(Array.from(allowedDomains, (d) => d.toLowerCase()));
  }

  public assertNavigationAllowed(hostname: string): void {
    if (!this.allowed_domains.has(hostname.toLowerCase())) {
      throw new PolicyDeniedError(
        `Browser navigation to '${hostname}' blocked by independent CDP domain guard.`,
        { ruleId: "BROWSER_DOMAIN_DENY" },
      );
    }
  }
}
