/**
 * Dial-Time DNS Pinning & Full-Spectrum SSRF Defense re-exported from `@meowai/core`.
 */

export {
  DialTimeDnsPinningGuard,
  isForbiddenIp,
  type PinnedDialTarget,
  SsrfBlockedError,
  stripCrossHostRedirectHeaders,
  unwrapEmbeddedIpv4s,
} from "@meowai/core";
