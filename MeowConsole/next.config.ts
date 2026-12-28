import type { NextConfig } from "next";

const isDev = process.env.NODE_ENV !== "production";

function parseSafeSandboxOrigin(raw: string | undefined): string {
  const candidate = (raw ?? (isDev ? "http://127.0.0.1:3001" : "")).trim();
  if (!candidate) return "";
  try {
    const parsed = new URL(candidate);
    if (
      (parsed.protocol === "http:" || parsed.protocol === "https:") &&
      !parsed.username &&
      !parsed.password
    ) {
      return parsed.origin;
    }
  } catch {
    // Reject malformed sandbox proxy origin to prevent CSP directive injection
  }
  return isDev ? "http://127.0.0.1:3001" : "";
}

const sandboxOrigin = parseSafeSandboxOrigin(process.env.NEXT_PUBLIC_SANDBOX_PROXY_ORIGIN);
// Fail-closed strict image CSP by default; set NEXT_PUBLIC_STRICT_IMG_CSP=0 only for explicit legacy relaxation
const strictImgCsp = process.env.NEXT_PUBLIC_STRICT_IMG_CSP !== "0";
const allowedImgOrigins = (process.env.NEXT_PUBLIC_ALLOWED_IMG_HOSTS ?? "")
  .split(",")
  .map((h) => h.trim().toLowerCase())
  .filter((h) => /^[a-z0-9.-]+(?::\d+)?$/.test(h))
  .map((h) => `https://${h}`);

const imgSrcDirective = strictImgCsp
  ? `img-src 'self' data: blob:${allowedImgOrigins.length > 0 ? ` ${allowedImgOrigins.join(" ")}` : ""}`
  : "img-src 'self' data: blob: https:";

const sandboxToken = sandboxOrigin ? ` ${sandboxOrigin}` : "";

const cspHeader = [
  "default-src 'self'",
  "object-src 'none'",
  isDev ? "script-src 'self' 'unsafe-inline' 'unsafe-eval'" : "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline'",
  // SafeMarkdown + network-layer CSP block external images by default (allowlist via NEXT_PUBLIC_ALLOWED_IMG_HOSTS)
  imgSrcDirective,
  "font-src 'self' data:",
  isDev
    ? `connect-src 'self' ws://127.0.0.1:3000 ws://localhost:3000${sandboxToken}`
    : `connect-src 'self'${sandboxToken}`,
  `frame-src 'self'${sandboxToken}`,
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
].join("; ");

const securityHeaders = [
  { key: "Content-Security-Policy", value: cspHeader },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
  ...(!isDev
    ? [{ key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" }]
    : []),
];

const nextConfig: NextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  output: "standalone",
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: securityHeaders,
      },
    ];
  },
};

export default nextConfig;
