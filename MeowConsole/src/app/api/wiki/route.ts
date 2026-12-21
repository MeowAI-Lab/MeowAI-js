import { NextRequest, NextResponse } from "next/server";
import type { WikiWorkbenchSnapshot } from "@/shared/protocol";
import {
  attachSessionCookies,
  buildBackendAuthHeaders,
  resolvePrincipalFromRequest,
  verifyMutationSecurity,
  type SessionPrincipal,
} from "@/server/auth/session";
import { getConsoleRuntime } from "@/server/runtime";
import { parseOrCreateTraceparent } from "@/server/telemetry/otel";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type WikiPageType = "entity" | "concept" | "runbook" | "source";

function normalizePageType(raw: unknown): WikiPageType {
  if (raw === "entity" || raw === "concept" || raw === "runbook" || raw === "source") {
    return raw;
  }
  return "concept";
}

async function fetchLiveMeowWikiSnapshot(
  principal: SessionPrincipal,
  traceparent: string,
): Promise<WikiWorkbenchSnapshot | null> {
  const rawBaseUrl = (process.env.MEOWWIKI_URL ?? "").trim();
  if (!rawBaseUrl) return null;

  let baseUrl: string;
  try {
    const parsed = new URL(rawBaseUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    if (parsed.username || parsed.password) return null;
    baseUrl = parsed.toString().replace(/\/$/, "");
  } catch {
    return null;
  }

  try {
    const headers = buildBackendAuthHeaders("meowwiki", principal, traceparent);
    const [pagesRes, docmapRes] = await Promise.all([
      fetch(`${baseUrl}/v1/wiki/pages`, {
        method: "GET",
        headers,
        redirect: "error",
        signal: AbortSignal.timeout(2500),
      }),
      fetch(`${baseUrl}/v1/wiki/docmap`, {
        method: "GET",
        headers,
        redirect: "error",
        signal: AbortSignal.timeout(2500),
      }).catch(() => null),
    ]);

    if (!pagesRes.ok) return null;
    const pagesPayload = (await pagesRes.json()) as {
      pages?: Array<{
        slug?: string;
        title?: string;
        type?: string;
        summary?: string;
        line_count?: number;
        markdown?: string;
        outlinks?: string[];
        backlinks?: string[];
        human_locked?: boolean;
      }>;
    };
    const rawPages = Array.isArray(pagesPayload.pages) ? pagesPayload.pages : [];

    // Hydrate top 12 page bodies from `/v1/wiki/pages/:slug` when markdown is not already embedded
    const hydratedPages: WikiWorkbenchSnapshot["pages"] = await Promise.all(
      rawPages.slice(0, 12).map(async (p) => {
        const slug = String(p.slug ?? "").trim() || "untitled";
        const title = String(p.title ?? slug);
        const type = normalizePageType(p.type);
        let markdown = typeof p.markdown === "string" ? p.markdown : String(p.summary ?? "");
        let outlinks = Array.isArray(p.outlinks) ? p.outlinks.map(String) : [];
        let backlinks = Array.isArray(p.backlinks) ? p.backlinks.map(String) : [];
        let lineCount = typeof p.line_count === "number" ? p.line_count : markdown.split("\n").length;
        let humanLocked = Boolean(p.human_locked);

        if (!p.markdown && slug !== "untitled") {
          try {
            const detailRes = await fetch(
              `${baseUrl}/v1/wiki/pages/${encodeURIComponent(slug)}`,
              {
                method: "GET",
                headers,
                redirect: "error",
                signal: AbortSignal.timeout(1500),
              },
            );
            if (detailRes.ok) {
              const detail = (await detailRes.json()) as {
                content?: string;
                outlinks?: string[];
                backlinks?: string[];
                line_count?: number;
              };
              if (typeof detail.content === "string" && detail.content.length > 0) {
                markdown = detail.content;
                humanLocked = humanLocked || detail.content.includes("human-locked");
              }
              if (Array.isArray(detail.outlinks)) outlinks = detail.outlinks.map(String);
              if (Array.isArray(detail.backlinks)) backlinks = detail.backlinks.map(String);
              if (typeof detail.line_count === "number") lineCount = detail.line_count;
            }
          } catch {
            // Keep summary fallback for this page
          }
        }

        return {
          slug,
          title,
          type,
          humanLocked,
          lineCount,
          outlinks,
          backlinks,
          markdown,
        };
      }),
    );

    // Map optional docmap graph
    let nodes: WikiWorkbenchSnapshot["graph"]["nodes"] = [];
    let edges: WikiWorkbenchSnapshot["graph"]["edges"] = [];
    if (docmapRes && docmapRes.ok) {
      const dm = (await docmapRes.json().catch(() => null)) as {
        nodes?: Array<{ id?: string; slug?: string; label?: string; title?: string; group?: string; pagerank?: number }>;
        edges?: Array<{ from?: string; source?: string; to?: string; target?: string; weight?: number; signal?: string }>;
      } | null;
      if (dm && Array.isArray(dm.nodes)) {
        nodes = dm.nodes.map((n) => ({
          id: String(n.id ?? n.slug ?? ""),
          label: String(n.label ?? n.title ?? n.id ?? ""),
          group: String(n.group ?? "wiki"),
          pagerank: typeof n.pagerank === "number" ? n.pagerank : 0.1,
        }));
      }
      if (dm && Array.isArray(dm.edges)) {
        edges = dm.edges.map((e) => ({
          from: String(e.from ?? e.source ?? ""),
          to: String(e.to ?? e.target ?? ""),
          weight: typeof e.weight === "number" ? e.weight : 1,
          signal: String(e.signal ?? "wikilink"),
        }));
      }
    }

    // Build index tree grouped by top-level slug domain
    const byDomain = new Map<string, string[]>();
    for (const p of hydratedPages) {
      const domain = p.slug.includes("/") ? p.slug.split("/", 1)[0]! : p.type;
      const list = byDomain.get(domain) ?? [];
      list.push(p.slug);
      byDomain.set(domain, list);
    }

    return {
      lintHealthScore: 100,
      obsidianSyncStatus: `connected (live MeowWiki ${baseUrl})`,
      pages: hydratedPages,
      views: {
        mindmap:
          hydratedPages.length > 0
            ? `graph TD\n${hydratedPages
                .map((p, idx) => `  N${idx}["${p.title.replace(/"/g, "'")}"]`)
                .join("\n")}`
            : "",
        timeline: [],
        cards: hydratedPages.map((p) => ({
          term: p.title,
          definition: p.markdown.slice(0, 160),
          slug: p.slug,
        })),
        claims: [],
        indexTree: Array.from(byDomain.entries()).map(([domain, slugs]) => ({ domain, slugs })),
      },
      graph: { nodes, edges },
    };
  } catch {
    return null;
  }
}

export async function GET(req: NextRequest): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal, newlyIssuedCookie } = auth;
  const trace = parseOrCreateTraceparent(req.headers.get("traceparent"));

  const liveSnapshot = await fetchLiveMeowWikiSnapshot(principal, trace.traceparent);
  const snapshot = liveSnapshot ?? getConsoleRuntime().getWikiWorkbench(principal.tenantId);

  const res = NextResponse.json(snapshot);
  if (newlyIssuedCookie) {
    attachSessionCookies(res, newlyIssuedCookie, principal.csrfToken);
  }
  return res;
}

/** Export compiled `SKILL.md` bundle (MeowWiki knowledge-as-code export). */
export async function POST(req: NextRequest): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal } = auth;
  const sec = verifyMutationSecurity(req, principal);
  if (!sec.ok) return NextResponse.json({ error: sec.error }, { status: sec.status });

  const trace = parseOrCreateTraceparent(req.headers.get("traceparent"));
  const wb =
    (await fetchLiveMeowWikiSnapshot(principal, trace.traceparent)) ??
    getConsoleRuntime().getWikiWorkbench(principal.tenantId);

  const skillMarkdown = [
    "---",
    "name: enterprise-wiki",
    'description: "USE FOR: tenant knowledge lookup and compiled runbook reference. DO NOT USE FOR: unauthorized write mutations."',
    "---",
    "",
    "# Enterprise Compiled Wiki Skill",
    "",
    ...wb.pages.map((p) => `## [[${p.slug}|${p.title}]]\n\n${p.markdown}\n`),
  ].join("\n");

  return new NextResponse(skillMarkdown, {
    status: 200,
    headers: {
      "Content-Type": "text/markdown; charset=utf-8",
      "Content-Disposition": 'attachment; filename="enterprise-wiki-SKILL.md"',
      "Cache-Control": "no-store",
    },
  });
}
