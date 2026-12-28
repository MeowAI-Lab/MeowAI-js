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

function getWikiBaseUrl(): string {
  return (process.env.MEOWWIKI_URL ?? "").trim() || "http://127.0.0.1:8020";
}

function stripLineNumberPrefixes(content: string): string {
  return content
    .split("\n")
    .map((line) => line.replace(/^\d+: /, ""))
    .join("\n");
}

function encodeSafeWikiSlugPath(slug: string): string {
  return slug
    .split("/")
    .filter((seg) => seg.length > 0 && seg !== "." && seg !== "..")
    .map((seg) => encodeURIComponent(seg))
    .join("/");
}

function stripMermaidFence(raw: string): string {
  const trimmed = raw.trim();
  const fenced = /^```(?:mermaid)?\s*\n([\s\S]*?)\n```$/i.exec(trimmed);
  return fenced ? fenced[1]!.trim() : trimmed;
}

async function fetchLiveMeowWikiSnapshot(
  principal: SessionPrincipal,
  traceparent: string,
): Promise<WikiWorkbenchSnapshot | null> {
  const rawBaseUrl = getWikiBaseUrl();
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
    const [pagesRes, docmapRes, mindmapRes, timelineRes, cardsRes, claimsRes] = await Promise.all([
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
      fetch(`${baseUrl}/v1/wiki/views/mindmap`, {
        method: "GET",
        headers,
        redirect: "error",
        signal: AbortSignal.timeout(2500),
      }).catch(() => null),
      fetch(`${baseUrl}/v1/wiki/views/timeline`, {
        method: "GET",
        headers,
        redirect: "error",
        signal: AbortSignal.timeout(2500),
      }).catch(() => null),
      fetch(`${baseUrl}/v1/wiki/views/cards`, {
        method: "GET",
        headers,
        redirect: "error",
        signal: AbortSignal.timeout(2500),
      }).catch(() => null),
      fetch(`${baseUrl}/v1/wiki/views/claims`, {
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
            let detailRes = await fetch(
              `${baseUrl}/v1/wiki/pages/${encodeURIComponent(slug)}`,
              {
                method: "GET",
                headers,
                redirect: "error",
                signal: AbortSignal.timeout(1500),
              },
            );
            if (!detailRes.ok && slug.includes("/")) {
              await detailRes.body?.cancel().catch(() => undefined);
              detailRes = await fetch(
                `${baseUrl}/v1/wiki/pages/${encodeSafeWikiSlugPath(slug)}`,
                {
                  method: "GET",
                  headers,
                  redirect: "error",
                  signal: AbortSignal.timeout(1500),
                },
              );
            }
            if (detailRes.ok) {
              const detail = (await detailRes.json()) as {
                content?: string;
                outlinks?: string[];
                backlinks?: string[];
                line_count?: number;
              };
              if (typeof detail.content === "string" && detail.content.length > 0) {
                markdown = stripLineNumberPrefixes(detail.content);
                humanLocked = humanLocked || markdown.includes("human-locked");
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

    // Map optional docmap graph (constructing edges from `node.out_links` & `group` from `node.type`)
    let nodes: WikiWorkbenchSnapshot["graph"]["nodes"] = [];
    const edges: WikiWorkbenchSnapshot["graph"]["edges"] = [];
    const edgeKeys = new Set<string>();
    const outLinksBySlug = new Map<string, string[]>();

    const addEdge = (from: string, to: string, weight: number, signal: string): void => {
      if (!from || !to) return;
      const key = `${from}\u0000${to}\u0000${signal}`;
      if (edgeKeys.has(key)) return;
      edgeKeys.add(key);
      edges.push({ from, to, weight, signal });
    };

    if (docmapRes && docmapRes.ok) {
      const dm = (await docmapRes.json().catch(() => null)) as {
        nodes?: Array<{
          id?: string;
          slug?: string;
          label?: string;
          title?: string;
          group?: string;
          type?: string;
          pagerank?: number;
          out_links?: string[];
          outlinks?: string[];
        }>;
        edges?: Array<{ from?: string; source?: string; to?: string; target?: string; weight?: number; signal?: string }>;
      } | null;
      if (dm && Array.isArray(dm.edges)) {
        for (const e of dm.edges) {
          addEdge(
            String(e.from ?? e.source ?? ""),
            String(e.to ?? e.target ?? ""),
            typeof e.weight === "number" ? e.weight : 1,
            String(e.signal ?? "wikilink"),
          );
        }
      }
      if (dm && Array.isArray(dm.nodes)) {
        nodes = dm.nodes.map((n) => {
          const nodeId = String(n.id ?? n.slug ?? "");
          const rawOutLinks = Array.isArray(n.out_links)
            ? n.out_links.map(String)
            : Array.isArray(n.outlinks)
              ? n.outlinks.map(String)
              : [];
          if (nodeId && rawOutLinks.length > 0) {
            outLinksBySlug.set(nodeId, rawOutLinks);
            for (const target of rawOutLinks) {
              addEdge(nodeId, target, 1, "wikilink");
            }
          }
          return {
            id: nodeId,
            label: String(n.label ?? n.title ?? nodeId),
            group: String(n.group ?? n.type ?? "wiki"),
            pagerank: typeof n.pagerank === "number" ? n.pagerank : 0.1,
          };
        });
      }
    }

    const enrichedPages = hydratedPages.map((p) => {
      if (p.outlinks.length === 0) {
        const fromDocmap = outLinksBySlug.get(p.slug);
        if (fromDocmap && fromDocmap.length > 0) {
          return { ...p, outlinks: fromDocmap };
        }
      }
      return p;
    });

    // Build index tree grouped by top-level slug domain
    const byDomain = new Map<string, string[]>();
    for (const p of enrichedPages) {
      const domain = p.slug.includes("/") ? p.slug.split("/", 1)[0]! : p.type;
      const list = byDomain.get(domain) ?? [];
      list.push(p.slug);
      byDomain.set(domain, list);
    }

    // Resolve live multi-view projections (preferring `markdown ?? mermaid ?? content` and `events ?? items ?? timeline`)
    let liveMindmap = "";
    if (mindmapRes && mindmapRes.ok) {
      const mm = (await mindmapRes.json().catch(() => null)) as Record<string, unknown> | null;
      const rawMm = mm?.markdown ?? mm?.mermaid ?? mm?.content;
      if (typeof rawMm === "string" && rawMm.trim()) {
        liveMindmap = stripMermaidFence(rawMm);
      }
    }
    if (!liveMindmap && enrichedPages.length > 0) {
      liveMindmap = `graph TD\n${enrichedPages
        .map((p, idx) => `  N${idx}["${p.title.replace(/"/g, "'")}"]`)
        .join("\n")}`;
    }

    let liveTimeline: WikiWorkbenchSnapshot["views"]["timeline"] = [];
    if (timelineRes && timelineRes.ok) {
      const tl = (await timelineRes.json().catch(() => null)) as Record<string, unknown> | null;
      const rawEvents = tl?.events ?? tl?.items ?? tl?.timeline;
      if (Array.isArray(rawEvents)) {
        liveTimeline = rawEvents
          .filter((ev): ev is Record<string, unknown> => Boolean(ev && typeof ev === "object"))
          .map((ev) => ({
            date: String(ev.updated_at ?? ev.date ?? ev.timestamp ?? ""),
            title: String(ev.title ?? ev.summary ?? ev.slug ?? "Wiki event"),
            slug: String(ev.slug ?? ""),
          }));
      }
    }

    let liveCards: WikiWorkbenchSnapshot["views"]["cards"] = [];
    if (cardsRes && cardsRes.ok) {
      const cd = (await cardsRes.json().catch(() => null)) as Record<string, unknown> | null;
      const rawCards = cd?.cards ?? cd?.items;
      if (Array.isArray(rawCards)) {
        liveCards = rawCards
          .filter((c): c is Record<string, unknown> => Boolean(c && typeof c === "object"))
          .map((c) => ({
            term: String(c.term ?? c.question ?? c.title ?? c.slug ?? ""),
            definition: String(c.definition ?? c.answer ?? c.summary ?? ""),
            slug: String(c.slug ?? ""),
          }));
      }
    }
    if (liveCards.length === 0) {
      liveCards = enrichedPages.map((p) => ({
        term: p.title,
        definition: p.markdown.slice(0, 160),
        slug: p.slug,
      }));
    }

    let liveClaims: WikiWorkbenchSnapshot["views"]["claims"] = [];
    if (claimsRes && claimsRes.ok) {
      const cl = (await claimsRes.json().catch(() => null)) as Record<string, unknown> | null;
      const rawClaims = cl?.claims ?? cl?.items;
      if (Array.isArray(rawClaims)) {
        liveClaims = rawClaims
          .filter((c): c is Record<string, unknown> => Boolean(c && typeof c === "object"))
          .map((c) => ({
            claim: String(c.claim ?? c.statement ?? c.text ?? ""),
            verified: Boolean(c.verified ?? c.supported ?? true),
            source:
              typeof c.source === "string"
                ? c.source
                : Array.isArray(c.sources) && c.sources.length > 0
                  ? String(c.sources[0])
                  : typeof c.slug === "string"
                    ? c.slug
                    : "",
          }));
      }
    }

    return {
      lintHealthScore: 100,
      obsidianSyncStatus: `connected (live MeowWiki ${baseUrl})`,
      pages: enrichedPages,
      views: {
        mindmap: liveMindmap,
        timeline: liveTimeline,
        cards: liveCards,
        claims: liveClaims,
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
