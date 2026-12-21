/**
 * ModelContext Handle Boundary (`wiki://N` / `raw://N`) preventing UUID leaks & handle forgery (WeKnora).
 */

const HANDLE_RE = /\b(?:wiki|raw):\/\/(\d+)\b/g;

export class ModelContextHandleRegistry {
  private readonly wikiToHandle = new Map<string, string>();
  private readonly handleToWiki = new Map<string, string>();
  private readonly rawToHandle = new Map<string, string>();
  private readonly handleToRaw = new Map<string, string>();

  public registerWikiSlug(slug: string): string {
    const existing = this.wikiToHandle.get(slug);
    if (existing !== undefined) return existing;
    const handle = `wiki://${this.wikiToHandle.size + 1}`;
    this.wikiToHandle.set(slug, handle);
    this.handleToWiki.set(handle, slug);
    return handle;
  }

  public registerRawSource(sourceId: string): string {
    const existing = this.rawToHandle.get(sourceId);
    if (existing !== undefined) return existing;
    const handle = `raw://${this.rawToHandle.size + 1}`;
    this.rawToHandle.set(sourceId, handle);
    this.handleToRaw.set(handle, sourceId);
    return handle;
  }

  public resolveWiki(handle: string): string | null {
    return this.handleToWiki.get(handle) ?? null;
  }

  public resolveRaw(handle: string): string | null {
    return this.handleToRaw.get(handle) ?? null;
  }

  public stripOrphanHandles(text: string): [string, string[]] {
    const orphans: string[] = [];
    const cleaned = text.replace(HANDLE_RE, (token) => {
      if (this.handleToWiki.has(token) || this.handleToRaw.has(token)) {
        return token;
      }
      orphans.push(token);
      return "[REMOVED_INVALID_HANDLE]";
    });
    return [cleaned, orphans];
  }
}
