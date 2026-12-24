/**
 * Phase B3: Pluggable Complex Table Extractors & Merged-Cell HTML Table Formatter.
 */

export type BBox = readonly [number, number, number, number];

export interface ExtractedTable {
  readonly content: string;
  readonly bbox: BBox | null;
  readonly is_html: boolean;
  readonly strategy: string;
}

export interface MergedTableCell {
  readonly text: string;
  readonly rowspan?: number;
  readonly colspan?: number;
  readonly is_header?: boolean;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function rowsToMarkdownTable(rows: ReadonlyArray<readonly string[]>): string {
  const cleanRows = rows
    .map((r) => r.map((cell) => String(cell ?? "").trim().replace(/\n/g, " ")))
    .filter((r) => r.some((cell) => cell.length > 0));
  if (cleanRows.length === 0) return "";
  const hdr = cleanRows[0]!;
  const mdLines = [
    `| ${hdr.join(" | ")} |`,
    `| ${hdr.map(() => "---").join(" | ")} |`,
  ];
  for (const r of cleanRows.slice(1)) {
    const padded = [...r, ...Array<string>(Math.max(0, hdr.length - r.length)).fill("")];
    mdLines.push(`| ${padded.slice(0, hdr.length).join(" | ")} |`);
  }
  return mdLines.join("\n");
}

/**
 * Render a merged-cell grid (with rowspan/colspan, e.g. SPLERGE/Docling output)
 * as clean HTML `<table>` preserved intact by chunking.
 */
export function formatMergedCellsHtml(
  gridRows: ReadonlyArray<readonly MergedTableCell[]>,
  options: { unitLine?: string | null } = {},
): string {
  const nonEmpty = gridRows.filter((r) => r.length > 0);
  if (nonEmpty.length === 0) return "";

  const headerRows: Array<readonly MergedTableCell[]> = [];
  const bodyRows: Array<readonly MergedTableCell[]> = [];
  for (const row of nonEmpty) {
    if (bodyRows.length === 0 && row.every((c) => Boolean(c.is_header))) {
      headerRows.push(row);
    } else {
      bodyRows.push(row);
    }
  }

  const renderRow = (row: readonly MergedTableCell[]): string => {
    const cells = row
      .map((cell) => {
        const tag = cell.is_header ? "th" : "td";
        const rs = (cell.rowspan ?? 1) > 1 ? ` rowspan="${cell.rowspan}"` : "";
        const cs = (cell.colspan ?? 1) > 1 ? ` colspan="${cell.colspan}"` : "";
        return `<${tag}${rs}${cs}>${escapeHtml(cell.text.trim())}</${tag}>`;
      })
      .join("");
    return `<tr>${cells}</tr>`;
  };

  const lines: string[] = [];
  if (options.unitLine && options.unitLine.trim()) {
    lines.push(options.unitLine.trim());
  }
  lines.push("<table>");
  if (headerRows.length > 0) {
    lines.push(`<thead>${headerRows.map(renderRow).join("")}</thead>`);
  }
  for (const row of bodyRows) {
    lines.push(renderRow(row));
  }
  lines.push("</table>");
  return lines.join("\n");
}

export interface TableExtractorProtocol {
  readonly extractor_name: string;
  extractPageTables(
    page: unknown,
    options?: { pdfBytes?: Buffer | null; pageIndex?: number },
  ): ExtractedTable[];
}

export class DefaultPageTableExtractor implements TableExtractorProtocol {
  public readonly extractor_name = "default_page_find_tables";

  public extractPageTables(
    page: unknown,
    _options?: { pdfBytes?: Buffer | null; pageIndex?: number },
  ): ExtractedTable[] {
    if (!page || typeof page !== "object") return [];
    const p = page as {
      findTables?: () => { tables?: Array<{ bbox?: number[]; extract?: () => string[][] }> };
      find_tables?: () => { tables?: Array<{ bbox?: number[]; extract?: () => string[][] }> };
    };
    const finderFn = p.findTables ?? p.find_tables;
    if (typeof finderFn !== "function") return [];

    try {
      const finder = finderFn.call(page);
      const out: ExtractedTable[] = [];
      for (const tbl of finder?.tables ?? []) {
        const rawRows = tbl.extract?.() ?? [];
        const md = rowsToMarkdownTable(rawRows);
        if (!md) continue;
        const bbox: BBox | null =
          Array.isArray(tbl.bbox) && tbl.bbox.length === 4
            ? [Number(tbl.bbox[0]), Number(tbl.bbox[1]), Number(tbl.bbox[2]), Number(tbl.bbox[3])]
            : null;
        out.push({ content: md, bbox, is_html: false, strategy: "native_find_tables" });
      }
      return out;
    } catch {
      return [];
    }
  }
}

export interface LatticeStreamTableBackend {
  countLinesAndRects(pageIndex: number): number;
  findTables(
    pageIndex: number,
    strategy: "lattice" | "stream",
  ): Array<{ bbox?: number[]; rows: string[][] }>;
}

/**
 * Route-1 strategy selector mirroring pdfplumber: auto-switches `lattice` (bordered) vs `stream` (borderless).
 */
export class AutoLatticeStreamTableExtractor implements TableExtractorProtocol {
  public readonly extractor_name = "auto_lattice_stream";
  private readonly backend: LatticeStreamTableBackend;
  private readonly minLinesForLattice: number;

  public constructor(
    backend: LatticeStreamTableBackend,
    options: { minLinesForLattice?: number } = {},
  ) {
    this.backend = backend;
    this.minLinesForLattice = Math.max(1, Math.trunc(options.minLinesForLattice ?? 4));
  }

  public extractPageTables(
    _page: unknown,
    options?: { pdfBytes?: Buffer | null; pageIndex?: number },
  ): ExtractedTable[] {
    const pageIndex = options?.pageIndex ?? 0;
    const lineCount = this.backend.countLinesAndRects(pageIndex);
    const strategy: "lattice" | "stream" =
      lineCount >= this.minLinesForLattice ? "lattice" : "stream";
    const found = this.backend.findTables(pageIndex, strategy);
    const out: ExtractedTable[] = [];
    for (const tbl of found) {
      const md = rowsToMarkdownTable(tbl.rows);
      if (!md) continue;
      const bbox: BBox | null =
        Array.isArray(tbl.bbox) && tbl.bbox.length === 4
          ? [Number(tbl.bbox[0]), Number(tbl.bbox[1]), Number(tbl.bbox[2]), Number(tbl.bbox[3])]
          : null;
      out.push({ content: md, bbox, is_html: false, strategy: `auto_${strategy}` });
    }
    return out;
  }
}
