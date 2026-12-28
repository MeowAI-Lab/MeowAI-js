---
name: wiki-ingest
description: >
  USE FOR: Ingesting new immutable `raw/` documents (Markdown, HTML, CSV, JSON, text),
  running 5-step fan-out compilation into `sources/`, `entities/`, `concepts/`, and `decisions/`,
  detecting parameter/warranty conflicts, and superseding outdated Wiki pages.
  DO NOT USE FOR: Editing or deleting files inside `raw/` or modifying `<!-- human-locked -->` sections.
---

# MeowWiki Ingest Skill (`wiki-ingest`)

**CORE RULES (First 512 chars — mandatory):**
1. Never mutate existing files under `raw/`; convert heterogeneous inputs with `ingest-convert` so assets localize to `raw/assets/` and SHA-256 hashes append to `raw/manifest.jsonl`.
2. Orient with `wiki_map` before compiling to avoid duplicate entity/concept slugs.
3. Preserve `[src: raw/...]` vs `[inferred]` separation; escalate conflicting specs to `status: contested` + `## Contested / Disagreements`.
4. Use explicit `supersedePage` / `POST /v1/wiki/pages/:slug/supersede` to retire outdated pages with bidirectional `[[wikilinks]]`.
5. Run `wiki-lint` immediately after ingest to verify 0 broken links and disk/index parity.
