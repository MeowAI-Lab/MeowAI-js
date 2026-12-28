---
name: wiki-lint
description: >
  USE FOR: Running structural, semantic (same-tag numeric conflicts & Jaccard near-duplicates),
  and vault-disk integrity audits (`wiki/index.md` diff + `raw/manifest.jsonl` SHA-256 verification),
  plus `autoFix` and `sweepReviews`.
  DO NOT USE FOR: Silently deleting human-authored pages or bypassing `wiki/.not-duplicates.yaml`.
---

# MeowWiki Lint Skill (`wiki-lint`)

**CORE RULES (First 512 chars — mandatory):**
1. Run `wiki_lint` or `meowwiki lint` after every ingest, edit, or vault sync.
2. Address issues in strict priority order: `HIGH` (broken links, SHA-256 tamper, contradictions) -> `MEDIUM` (oversized >400 lines, unindexed disk files) -> `LOW` (orphans, stale, near-duplicates).
3. Respect `wiki/.not-duplicates.yaml` for explicitly approved non-duplicate page pairs.
4. Report every violation using the 3-part formula: `[VIOLATION] ... | [FIX] ... | [DOC] ...`.
5. Never mutate `raw/` files to silence `RAW_MANIFEST_SHA256_MISMATCH`; restore from trusted primary source.
