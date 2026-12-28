---
name: wiki-to-skill
description: >
  USE FOR: Exporting an ACL-filtered portable `SKILL.md` + `references/` ZIP pack (`exportWikiSkillZip`)
  and running human-gated `lesson -> pattern -> instinct` promotion via `WikiLessonPromoter`.
  DO NOT USE FOR: Exporting unapproved lessons directly to operational `SKILL.md` or bypassing human sign-off.
---

# MeowWiki To-Skill Export Skill (`wiki-to-skill`)

**CORE RULES (First 512 chars — mandatory):**
1. Operational skills MUST progress through human-gated stages: `lesson` -> `pattern` -> `instinct`.
2. Every stage promotion requires explicit `humanApproved: true` and non-empty `approvedBy` identity.
3. Exported `SKILL.md` packs are strictly ACL-filtered at export time and include `references/SCHEMA.md` and `references/wiki/index.md`.
4. Never include sensitive excluded paths (`.env`, `*.pem`, `.git/`) in exported skill bundles.
5. Preserve the promotion audit trail and authoritative `[[wikilinks]]` inside exported operational `SKILL.md`.
