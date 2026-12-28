---
name: wiki-dream
description: >
  USE FOR: Running nightly/scheduled knowledge distillation (`meowwiki dream` / `POST /v1/wiki/dream`)
  in dry-run or isolated sandbox jobs to synthesize recurring patterns and open review PRs.
  DO NOT USE FOR: Auto-merging directly into `main` without human review or mutating `raw/` sources.
---

# MeowWiki Dream Skill (`wiki-dream`)

**CORE RULES (First 512 chars — mandatory):**
1. Execute nightly dreaming inside an isolated read-only/sandbox job first (`dry_run: true` or artifact-only output).
2. Respect tenant & ACL boundaries; never blend restricted ACL groups into a shared public synthesis page.
3. Require a separate gated PR-publishing job (`publish-pr`) and human approval before landing synthesized drafts.
4. Verify `wiki-lint` passes with 0 HIGH violations before proposing a Dream PR.
5. Keep each synthesized page concise (`<= 400` lines) with explicit `[src]` and `[inferred]` tags.
