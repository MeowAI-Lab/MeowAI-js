/**
 * Anti-PR-Poisoning `AGENTS.md` Loader (`git cat-file` from Trusted `baseRef`), Layered Rules & Skills Cache Router.
 * Delegates to shared Layer-0 primitives in `@meowai/core`.
 */

export {
  CODEX_AGENTS_MD_MAX_BYTES,
  type KnowledgeInjectionStrategy,
  type LayeredRuleEntry,
  LayeredRulesLoader,
  type LayeredRulesResult,
  type LoadedRulesResult,
  RuleLayer,
  chooseKnowledgeInjectionStrategy,
  loadTrustedRulesFromBaseRef,
} from "@meowai/core";
