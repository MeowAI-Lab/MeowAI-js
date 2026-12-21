/**
 * Plugin registry for the 4 optional enhancement modules (Protocol-verified).
 */

import type {
  DocumentParserProtocol,
  GraphOrTreeRetrieverProtocol,
  StructuredSQLTrackProtocol,
  WikiCompilerProtocol,
} from "./domain/protocols.js";

export interface OptionalPluginRegistry {
  wiki_compiler: WikiCompilerProtocol | null;
  graph_or_tree_retriever: GraphOrTreeRetrieverProtocol | null;
  heavy_document_parser: DocumentParserProtocol | null;
  sql_track: StructuredSQLTrackProtocol | null;
}

export function createOptionalPluginRegistry(
  overrides: Partial<OptionalPluginRegistry> = {},
): OptionalPluginRegistry {
  return {
    wiki_compiler: overrides.wiki_compiler ?? null,
    graph_or_tree_retriever: overrides.graph_or_tree_retriever ?? null,
    heavy_document_parser: overrides.heavy_document_parser ?? null,
    sql_track: overrides.sql_track ?? null,
  };
}
