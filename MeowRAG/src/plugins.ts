/**
 * Plugin registry for the 4 optional enhancement modules (Protocol-verified).
 */

import type {
  DocumentParserProtocol,
  GraphOrTreeRetrieverProtocol,
  OntologyClientProtocol,
  StructuredSQLTrackProtocol,
  WikiCompilerProtocol,
} from "./domain/protocols.js";

export interface OptionalPluginRegistry {
  wiki_compiler: WikiCompilerProtocol | null;
  graph_or_tree_retriever: GraphOrTreeRetrieverProtocol | null;
  federated_retrievers: GraphOrTreeRetrieverProtocol[];
  ontology_client: OntologyClientProtocol | null;
  heavy_document_parser: DocumentParserProtocol | null;
  sql_track: StructuredSQLTrackProtocol | null;
}

export function createOptionalPluginRegistry(
  overrides: Partial<OptionalPluginRegistry> = {},
): OptionalPluginRegistry {
  return {
    wiki_compiler: overrides.wiki_compiler ?? null,
    graph_or_tree_retriever: overrides.graph_or_tree_retriever ?? null,
    federated_retrievers: overrides.federated_retrievers ? [...overrides.federated_retrievers] : [],
    ontology_client: overrides.ontology_client ?? null,
    heavy_document_parser: overrides.heavy_document_parser ?? null,
    sql_track: overrides.sql_track ?? null,
  };
}

export function getAllAuxRetrievers(
  registry: OptionalPluginRegistry,
): GraphOrTreeRetrieverProtocol[] {
  const out: GraphOrTreeRetrieverProtocol[] = [];
  const seen = new Set<GraphOrTreeRetrieverProtocol>();
  if (registry.graph_or_tree_retriever !== null) {
    out.push(registry.graph_or_tree_retriever);
    seen.add(registry.graph_or_tree_retriever);
  }
  for (const r of registry.federated_retrievers ?? []) {
    if (!seen.has(r)) {
      out.push(r);
      seen.add(r);
    }
  }
  if (registry.ontology_client !== null) {
    const onto = registry.ontology_client as unknown as Partial<GraphOrTreeRetrieverProtocol>;
    if (
      typeof onto.retrieve === "function" &&
      typeof onto.indexDocument === "function" &&
      !seen.has(onto as GraphOrTreeRetrieverProtocol)
    ) {
      out.push(onto as GraphOrTreeRetrieverProtocol);
      seen.add(onto as GraphOrTreeRetrieverProtocol);
    }
  }
  return out;
}
