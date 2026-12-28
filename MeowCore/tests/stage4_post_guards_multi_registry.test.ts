import { describe, expect, it } from "vitest";

import { SchemaFlowPostGuards } from "../src/structured-contract.js";

describe("Stage 4: SchemaFlowPostGuards multi-master-data & multi-evidence", () => {
  it("validates multiple master registries including dotted and array-wildcard paths", () => {
    const guards = new SchemaFlowPostGuards({
      masterRegistries: {
        vendor_id: new Set(["V-100", "V-200"]),
        "lines[].sku": new Set(["SKU-01", "SKU-02", "SKU-03"]),
        "meta.cost_center": new Set(["CC-ENG", "CC-FIN"]),
      },
      sourceCorpus:
        "Contract signed with Vendor V-100 for SKU-01 and SKU-02 under CC-ENG. Payment Net 30.",
      evidenceFields: ["evidence_quote", "clauses[]"],
    });

    const validPayload = {
      vendor_id: "V-100",
      meta: { cost_center: "CC-ENG" },
      lines: [
        { sku: "SKU-01", qty: 2 },
        { sku: "SKU-02", qty: 5 },
      ],
      evidence_quote: "Contract signed with Vendor V-100",
      clauses: ["Payment Net 30."],
    };
    expect(guards.check(validPayload)).toEqual([]);

    const badPayload = {
      vendor_id: "V-999",
      meta: { cost_center: "CC-UNKNOWN" },
      lines: [
        { sku: "SKU-01", qty: 1 },
        { sku: "SKU-FAKE", qty: 3 },
      ],
      evidence_quote: "Fabricated clause not in document",
      clauses: ["Payment Net 30.", "Hallucinated penalty clause"],
    };
    const violations = guards.check(badPayload);
    expect(violations.some((v) => v.includes("EXISTENCE_404[vendor_id]"))).toBe(true);
    expect(violations.some((v) => v.includes("EXISTENCE_404[meta.cost_center]"))).toBe(true);
    expect(violations.some((v) => v.includes("EXISTENCE_404[lines[1].sku]"))).toBe(true);
    expect(violations.some((v) => v.includes("UNGROUNDED_QUOTE[evidence_quote]"))).toBe(true);
    expect(violations.some((v) => v.includes("UNGROUNDED_QUOTE[clauses[1]]"))).toBe(true);
  });

  it("preserves legacy single idField and evidenceField compatibility", () => {
    const guards = new SchemaFlowPostGuards({
      validIds: new Set(["ORD-1"]),
      idField: "order_id",
      sourceCorpus: "Order ORD-1 approved.",
      evidenceField: "quote",
    });
    expect(guards.check({ order_id: "ORD-1", quote: "Order ORD-1 approved." })).toEqual([]);
    const violations = guards.check({ order_id: "ORD-404", quote: "Missing quote" });
    expect(violations).toHaveLength(2);
    expect(violations[0]!.startsWith("EXISTENCE_404:")).toBe(true);
    expect(violations[1]!.startsWith("UNGROUNDED_QUOTE:")).toBe(true);
  });
});
