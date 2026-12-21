/**
 * Wave 0 Security Negative Tests for MeowRAG: SQL comma-join isolation & full-spectrum SSRF.
 */

import { describe, expect, it } from "vitest";

import { RequestContext } from "../../src/domain/context.js";
import {
  IngestionSecurityError,
  validateIngestionUrlSsrfAsync,
  validateUrlSsrf,
} from "../../src/ingestion/security.js";
import { SafeReadOnlySQLTrack, SQLGuardViolationError } from "../../src/retrieval/sql-track.js";

describe("Wave 0 Security Negative Tests (SQL Isolation & SSRF)", () => {
  it("blocks comma-joins and quoted identifiers while isolating explicit JOIN by tenant", async () => {
    const track = new SafeReadOnlySQLTrack({
      seedRows: [
        {
          tenant_id: "tenant_a",
          sku: "SKU-A1",
          name: "Alpha",
          category: "cat1",
          list_price_cny: 100.0,
          stock_qty: 10,
          warranty_years: 3,
        },
        {
          tenant_id: "tenant_b",
          sku: "SKU-B-SECRET",
          name: "Beta Secret",
          category: "cat1",
          list_price_cny: 999.0,
          stock_qty: 5,
          warranty_years: 5,
        },
      ],
    });
    const ctxA = new RequestContext({
      tenant_id: "tenant_a",
      user_id: "u_a",
      acl_roles: ["engineer"],
    });

    try {
      await expect(
        track.executeReadonly(
          ctxA,
          "SELECT a.sku, b.sku AS other_sku FROM sku_catalog a, sku_catalog b LIMIT 10",
        ),
      ).rejects.toThrow(/comma joins/);

      await expect(
        track.executeReadonly(ctxA, 'SELECT sku FROM "sku_catalog" LIMIT 10'),
      ).rejects.toThrow(/quoted/);

      // P0: Caller MUST NOT be able to override reserved _ctx_tenant_id bind param
      await expect(
        track.executeReadonly(
          ctxA,
          "SELECT sku FROM sku_catalog LIMIT 10",
          { _ctx_tenant_id: "tenant_b" },
        ),
      ).rejects.toThrow(SQLGuardViolationError);

      await expect(
        track.executeReadonly(
          ctxA,
          "SELECT sku FROM sku_catalog LIMIT 10",
          { ":_ctx_tenant_id": "tenant_b" },
        ),
      ).rejects.toThrow(SQLGuardViolationError);

      const rows = await track.executeReadonly(
        ctxA,
        "SELECT a.sku, b.name FROM sku_catalog AS a JOIN sku_catalog AS b ON a.category = b.category LIMIT 10",
      );
      expect(rows).toHaveLength(1);
      expect(rows[0]!["sku"]).toBe("SKU-A1");
      expect(rows.every((r) => !JSON.stringify(r).includes("B-SECRET"))).toBe(true);
    } finally {
      track.close();
    }
  });

  it("blocks CGNAT, 6to4, IPv4-mapped IPv6, obfuscated IPs, and IMDSv6 while allowing public IP", async () => {
    const forbiddenUrls = [
      "http://100.64.0.1/secret",
      "http://[2002:7f00:1::]/secret",
      "http://[::ffff:127.0.0.1]/secret",
      "http://[fd00:ec2::254]/latest/meta-data/",
      "http://[64:ff9b::169.254.169.254]/latest/meta-data/",
      "http://0177.0.0.1/admin",
      "http://0x7f000001/admin",
    ];
    for (const url of forbiddenUrls) {
      expect(() => validateUrlSsrf(url)).toThrow(IngestionSecurityError);
      await expect(validateIngestionUrlSsrfAsync(url)).rejects.toThrow(IngestionSecurityError);
    }

    const pinned = validateUrlSsrf("https://docs.example.org/guide.md", {
      resolver: () => ["93.184.216.34"],
    });
    expect(pinned.pinned_ip).toBe("93.184.216.34");

    const pinnedAsync = await validateIngestionUrlSsrfAsync("https://docs.example.org/guide.md", {
      resolver: async () => ["93.184.216.34"],
    });
    expect(pinnedAsync.pinned_ip).toBe("93.184.216.34");
  });
});
