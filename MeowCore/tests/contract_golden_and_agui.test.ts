import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

import {
  PinnedKeyRegistry,
  StandardKillSwitchLevel,
  canonicalizeJcs,
  issueHmacUiChallenge,
  normalizeKillSwitchLevel,
  sha256JcsHex,
  verifyDualAuthorityReceipt,
  verifyHmacUiChallenge,
  type SignedExecutionReceipt,
} from "../src/index.js";

interface JcsVector {
  name: string;
  input: unknown;
  expected_jcs: string;
  expected_sha256: string;
}

interface HmacVector {
  name: string;
  hmac_secret: string;
  payload: Record<string, unknown>;
  expected_challenge: string;
}

interface Ed25519ReceiptVector {
  name: string;
  public_key_pem: string;
  receipt: SignedExecutionReceipt;
}

interface GoldenVectorsFile {
  version: string;
  jcs_vectors: JcsVector[];
  hmac_challenge_vectors: HmacVector[];
  ed25519_receipt_vectors: Ed25519ReceiptVector[];
}

interface AgUiSchemaFile {
  definitions: {
    HealthzResponse: { properties: { kill_switch: { enum: string[] } } };
    KillSwitchRequest: { properties: { level: { enum: string[] } } };
    AgUiEventFrame: { properties: { type: { enum: string[] } }; required: string[] };
    MeowErrorEnvelope: { required: string[] };
  };
}

describe("MeowCore Golden Contract & AG-UI Schema Lockstep", () => {
  const contractsDir = path.resolve(process.cwd(), "contracts");

  it("verifies all RFC 8785 JCS (including ES2015 floats), HMAC challenge, and Ed25519 dual-authority receipt vectors", () => {
    const golden = JSON.parse(
      fs.readFileSync(path.join(contractsDir, "jcs_hmac_golden_vectors.json"), "utf8"),
    ) as GoldenVectorsFile;

    expect(golden.jcs_vectors.length).toBeGreaterThanOrEqual(5);
    expect(golden.jcs_vectors.some((v) => v.name === "es2015_float_canonicalization")).toBe(true);
    for (const vec of golden.jcs_vectors) {
      expect(canonicalizeJcs(vec.input), vec.name).toBe(vec.expected_jcs);
      expect(sha256JcsHex(vec.input), vec.name).toBe(vec.expected_sha256);
    }

    expect(golden.hmac_challenge_vectors.length).toBeGreaterThanOrEqual(1);
    for (const hv of golden.hmac_challenge_vectors) {
      const issued = issueHmacUiChallenge(hv.payload, hv.hmac_secret);
      expect(issued, hv.name).toBe(hv.expected_challenge);
      const [ok, reason] = verifyHmacUiChallenge(hv.expected_challenge, hv.hmac_secret, {
        expectedTicketId: String(hv.payload["ticketId"]),
        expectedTenantId: String(hv.payload["tenantId"]),
        expectedActionDigest: String(hv.payload["actionDigest"]),
        expectedVersion: Number(hv.payload["expectedVersion"]),
        expectedPolicyVersion: String(hv.payload["policyVersion"]),
      });
      expect(ok, `${hv.name}: ${reason}`).toBe(true);
    }

    expect(golden.ed25519_receipt_vectors.length).toBeGreaterThanOrEqual(1);
    for (const ev of golden.ed25519_receipt_vectors) {
      const reg = new PinnedKeyRegistry();
      reg.register({
        key_id: ev.receipt.key_id,
        role: "human_approver",
        public_key: crypto.createPublicKey(ev.public_key_pem),
      });
      const [ok, reason] = verifyDualAuthorityReceipt(reg, ev.receipt, {
        expectedActionDigest: ev.receipt.action_digest,
        expectedPlanHash: ev.receipt.plan_hash,
        expectedPolicyVersion: ev.receipt.policy_version,
        expectedReceiptType: "human.approval.v1",
        expectedOrgId: ev.receipt.org_id,
        expectedTicketId: ev.receipt.ticket_id,
        expectedIdempotencyKey: ev.receipt.idempotency_key,
      });
      expect(ok, `${ev.name}: ${reason}`).toBe(true);
    }
  });

  it("loads and validates agui_wire.schema.json against canonical AG-UI 1.0 events and Kill-Switch levels", () => {
    const schema = JSON.parse(
      fs.readFileSync(path.join(contractsDir, "agui_wire.schema.json"), "utf8"),
    ) as AgUiSchemaFile;

    const aguiTypes = schema.definitions.AgUiEventFrame.properties.type.enum;
    expect(aguiTypes).toContain("RUN_STARTED");
    expect(aguiTypes).toContain("TEXT_MESSAGE_CONTENT");
    expect(aguiTypes).toContain("TOOL_CALL_START");
    expect(aguiTypes).toContain("RUN_FINISHED");
    expect(aguiTypes).toContain("RUN_ERROR");
    expect(aguiTypes.length).toBe(11);

    for (const lvl of schema.definitions.KillSwitchRequest.properties.level.enum) {
      const normalized = normalizeKillSwitchLevel({ level: lvl });
      expect(Object.values(StandardKillSwitchLevel)).toContain(normalized);
    }
    expect(schema.definitions.MeowErrorEnvelope.required).toEqual(
      expect.arrayContaining(["code", "message", "retryable"]),
    );
  });
});
