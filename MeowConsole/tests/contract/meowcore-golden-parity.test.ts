import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { canonicalizeJcs, sha256CanonicalHex } from "@/server/crypto/jcs";
import {
  issueHmacUiChallenge,
  verifyHmacUiChallenge,
  type HmacChallengePayload,
} from "@/server/crypto/receipts";

interface JcsGoldenVector {
  readonly name: string;
  readonly input: unknown;
  readonly expected_jcs: string;
  readonly expected_sha256: string;
}

interface HmacGoldenVector {
  readonly name: string;
  readonly hmac_secret: string;
  readonly payload: HmacChallengePayload;
  readonly expected_challenge: string;
}

interface Ed25519ReceiptVector {
  readonly name: string;
  readonly public_key_pem: string;
  readonly receipt: Record<string, unknown> & {
    readonly signature_b64url: string;
    readonly receipt_hash: string;
  };
}

interface GoldenContractFile {
  readonly version: string;
  readonly jcs_vectors: readonly JcsGoldenVector[];
  readonly hmac_challenge_vectors: readonly HmacGoldenVector[];
  readonly ed25519_receipt_vectors?: readonly Ed25519ReceiptVector[];
}

interface AgUiSchemaFile {
  readonly definitions: {
    readonly AgUiEventFrame: {
      readonly required: readonly string[];
      readonly properties: { readonly type: { readonly enum: readonly string[] } };
    };
    readonly KillSwitchRequest: {
      readonly properties: { readonly level: { readonly enum: readonly string[] } };
    };
  };
}

describe("MeowCore <-> MeowConsole JCS, HMAC, Ed25519 & AG-UI Golden Contract Parity", () => {
  const contractsDir = path.resolve(process.cwd(), "../MeowCore/contracts");
  const goldenPath = path.join(contractsDir, "jcs_hmac_golden_vectors.json");
  const aguiSchemaPath = path.join(contractsDir, "agui_wire.schema.json");

  it("matches MeowCore RFC 8785 UTF-16 JCS (including ES2015 floats) & SHA-256 digests byte-for-byte", () => {
    expect(fs.existsSync(goldenPath)).toBe(true);
    const data = JSON.parse(fs.readFileSync(goldenPath, "utf8")) as GoldenContractFile;
    expect(data.jcs_vectors.length).toBeGreaterThanOrEqual(5);
    expect(data.jcs_vectors.some((v) => v.name === "es2015_float_canonicalization")).toBe(true);

    for (const vec of data.jcs_vectors) {
      expect(canonicalizeJcs(vec.input), vec.name).toBe(vec.expected_jcs);
      expect(sha256CanonicalHex(vec.input), vec.name).toBe(vec.expected_sha256);
    }
  });

  it("matches MeowCore stateless HMAC-SHA256 UI Challenge byte-for-byte and verifies cleanly", () => {
    const data = JSON.parse(fs.readFileSync(goldenPath, "utf8")) as GoldenContractFile;
    expect(data.hmac_challenge_vectors.length).toBeGreaterThanOrEqual(1);

    for (const hvec of data.hmac_challenge_vectors) {
      const actual = issueHmacUiChallenge(hvec.payload, hvec.hmac_secret);
      expect(actual, hvec.name).toBe(hvec.expected_challenge);

      const check = verifyHmacUiChallenge(hvec.expected_challenge, hvec.hmac_secret, {
        ticketId: hvec.payload.ticketId,
        tenantId: hvec.payload.tenantId,
        actionDigest: hvec.payload.actionDigest,
        expectedVersion: hvec.payload.expectedVersion,
        policyVersion: hvec.payload.policyVersion,
      });
      expect(check.ok).toBe(true);
    }
  });

  it("verifies MeowCore Ed25519 dual-authority receipt wire format byte-for-byte", () => {
    const data = JSON.parse(fs.readFileSync(goldenPath, "utf8")) as GoldenContractFile;
    const vecs = data.ed25519_receipt_vectors ?? [];
    expect(vecs.length).toBeGreaterThanOrEqual(1);

    for (const ev of vecs) {
      const { signature_b64url, receipt_hash, ...unsigned } = ev.receipt;
      expect(sha256CanonicalHex({ ...unsigned, signature_b64url }), ev.name).toBe(receipt_hash);
      const pub = crypto.createPublicKey(ev.public_key_pem);
      const sigBytes = Buffer.from(signature_b64url, "base64url");
      const verified = crypto.verify(
        null,
        Buffer.from(canonicalizeJcs(unsigned), "utf8"),
        pub,
        sigBytes,
      );
      expect(verified, ev.name).toBe(true);
    }
  });

  it("loads and verifies agui_wire.schema.json canonical AG-UI 1.0 event contract", () => {
    expect(fs.existsSync(aguiSchemaPath)).toBe(true);
    const schema = JSON.parse(fs.readFileSync(aguiSchemaPath, "utf8")) as AgUiSchemaFile;
    expect(schema.definitions.AgUiEventFrame.properties.type.enum).toEqual(
      expect.arrayContaining([
        "RUN_STARTED",
        "TEXT_MESSAGE_START",
        "TEXT_MESSAGE_CONTENT",
        "TEXT_MESSAGE_END",
        "TOOL_CALL_START",
        "TOOL_CALL_ARGS",
        "TOOL_CALL_END",
        "STATE_DELTA",
        "CUSTOM",
        "RUN_FINISHED",
        "RUN_ERROR",
      ]),
    );
    expect(schema.definitions.KillSwitchRequest.properties.level.enum).toEqual(
      expect.arrayContaining(["normal", "degraded_read_only", "tool_shedding", "global_kill"]),
    );
  });
});
