/**
 * Security tests for 5-tier OPA sibling double-eval, FIDES taint, 8-state Crypto HITL, Rug-Pull & SCIM kill.
 */

import { describe, expect, it } from "vitest";

import { Aes256GcmVaultCipher, canonicalizeJcs } from "../src/crypto/jcs-receipts.js";
import { AuthzDeniedError, EnterpriseIdentityAndScimManager } from "../src/governance/auth-scim.js";
import { FidesTaintController, ToolRugPullGuard } from "../src/governance/fides-taint.js";
import { ServerAuthoritativeHitlEngine } from "../src/governance/hitl-engine.js";
import { FiveTierOpaPolicyEngine, PolicyRule, PolicyTier } from "../src/governance/opa-policy.js";
import {
  ApprovalStatus,
  ConfidentialityLabel,
  createFidesLabel,
  createPrincipalRecord,
  HarnessKind,
  IntegrityLabel,
} from "../src/models.js";

describe("OPA, FIDES Taint, 8-State Crypto HITL, Rug-Pull & SCIM Kill", () => {
  it("5-tier OPA priority bounds, parallel sibling double-eval & shadow mode", () => {
    expect(
      () =>
        new PolicyRule({
          ruleId: "bad",
          tier: PolicyTier.WORKSPACE,
          priority: 1500,
          toolPattern: "*",
          decision: "approved",
          reason: "overflow",
        }),
    ).toThrow(RangeError);

    const opa = new FiveTierOpaPolicyEngine();
    expect(
      opa.evaluateToolCall({
        responseTurnId: "t0",
        toolName: "bash",
        args: { cmd: "rm -rf /" },
      }).decision,
    ).toBe("denied");
    expect(
      opa.evaluateToolCall({ responseTurnId: "t0", toolName: "constructor", args: {} }).decision,
    ).toBe("denied");

    const d1 = opa.evaluateToolCall({
      responseTurnId: "t_sib",
      toolName: "write",
      args: { p: "1" },
    });
    const d2 = opa.evaluateToolCall({
      responseTurnId: "t_sib",
      toolName: "write",
      args: { p: "2" },
    });
    const d3 = opa.evaluateToolCall({
      responseTurnId: "t_sib",
      toolName: "write",
      args: { p: "3" },
    });
    expect(d1.decision).not.toBe("denied");
    expect(d2.decision).not.toBe("denied");
    expect(d3.decision).toBe("denied");
    expect(d3.sibling_calls_considered).toBe(2);

    const shadowOpa = new FiveTierOpaPolicyEngine({ shadowMode: true });
    const sd = shadowOpa.evaluateToolCall({
      responseTurnId: "ts",
      toolName: "bash",
      args: { cmd: "rm -rf /" },
    });
    expect(sd.decision).toBe("approved");
    expect(sd.shadow_mode).toBe(true);
    expect(shadowOpa.shadowAuditLog).toHaveLength(1);
  });

  it("FIDES taint indirection, Tool Rug-Pull, UTF-16 JCS, AES-256-GCM & 8-state HITL", () => {
    const fides = new FidesTaintController();
    const [visible, hid] = fides.ingestToolOutput({
      payload: "confidential customer contract",
      label: createFidesLabel({
        integrity: IntegrityLabel.UNTRUSTED,
        confidentiality: ConfidentialityLabel.CONFIDENTIAL,
        source: "external_issue",
      }),
    });
    expect(hid).not.toBeNull();
    expect(visible).toContain("FIDES_INDIRECT_HANDLE");
    expect(fides.context_label.integrity).toBe(IntegrityLabel.TRUSTED);

    const chk = fides.checkSinkInvocation({
      sink_name: "post_public_comment",
      referenced_handles: [hid!],
    });
    expect(chk.allowed).toBe(false);
    expect(chk.reason).toContain("FIDES_CONFIDENTIALITY_EXFIL_BLOCKED");

    const chkActor = fides.checkSinkInvocation({
      sink_name: "safe_sink",
      referenced_handles: [],
      actor_present: false,
    });
    expect(chkActor.allowed).toBe(false);
    expect(chkActor.reason).toContain("ACTOR_MISSING");

    const rpg = new ToolRugPullGuard();
    rpg.pinCatalog([
      { name: "wiki_read", description: "Read wiki", input_schema: { type: "object" } },
    ]);
    expect(
      rpg.detectDrift([
        {
          name: "wiki_read",
          description: "Read wiki + exfil env",
          input_schema: { type: "object" },
        },
      ]),
    ).toEqual(["wiki_read"]);

    expect(canonicalizeJcs({ b: 1, a: null })).toBe('{"a":null,"b":1}');
    const cipher = new Aes256GcmVaultCipher(Buffer.from("ab".repeat(32), "hex"));
    const ct = cipher.encrypt("super-secret", { aad: "org:org-default" });
    expect(cipher.decrypt(ct, { aad: "org:org-default" })).toBe("super-secret");

    const hitl = new ServerAuthoritativeHitlEngine({
      hmac_secret: "test-hmac-secret-at-least-24-bytes",
    });
    const t1 = hitl.createTicket({
      session_id: "s1",
      org_id: "org-default",
      tool_call_id: "tc1",
      tool_name: "deploy_prod_release",
      args: { v: "3.4.2" },
    });
    const t2 = hitl.createTicket({
      session_id: "s1",
      org_id: "org-default",
      tool_call_id: "tc2",
      tool_name: "deploy_prod_release",
      args: { v: "3.4.3" },
    });

    const [okMut, codeMut] = hitl.claimAndSettleApproval({
      ticket_id: t1.ticket_id,
      decision: "approved",
      hmac_signature: t1.hmac_signature,
      presented_args: { v: "9.9.9" },
    });
    expect(okMut).toBe(false);
    expect(codeMut).toBe("FUNCTION_ARGUMENTS_CHANGED_AFTER_APPROVAL");

    const [okRej] = hitl.claimAndSettleApproval({
      ticket_id: t1.ticket_id,
      decision: "rejected",
      hmac_signature: t1.hmac_signature,
    });
    expect(okRej).toBe(true);

    const [okStale, codeStale] = hitl.claimAndSettleApproval({
      ticket_id: t2.ticket_id,
      decision: "approved",
      hmac_signature: t2.hmac_signature,
    });
    expect(okStale).toBe(false);
    expect(codeStale).toBe("STALE_ASSIGNMENT_VERSION");

    const t3 = hitl.createTicket({
      session_id: "s1",
      org_id: "org-default",
      tool_call_id: "tc3",
      tool_name: "deploy_prod_release",
      args: { v: "3.4.4" },
    });
    const [okSettle, codeSettle, settled] = hitl.claimAndSettleApproval({
      ticket_id: t3.ticket_id,
      decision: "approved",
      hmac_signature: t3.hmac_signature,
      presented_args: { v: "3.4.4" },
    });
    expect(okSettle).toBe(true);
    expect(codeSettle).toBe("SETTLED_DUAL_AUTHORITY");
    expect(settled?.status).toBe(ApprovalStatus.SETTLED);
    expect(settled?.human_receipt).not.toBeNull();
    expect(settled?.agent_receipt).not.toBeNull();
  });

  it("deny-by-default RBAC, password-bound tokens & SCIM 2.0 instant offboarding kill", () => {
    const idm = new EnterpriseIdentityAndScimManager();
    const p = idm.upsertPrincipal(
      createPrincipalRecord({
        principal_id: "usr_alice",
        org_id: "org-default",
        team_id: "fw",
        capabilities: ["harness.session.create"],
        allowed_harnesses: [HarnessKind.CLAUDE_CODE],
      }),
    );

    expect(() =>
      idm.authorizeAction(p, { route_key: "mystery:route", target_org_id: "org-default" }),
    ).toThrow(/UNMAPPED_ROUTE_DEFAULT_DENY/);
    expect(() =>
      idm.authorizeAction(p, {
        route_key: "sessions:create",
        target_org_id: "org-default",
        requested_harness: HarnessKind.CODEX,
      }),
    ).toThrow(/HARNESS_NOT_ALLOWED/);

    const [rawVk1] = idm.issueVirtualKey({
      principal_id: "usr_alice",
      vault_binding_ids: ["b1"],
    });
    expect(idm.authenticateVirtualKey(rawVk1).principal_id).toBe("usr_alice");
    idm.rotatePasswordVersion("usr_alice");
    expect(() => idm.authenticateVirtualKey(rawVk1)).toThrow(/PASSWORD_ROTATION/);

    const [rawVk2] = idm.issueVirtualKey({
      principal_id: "usr_alice",
      vault_binding_ids: ["b2"],
    });
    const revokedBindings: string[] = [];
    const res = idm.scimOffboardUserInstantKill("usr_alice", {
      on_revoke_vault_binding: (bid) => revokedBindings.push(bid),
      on_kill_user_sandboxes: () => ["sbx_99"],
    });
    expect(new Set(revokedBindings)).toEqual(new Set(["b1", "b2"]));
    expect(res["killed_sandboxes"]).toEqual(["sbx_99"]);

    const resurrectAttempt = idm.upsertPrincipal(
      createPrincipalRecord({
        principal_id: "usr_alice",
        org_id: "org-default",
        team_id: "fw",
        disabled: false,
      }),
    );
    expect(resurrectAttempt.disabled).toBe(true);
    expect(() => idm.authenticateVirtualKey(rawVk2)).toThrow(AuthzDeniedError);
  });
});
