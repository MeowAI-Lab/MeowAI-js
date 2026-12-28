/**
 * Hardened Docker, K8s One-Shot Prewarm Pool & 7-Backend Cloud Sandbox Matrix.
 */

import crypto from "node:crypto";
import { SandboxBackendKind } from "../models.js";

export interface SandboxBackendCapability {
  readonly kind: SandboxBackendKind;
  readonly token_in_sandbox: boolean;
  readonly supports_snapshot_resume: boolean;
  readonly supports_egress_network_policy: boolean;
  readonly isolation_tier: string;
}

export const SANDBOX_BACKEND_MATRIX: Readonly<Record<SandboxBackendKind, SandboxBackendCapability>> =
  Object.freeze({
    [SandboxBackendKind.LOCAL_ISOLATED]: Object.freeze({
      kind: SandboxBackendKind.LOCAL_ISOLATED,
      token_in_sandbox: false,
      supports_snapshot_resume: false,
      supports_egress_network_policy: true,
      isolation_tier: "process_env_and_proxy",
    }),
    [SandboxBackendKind.OS_NATIVE]: Object.freeze({
      kind: SandboxBackendKind.OS_NATIVE,
      token_in_sandbox: false,
      supports_snapshot_resume: false,
      supports_egress_network_policy: true,
      isolation_tier: "bwrap_landlock_seatbelt",
    }),
    [SandboxBackendKind.DOCKER]: Object.freeze({
      kind: SandboxBackendKind.DOCKER,
      token_in_sandbox: false,
      supports_snapshot_resume: true,
      supports_egress_network_policy: true,
      isolation_tier: "oci_container_hardened",
    }),
    [SandboxBackendKind.K8S_POD_POOL]: Object.freeze({
      kind: SandboxBackendKind.K8S_POD_POOL,
      token_in_sandbox: false,
      supports_snapshot_resume: true,
      supports_egress_network_policy: true,
      isolation_tier: "k8s_pod_per_session_gvisor",
    }),
    [SandboxBackendKind.E2B]: Object.freeze({
      kind: SandboxBackendKind.E2B,
      token_in_sandbox: false,
      supports_snapshot_resume: true,
      supports_egress_network_policy: true,
      isolation_tier: "firecracker_microvm",
    }),
    [SandboxBackendKind.DAYTONA]: Object.freeze({
      kind: SandboxBackendKind.DAYTONA,
      token_in_sandbox: false,
      supports_snapshot_resume: true,
      supports_egress_network_policy: true,
      isolation_tier: "cloud_microvm",
    }),
    [SandboxBackendKind.MODAL]: Object.freeze({
      kind: SandboxBackendKind.MODAL,
      token_in_sandbox: false,
      supports_snapshot_resume: true,
      supports_egress_network_policy: true,
      isolation_tier: "serverless_gvisor_microvm",
    }),
  });

/** Generate hardened Docker spec (UID 10001, --read-only, --cap-drop ALL, ro skills, optional gVisor). */
export function buildHardenedDockerRunArgs(input: {
  session_id: string;
  image: string;
  egress_proxy_network?: string;
  memory_mb?: number;
  pids_limit?: number;
  skills_ro_mount?: string | null;
  runtime?: string | null;
}): Record<string, unknown> {
  const egressNet = input.egress_proxy_network ?? "meowhub-egress-only";
  const memoryMb = input.memory_mb ?? 1024;
  const pidsLimit = input.pids_limit ?? 64;
  const skillsMount =
    input.skills_ro_mount === undefined ? "/data/skills:/skills:ro" : input.skills_ro_mount;
  const containerName = `mh-${crypto
    .createHash("sha256")
    .update(input.session_id, "utf8")
    .digest("hex")
    .slice(0, 16)}`;

  const argv: string[] = [
    "docker",
    "run",
    "--rm",
    "--name",
    containerName,
    "--user",
    "10001:10001",
    "--read-only",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges:true",
    "--pids-limit",
    String(pidsLimit),
    "--memory",
    `${memoryMb}m`,
    "--tmpfs",
    "/tmp:rw,noexec,nosuid,size=64m",
    "--network",
    egressNet,
  ];
  if (input.runtime) {
    argv.push("--runtime", input.runtime);
  }
  if (skillsMount) {
    argv.push("-v", skillsMount.endsWith(":ro") ? skillsMount : `${skillsMount}:ro`);
  }
  argv.push(input.image);

  return {
    container_name: containerName,
    argv,
    runtime: input.runtime ?? "runc",
    skills_ro_mount: skillsMount,
    network_options: { "com.docker.network.bridge.enable_icc": "false" },
    kill_process_on_timeout: true,
    podman_info_sigkill_timeout_ms: 5000,
  };
}

export interface PrewarmedPodSlot {
  readonly pod_name: string;
  readonly uid: string;
  claimed: boolean;
}

/**
 * Strictly One-Shot Non-Reusable K8s Prewarm Pool (AgentScope `WorkspacePrewarmMixin` pattern).
 */
export class K8sOneShotPrewarmPool {
  public readonly target_standby: number;
  private readonly _standby: PrewarmedPodSlot[] = [];
  private readonly _claimed = new Map<string, PrewarmedPodSlot>();
  private readonly _destroyed_uids: string[] = [];

  public constructor(targetStandby = 2) {
    this.target_standby = Math.max(1, targetStandby);
    this.refill();
  }

  public refill(): number {
    let added = 0;
    while (this._standby.length < this.target_standby) {
      const uid = crypto.randomBytes(16).toString("hex");
      const podName = `mh-sbx-${uid.slice(0, 12)}`;
      this._standby.push({ pod_name: podName, uid, claimed: false });
      added += 1;
    }
    return added;
  }

  public claimOneShot(sessionId: string): PrewarmedPodSlot {
    if (this._standby.length === 0) {
      this.refill();
    }
    const slot = this._standby.shift()!;
    slot.claimed = true;
    this._claimed.set(sessionId, slot);
    return slot;
  }

  public destroyWithUidPrecondition(sessionId: string): string | null {
    const slot = this._claimed.get(sessionId);
    if (!slot) return null;
    this._claimed.delete(sessionId);
    this._destroyed_uids.push(slot.uid);
    return slot.uid;
  }

  public get standby_count(): number {
    return this._standby.length;
  }

  public get destroyed_uids(): string[] {
    return [...this._destroyed_uids];
  }
}
