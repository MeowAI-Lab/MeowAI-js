/**
 * Deterministic WorkflowRuntime with SHA-256 WorkflowJournal (Prevents interrupt() Double-Execution).
 */

import crypto from "node:crypto";

import { canonicalizeJcs } from "@meowai/core";

export class WorkflowInterrupt extends Error {
  public readonly step_name: string;
  public readonly ticket_id: string;
  public readonly reason: string;

  public constructor(options: { stepName: string; ticketId: string; reason: string }) {
    super(options.reason);
    this.name = "WorkflowInterrupt";
    this.step_name = options.stepName;
    this.ticket_id = options.ticketId;
    this.reason = options.reason;
  }
}

export interface JournalEntry {
  readonly step_name: string;
  readonly input_sha256: string;
  readonly output_sha256: string;
  readonly output: unknown;
}

export class WorkflowJournal {
  public readonly run_id: string;
  public readonly entries = new Map<string, JournalEntry>();

  public constructor(runId: string) {
    this.run_id = runId;
  }

  public record(stepName: string, stepInput: unknown, output: unknown): JournalEntry {
    const entry: JournalEntry = Object.freeze({
      step_name: stepName,
      input_sha256: crypto.createHash("sha256").update(canonicalizeJcs(stepInput)).digest("hex"),
      output_sha256: crypto.createHash("sha256").update(canonicalizeJcs(output)).digest("hex"),
      output,
    });
    this.entries.set(stepName, entry);
    return entry;
  }

  public getVerified(stepName: string, stepInput: unknown): [boolean, unknown] {
    const entry = this.entries.get(stepName);
    if (!entry) {
      return [false, null];
    }
    const expectedIn = crypto.createHash("sha256").update(canonicalizeJcs(stepInput)).digest("hex");
    const actualOut = crypto
      .createHash("sha256")
      .update(canonicalizeJcs(entry.output))
      .digest("hex");
    if (entry.input_sha256 !== expectedIn || entry.output_sha256 !== actualOut) {
      throw new Error(`WorkflowJournal integrity mismatch on step ${JSON.stringify(stepName)}.`);
    }
    return [true, entry.output];
  }
}

export type StepFunc<T = unknown> = (stepInput: Record<string, unknown>) => Promise<T>;

export class WorkflowRuntime {
  private readonly _journal: WorkflowJournal;

  public constructor(journal: WorkflowJournal) {
    this._journal = journal;
  }

  public get journal(): WorkflowJournal {
    return this._journal;
  }

  public async runStep<T = unknown>(
    stepName: string,
    fn: StepFunc<T>,
    options: { stepInput: Record<string, unknown> },
  ): Promise<T> {
    const [hit, cached] = this._journal.getVerified(stepName, options.stepInput);
    if (hit) {
      return cached as T;
    }
    const output = await fn(options.stepInput);
    this._journal.record(stepName, options.stepInput, output);
    return output;
  }
}
