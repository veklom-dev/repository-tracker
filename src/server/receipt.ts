/**
 * Canonical CapabilityOS Evidence Receipt v1.1 schema unifying:
 *   - Browser pre-commit verification (ISO-06 kinetic proofreading)
 *   - Repository access verification (x402 / ECDSA P-256 Machine Passport)
 *   - MCP tool invocation verification (server-side RBAC & schema gate)
 *
 * Key v1.1 hardening:
 *   - Discriminated union correlates top-level `surface` with `context.surface`.
 *   - Runtime validator rejects malformed receipts and mismatched surfaces.
 *   - Explicit `execution_status` separates ALLOW decisions from actual execution.
 *   - `evidence_digest` binds the canonical context via SHA-256.
 *   - `schema_version: "1.1"` is written last so input cannot override it.
 */

import crypto from "crypto";

export type ReceiptSurface = "browser.iso06" | "repo.x402" | "mcp.tool";
export type ReceiptDecision = "ALLOW" | "DENY";
export type ExecutionStatus = "NOT_EXECUTED" | "EXECUTED" | "FAILED";
export type KeyBacking = "TPM_CNG" | "SOFTWARE_KEY" | "NONE";

export interface BrowserProofContext {
  surface: "browser.iso06";
  url_origin: string;
  bid: string;
  tag_name: string;
  class_name?: string;
  cursor?: string;
  visible_text?: string;
  overlay_blocked?: boolean;
  spoof_blocked?: boolean;
}

export interface RepoProofContext {
  surface: "repo.x402";
  repository: string;
  action: string;
  client_id: string;
  algorithm: "ECDSA_P256" | "ECDSA_SECP256K1";
  public_key_fingerprint?: string;
  nonce?: string;
}

export interface McpProofContext {
  surface: "mcp.tool";
  server_name: string;
  tool_name: string;
  schema_valid: boolean;
  caller_role: string;
}

interface CapabilityReceiptBase {
  schema_version: "1.1";
  receipt_id: string;
  timestamp_utc: string;
  machine_id: string;
  actor_id: string;
  action: string;
  policy_id: string;
  decision: ReceiptDecision;
  execution_status: ExecutionStatus;
  reason: string;
  key_backing: KeyBacking;
  key_backing_verified: boolean;
  evidence_digest: string;
  latency_ms?: number;
}

export type CapabilityReceipt =
  | (CapabilityReceiptBase & { surface: "browser.iso06"; context: BrowserProofContext })
  | (CapabilityReceiptBase & { surface: "repo.x402"; context: RepoProofContext })
  | (CapabilityReceiptBase & { surface: "mcp.tool"; context: McpProofContext });

export type CapabilityReceiptInput =
  | {
      surface: "browser.iso06";
      machine_id: string;
      actor_id: string;
      action: string;
      policy_id?: string;
      decision: ReceiptDecision;
      execution_status?: ExecutionStatus;
      reason: string;
      key_backing: KeyBacking;
      key_backing_verified?: boolean;
      latency_ms?: number;
      context: BrowserProofContext;
    }
  | {
      surface: "repo.x402";
      machine_id: string;
      actor_id: string;
      action: string;
      policy_id?: string;
      decision: ReceiptDecision;
      execution_status?: ExecutionStatus;
      reason: string;
      key_backing: KeyBacking;
      key_backing_verified?: boolean;
      latency_ms?: number;
      context: RepoProofContext;
    }
  | {
      surface: "mcp.tool";
      machine_id: string;
      actor_id: string;
      action: string;
      policy_id?: string;
      decision: ReceiptDecision;
      execution_status?: ExecutionStatus;
      reason: string;
      key_backing: KeyBacking;
      key_backing_verified?: boolean;
      latency_ms?: number;
      context: McpProofContext;
    };

export function computeEvidenceDigest(context: CapabilityReceipt["context"]): string {
  const keys = Object.keys(context).sort();
  const canonical = JSON.stringify(
    Object.fromEntries(keys.map((k) => [k, (context as unknown as Record<string, unknown>)[k]]))
  );
  return crypto.createHash("sha256").update(canonical).digest("hex");
}

export interface ReceiptValidationResult {
  valid: boolean;
  reason?: string;
}

export function validateCapabilityReceipt(input: unknown): ReceiptValidationResult {
  if (!input || typeof input !== "object") {
    return { valid: false, reason: "Receipt must be a non-null object." };
  }
  const r = input as Record<string, unknown>;
  if (r.schema_version !== "1.1") {
    return { valid: false, reason: `Unsupported schema_version: ${String(r.schema_version)}` };
  }
  const ctx = r.context as Record<string, unknown> | undefined;
  if (!ctx || typeof ctx !== "object") {
    return { valid: false, reason: "Receipt context must be a non-null object." };
  }
  if (r.surface !== ctx.surface) {
    return {
      valid: false,
      reason: `Surface mismatch: receipt.surface=${String(r.surface)} != context.surface=${String(ctx.surface)}`,
    };
  }
  if (r.decision !== "ALLOW" && r.decision !== "DENY") {
    return { valid: false, reason: `Invalid decision: ${String(r.decision)}` };
  }
  if (
    r.execution_status !== "NOT_EXECUTED" &&
    r.execution_status !== "EXECUTED" &&
    r.execution_status !== "FAILED"
  ) {
    return { valid: false, reason: `Invalid execution_status: ${String(r.execution_status)}` };
  }
  if (r.decision === "DENY" && r.execution_status === "EXECUTED") {
    return { valid: false, reason: "Invariant violation: DENY receipt cannot have execution_status=EXECUTED." };
  }
  if (typeof r.machine_id !== "string" || !r.machine_id) {
    return { valid: false, reason: "Missing machine_id." };
  }
  if (typeof r.evidence_digest !== "string" || r.evidence_digest.length !== 64) {
    return { valid: false, reason: "Invalid or missing SHA-256 evidence_digest." };
  }
  return { valid: true };
}

export function createCapabilityReceipt(input: CapabilityReceiptInput): CapabilityReceipt {
  const receipt = {
    schema_version: "1.1" as const,
    receipt_id: `rcpt_${crypto.randomBytes(8).toString("hex")}`,
    timestamp_utc: new Date().toISOString(),
    surface: input.surface,
    machine_id: input.machine_id,
    actor_id: input.actor_id,
    action: input.action,
    policy_id: input.policy_id ?? "capabilityos.default.v1",
    decision: input.decision,
    execution_status:
      input.execution_status ?? (input.decision === "DENY" ? "NOT_EXECUTED" : "NOT_EXECUTED"),
    reason: input.reason,
    key_backing: input.key_backing,
    key_backing_verified: input.key_backing_verified ?? false,
    evidence_digest: computeEvidenceDigest(input.context),
    ...(input.latency_ms !== undefined ? { latency_ms: input.latency_ms } : {}),
    context: input.context,
  } as CapabilityReceipt;

  const check = validateCapabilityReceipt(receipt);
  if (!check.valid) {
    throw new Error(`Invalid CapabilityReceipt v1.1: ${check.reason}`);
  }
  return receipt;
}
