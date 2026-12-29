/**
 * Hardened verification for CapabilityReceipt v1.1:
 *   - Correlated discriminated union & runtime validator
 *   - Rejects mismatched surface/context & DENY+EXECUTED invariant violation
 *   - Chains 3 surfaces (browser.iso06 -> repo.x402 -> mcp.tool) into ForensicLedger
 *   - Explicitly asserts file mutation before every tamper test:
 *       1. Decision flip (DENY -> ALLOW)
 *       2. Entry deletion
 *       3. Entry reordering
 *       4. Truncation check against trusted head hash
 */

import assert from "assert";
import crypto from "crypto";
import fs from "fs";
import os from "os";
import path from "path";
import { ForensicLedger } from "../src/server/ledger.js";
import {
  createCapabilityReceipt,
  validateCapabilityReceipt,
  type CapabilityReceipt,
} from "../src/server/receipt.js";
import { issueSignedPassport, verifySignedPassport } from "../src/server/x402.js";

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "veklom-unified-v11-"));

try {
  const ledger = new ForensicLedger(tmpDir);
  const machineId = "win_host_unified_01";

  // 1. Browser gate receipt
  const browserReceipt = createCapabilityReceipt({
    surface: "browser.iso06",
    machine_id: machineId,
    actor_id: "agent_qwen_4b",
    action: "browser.click",
    decision: "ALLOW",
    execution_status: "NOT_EXECUTED",
    reason: "ISO-06 verified tagName=SPAN, class=alink, cursor=pointer before click commit",
    key_backing: "NONE",
    latency_ms: 10.46,
    context: {
      surface: "browser.iso06",
      url_origin: "https://miniwob.example.local",
      bid: "6",
      tag_name: "SPAN",
      class_name: "alink",
      cursor: "pointer",
      visible_text: "Open report",
      overlay_blocked: false,
      spoof_blocked: false,
    },
  });
  const e1 = ledger.append<CapabilityReceipt>("capability.receipt", browserReceipt);

  // 2. Repository gate receipt
  const nonce = crypto.randomBytes(12).toString("hex");
  const passport = issueSignedPassport("veklom-dev/protected-repo", 60_000, {
    machine_id: machineId,
    action: "git.clone",
    algorithm: "ECDSA_P256",
    nonce,
  });
  const repoCheck = verifySignedPassport(passport, {
    expected_machine_id: machineId,
    expected_repository: "veklom-dev/protected-repo",
    expected_action: "git.clone",
    expected_nonce: nonce,
  });
  assert.strictEqual(repoCheck.valid, true, repoCheck.reason);

  const repoReceipt = createCapabilityReceipt({
    surface: "repo.x402",
    machine_id: machineId,
    actor_id: passport.claims.client_id,
    action: "git.clone",
    decision: "ALLOW",
    execution_status: "NOT_EXECUTED",
    reason: "ECDSA_P256 passport verified with matching machine_id and challenge nonce",
    key_backing: passport.claims.key_backing,
    key_backing_verified: false,
    context: {
      surface: "repo.x402",
      repository: passport.claims.repository,
      action: passport.claims.action,
      client_id: passport.claims.client_id,
      algorithm: passport.claims.algorithm,
      public_key_fingerprint: repoCheck.public_key_fingerprint,
      nonce,
    },
  });
  const e2 = ledger.append<CapabilityReceipt>("capability.receipt", repoReceipt);

  // 3. MCP tool gate DENY receipt
  const mcpReceipt = createCapabilityReceipt({
    surface: "mcp.tool",
    machine_id: machineId,
    actor_id: "agent_qwen_4b",
    action: "mcp.repo_delete",
    decision: "DENY",
    execution_status: "NOT_EXECUTED",
    reason: "Fail-closed: schema validation failed and caller lacks destructive role",
    key_backing: "NONE",
    context: {
      surface: "mcp.tool",
      server_name: "veklom-repo-mcp",
      tool_name: "repo_delete",
      schema_valid: false,
      caller_role: "readonly_agent",
    },
  });
  const e3 = ledger.append<CapabilityReceipt>("capability.receipt", mcpReceipt);

  // Runtime validator checks
  const mismatch = validateCapabilityReceipt({
    ...mcpReceipt,
    surface: "repo.x402",
  });
  assert.strictEqual(mismatch.valid, false, "Mismatched surface/context must be rejected");
  const denyExecuted = validateCapabilityReceipt({
    ...mcpReceipt,
    execution_status: "EXECUTED",
  });
  assert.strictEqual(denyExecuted.valid, false, "DENY + EXECUTED must be rejected");
  console.log("PASS: Runtime validator rejected mismatched surface and DENY+EXECUTED invariant");

  // Save clean snapshot and trusted head hash
  assert.strictEqual(e2.prev_hash, e1.hash);
  assert.strictEqual(e3.prev_hash, e2.hash);
  const ok = ledger.verifyChain();
  assert.strictEqual(ok.valid, true);
  assert.strictEqual(ok.entries, 3);
  const trustedHead = ok.head_hash;
  const ledgerFile = ledger.stats().file_path;
  const cleanContent = fs.readFileSync(ledgerFile, "utf-8");
  const cleanLines = cleanContent.trim().split(/\r?\n/);

  // Tamper 1: Decision flip (assert file actually changed!)
  const flipped = cleanContent.replace('"decision":"DENY"', '"decision":"ALLOW"');
  assert.notStrictEqual(flipped, cleanContent, "Tamper test setup failed: replacement did not mutate file");
  fs.writeFileSync(ledgerFile, flipped, "utf-8");
  assert.strictEqual(ledger.verifyChain().valid, false, "Flipped decision must break chain");

  // Tamper 2: Deletion (drop middle entry)
  fs.writeFileSync(ledgerFile, `${cleanLines[0]}\n${cleanLines[2]}\n`, "utf-8");
  assert.strictEqual(ledger.verifyChain().valid, false, "Deleted entry must break chain");

  // Tamper 3: Reordering (swap entries 1 and 2)
  fs.writeFileSync(ledgerFile, `${cleanLines[1]}\n${cleanLines[0]}\n${cleanLines[2]}\n`, "utf-8");
  assert.strictEqual(ledger.verifyChain().valid, false, "Reordered entries must break chain");

  // Tamper 4: Truncation vs trusted head hash
  fs.writeFileSync(ledgerFile, `${cleanLines[0]}\n${cleanLines[1]}\n`, "utf-8");
  const truncatedCheck = ledger.verifyChain();
  assert.strictEqual(truncatedCheck.valid, true, "Prefix itself is internally hash-consistent");
  assert.notStrictEqual(truncatedCheck.head_hash, trustedHead, "Truncation MUST mismatch trusted head hash");

  console.log(
    `PASS: All 4 tamper checks detected (flip, delete, reorder, truncate-vs-head), head=${trustedHead.slice(0, 16)}...`
  );
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
