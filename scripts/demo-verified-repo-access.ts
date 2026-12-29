/**
 * End-to-end demonstration of VEKLOM Verified Repository Access (5 Capabilities):
 *   1. Verified machine enrollment (CNG/TPM-compatible ECDSA P-256)
 *   2. Governed repository access (challenge-bound git.clone request)
 *   3. Fail-closed authorization (expired + unauthorized repo/action rejected)
 *   4. Verifiable forensic evidence (SHA-256 hash-chained ledger)
 *   5. Cross-machine replay rejection (copied credential rejected on Machine B)
 *
 * Honest labeling: This script runs with `key_backing: "SOFTWARE_KEY"`.
 * Hardware TPM 2.0 backing requires Windows CNG Platform Crypto Provider integration.
 */

import assert from "assert";
import crypto from "crypto";
import fs from "fs";
import os from "os";
import path from "path";
import { ForensicLedger } from "../src/server/ledger.js";
import { issueSignedPassport, verifySignedPassport } from "../src/server/x402.js";

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "veklom-vra-demo-"));

try {
  const ledger = new ForensicLedger(tmpDir);
  const machineA = "win_machine_A_enrolled";
  const machineB = "win_machine_B_attacker";
  const protectedRepo = "veklom-dev/protected-repo";
  const challengeNonce = crypto.randomBytes(16).toString("hex");

  // 1. Enroll Machine A with ECDSA P-256 (TPM/CNG-compatible curve)
  const passportA = issueSignedPassport(protectedRepo, 60_000, {
    machine_id: machineA,
    action: "git.clone",
    algorithm: "ECDSA_P256",
    nonce: challengeNonce,
  });
  assert.strictEqual(passportA.claims.algorithm, "ECDSA_P256");
  assert.strictEqual(passportA.claims.key_backing, "SOFTWARE_KEY");
  ledger.append("identity.registered", {
    machine_id: machineA,
    algorithm: passportA.claims.algorithm,
    key_backing: passportA.claims.key_backing,
  });
  console.log("[1/5] PASS: Machine A enrolled (ECDSA_P256, key_backing=SOFTWARE_KEY)");

  // 2. Governed repository access (valid challenge + machine + repo + action)
  const allowRes = verifySignedPassport(passportA, {
    expected_machine_id: machineA,
    expected_repository: protectedRepo,
    expected_action: "git.clone",
    expected_nonce: challengeNonce,
  });
  assert.strictEqual(allowRes.valid, true, allowRes.reason);
  ledger.append("x402.verified", {
    machine_id: machineA,
    repository: protectedRepo,
    action: "git.clone",
    fingerprint: allowRes.public_key_fingerprint,
  });
  console.log("[2/5] PASS: Governed git.clone AUTHORIZED for Machine A");

  // 3a. Fail-closed: expired capability
  const expiredPassport = issueSignedPassport(protectedRepo, -5_000, {
    machine_id: machineA,
    action: "git.clone",
    algorithm: "ECDSA_P256",
    nonce: challengeNonce,
  });
  const expiredRes = verifySignedPassport(expiredPassport, {
    expected_machine_id: machineA,
    expected_repository: protectedRepo,
    expected_action: "git.clone",
    expected_nonce: challengeNonce,
  });
  assert.strictEqual(expiredRes.valid, false);
  ledger.append("x402.rejected", { reason: expiredRes.reason, machine_id: machineA });

  // 3b. Fail-closed: unauthorized repo/action
  const wrongActionRes = verifySignedPassport(passportA, {
    expected_machine_id: machineA,
    expected_repository: protectedRepo,
    expected_action: "git.push",
    expected_nonce: challengeNonce,
  });
  assert.strictEqual(wrongActionRes.valid, false);
  ledger.append("x402.rejected", { reason: wrongActionRes.reason, machine_id: machineA });
  console.log("[3/5] PASS: Fail-closed rejected expired & unauthorized capability");

  // 5. Cross-machine replay rejection: copied passportA presented by Machine B
  const replayRes = verifySignedPassport(passportA, {
    expected_machine_id: machineB,
    expected_repository: protectedRepo,
    expected_action: "git.clone",
    expected_nonce: challengeNonce,
  });
  assert.strictEqual(replayRes.valid, false);
  assert.ok(replayRes.reason?.includes("Cross-machine replay rejected"));
  ledger.append("x402.rejected", {
    reason: replayRes.reason,
    presented_by: machineB,
    original_machine_id: machineA,
  });
  console.log("[5/5] PASS: Cross-machine replay REJECTED on Machine B");

  // 4. Verify complete SHA-256 hash-chained forensic evidence
  const chainCheck = ledger.verifyChain();
  assert.strictEqual(chainCheck.valid, true, chainCheck.reason);
  assert.strictEqual(chainCheck.entries, 5);
  console.log(`[4/5] PASS: Forensic ledger verified (${chainCheck.entries} entries, head=${chainCheck.head_hash.slice(0, 16)}...)`);
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
