import assert from "assert";
import fs from "fs";
import os from "os";
import path from "path";
import { ForensicLedger } from "../src/server/ledger.js";
import { issueSignedPassport, verifySignedPassport } from "../src/server/x402.js";

// 1. Test ForensicLedger integrity & tamper detection
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "veklom-ledger-test-"));
try {
  const ledger = new ForensicLedger(tmpDir);
  const e1 = ledger.append("identity.registered", { workspace_id: "ws_test" });
  const e2 = ledger.append("x402.verified", { client_id: "m2m_test", amount_usd: 0.002 });

  assert.strictEqual(e1.seq, 1);
  assert.strictEqual(e2.prev_hash, e1.hash);

  const okCheck = ledger.verifyChain();
  assert.strictEqual(okCheck.valid, true, "Expected valid chain");
  assert.strictEqual(okCheck.entries, 2);

  // Tamper with entry 1 on disk
  const ledgerFile = ledger.stats().file_path;
  const tampered = fs.readFileSync(ledgerFile, "utf-8").replace("ws_test", "ws_hacked");
  fs.writeFileSync(ledgerFile, tampered, "utf-8");

  const badCheck = ledger.verifyChain();
  assert.strictEqual(badCheck.valid, false, "Expected tampered chain to fail verification");
  console.log("PASS: ForensicLedger hash-chain integrity & tamper detection");
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

// 2. Test ECDSA secp256k1 x402 passport signing & fail-closed rejection
const passport = issueSignedPassport("veklom-dev/repository-tracker");
const validRes = verifySignedPassport(passport);
assert.strictEqual(validRes.valid, true, "Expected valid signed passport");
assert.ok(validRes.public_key_fingerprint?.startsWith("0x"));

// Tampered claim must fail
const tamperedClaim = {
  ...passport,
  claims: { ...passport.claims, repository: "attacker/evil" },
};
const tamperedRes = verifySignedPassport(tamperedClaim);
assert.strictEqual(tamperedRes.valid, false, "Expected tampered passport to be rejected");

// Expired passport must fail
const expired = issueSignedPassport("veklom-dev/repository-tracker", -1000);
const expiredRes = verifySignedPassport(expired);
assert.strictEqual(expiredRes.valid, false, "Expected expired passport to be rejected");

console.log("PASS: x402 ECDSA secp256k1 signing, verification & fail-closed rejection");
