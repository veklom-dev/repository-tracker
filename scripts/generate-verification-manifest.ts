/**
 * Generates a machine-readable Independent Verification Package manifest
 * for VEKLOM CapabilityOS (Verified Repository Access).
 *
 * Strictly distinguishes verified local checks from pending hardware/CI gates.
 */

import { execSync } from "child_process";
import crypto from "crypto";
import fs from "fs";
import os from "os";
import path from "path";

function sha256File(relPath: string): string | null {
  const full = path.join(process.cwd(), relPath);
  if (!fs.existsSync(full)) return null;
  const buf = fs.readFileSync(full);
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function getGitSha(): string {
  try {
    return execSync("git rev-parse HEAD", { encoding: "utf-8" }).trim();
  } catch {
    return "unknown";
  }
}

function isWorkingTreeClean(): boolean {
  try {
    return execSync("git status --porcelain", { encoding: "utf-8" }).trim().length === 0;
  } catch {
    return false;
  }
}

const artifactPaths = [
  "src/server/ledger.ts",
  "src/server/x402.ts",
  "src/server/receipt.ts",
  "scripts/verify-core.ts",
  "scripts/demo-verified-repo-access.ts",
  "scripts/verify-unified-receipts.ts",
  "scripts/e2e-live-three-surface.ts",
  ".github/workflows/verify-capabilityos.yml",
  "scripts/setup-azure-vtpm-runner.ps1",
  "dist/server.cjs",
  "dist/index.html",
];

const artifacts = artifactPaths.map((p) => ({
  path: p,
  sha256: sha256File(p),
}));

const manifest = {
  package_name: "VEKLOM CapabilityOS: Independent Verification Package",
  schema_version: "1.0",
  generated_at_utc: new Date().toISOString(),
  positioning:
    "VEKLOM CapabilityOS provides a governed execution and evidence layer for autonomous agents, with locally demonstrated authorization enforcement across browser, repository, and MCP operations. Independent Windows and hardware-backed verification remain in progress.",
  git_commit_sha: getGitSha(),
  working_tree_clean: isWorkingTreeClean(),
  environment: {
    platform: os.platform(),
    release: os.release(),
    arch: os.arch(),
    node_version: process.version,
    hostname_redacted: true,
  },
  evidence_status: {
    unified_receipt_v11_schema: "LOCAL_VERIFIED",
    cryptographic_authorization_p256: "LOCAL_VERIFIED_SOFTWARE_KEY",
    three_surface_live_e2e_enforcement: "LOCAL_VERIFIED",
    cross_machine_replay_rejection: "LOCAL_VERIFIED_SOFTWARE_KEY",
    clean_windows_ci_execution: "PENDING_GITHUB_AUTH",
    azure_vtpm_key_custody: "PENDING_AZURE_AUTH",
    physical_tpm_attestation: "NOT_DEMONSTRATED",
    independent_third_party_reproduction: "PENDING",
  },
  limitations: [
    "Does not identify anonymous external machines cloning public GitHub repositories.",
    "Local demos use key_backing=SOFTWARE_KEY; ECDSA P-256 is CNG/TPM-compatible but not yet hardware-bound.",
    "Azure vTPM verification is distinct from independently controlled physical TPM attestation.",
    "Hash chaining provides tamper evidence against modification when a trusted chain head is preserved, not proof of pre-ingestion truthfulness.",
    "Local process containment cannot revoke repository data already transferred.",
  ],
  reviewer_commands: [
    "npm ci",
    "npx tsx scripts/verify-core.ts",
    "npx tsx scripts/demo-verified-repo-access.ts",
    "npx tsx scripts/verify-unified-receipts.ts",
    "npx tsx scripts/e2e-live-three-surface.ts",
    "npm run lint",
    "npm run build",
  ],
  artifacts,
};

const outPath = path.join(process.cwd(), "verification-manifest.json");
fs.writeFileSync(outPath, `${JSON.stringify(manifest, null, 2)}\n`, "utf-8");
console.log(`Wrote ${outPath} (git_sha=${manifest.git_commit_sha.slice(0, 12)}, artifacts=${artifacts.length})`);
