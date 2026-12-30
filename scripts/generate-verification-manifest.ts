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

const sha = execSync("git rev-parse HEAD", { encoding: "utf8" }).trim();
const dirty = execSync("git status --porcelain --untracked-files=all", { encoding: "utf8" }).trim();
if (dirty) throw new Error("Generate evidence from a clean checkout");
if (process.env.GITHUB_SHA && process.env.GITHUB_SHA !== sha) {
  throw new Error("The checkout does not match the workflow SHA");
}
const verified = process.env.GITHUB_ACTIONS === "true" &&
  process.platform === "win32" && process.env.GITHUB_SHA === sha &&
  process.env.SOFTWARE_CHECKS_PASSED === "true";

function sha256File(relPath: string): string {
  return crypto.createHash("sha256").update(fs.readFileSync(relPath)).digest("hex");
}

const artifactPaths = [
  "package.json",
  "package-lock.json",
  "scripts/generate-verification-manifest.ts",
  "src/server/ledger.ts",
  "src/server/x402.ts",
  "src/server/receipt.ts",
  "scripts/verify-core.ts",
  "scripts/demo-verified-repo-access.ts",
  "scripts/verify-unified-receipts.ts",
  "scripts/e2e-live-three-surface.ts",
  ".github/workflows/verify-capabilityos.yml",
  "scripts/setup-azure-vtpm-runner.ps1",
  ...fs.readdirSync("dist", {recursive: true, encoding: "utf8"})
    .map(file => "dist/" + file.split(path.sep).join("/"))
    .filter(file => fs.statSync(file).isFile()).sort(),
];

for (const required of ["dist/index.html", "dist/server.cjs"]) {
  if (!artifactPaths.includes(required)) throw new Error("Missing " + required);
}

const artifacts = artifactPaths.map((p) => ({
  path: p,
  sha256: sha256File(p),
}));

const manifest = {
  package_name: "VEKLOM CapabilityOS: Independent Verification Package",
  schema_version: "1.1",
  generated_at_utc: new Date().toISOString(),
  git_commit_sha: sha,
  working_tree_clean: true,
  run_id: process.env.GITHUB_RUN_ID ?? null,
  run_attempt: process.env.GITHUB_RUN_ATTEMPT ?? null,
  repository: process.env.GITHUB_REPOSITORY ?? null,
  environment: {
    platform: os.platform(),
    release: os.release(),
    arch: os.arch(),
    node_version: process.version,
    hostname_redacted: true,
  },
  evidence_status: {
    windows_software_checks: verified ? "PASSED" : "NOT_VERIFIED",
    key_backing: "SOFTWARE_KEY",
    physical_tpm_attestation: "NOT_DEMONSTRATED",
    azure_vtpm_key_custody: "NOT_DEMONSTRATED",
    three_surface_live_e2e_enforcement: "NOT_RUN",
    independent_third_party_reproduction: "NOT_VERIFIED",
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
    "npm audit --audit-level=low",
    "npx tsx scripts/verify-core.ts",
    "npx tsx scripts/demo-verified-repo-access.ts",
    "npx tsx scripts/verify-unified-receipts.ts",
    "npm run lint",
    "npm run build",
  ],
  artifacts,
};

const outPath = path.join(process.cwd(), "verification-manifest.json");
fs.writeFileSync(outPath, `${JSON.stringify(manifest, null, 2)}\n`, "utf-8");
console.log(`Wrote ${outPath} (git_sha=${manifest.git_commit_sha.slice(0, 12)}, artifacts=${artifacts.length})`);
