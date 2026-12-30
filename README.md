# VEKLOM Verified Repository Access
**Machine Identity. Governed Execution. Verifiable Evidence.**

A Windows-first security application built on CapabilityOS that authorizes, attributes, and audits repository operations initiated by developers, automation, and AI agents.

## Honest Security Boundary

- **What it CAN do:** Enforce fail-closed capability checks and record tamper-evident SHA-256 hash-chained receipts for operations on **enrolled, monitored endpoints**.
- **What it CANNOT do:** Identify anonymous external machines cloning a public GitHub repository, revoke data already transferred, or prove truthfulness of an event before it entered the ledger.
- **Curve & TPM honesty:** Default signing uses **ECDSA P-256 (`prime256v1`)**, which is compatible with Windows CNG / Microsoft Platform Crypto Provider (TPM 2.0). `secp256k1` is retained only for x402 compatibility and is **never** claimed as TPM-backed. Local demos explicitly mark `key_backing: "SOFTWARE_KEY"`.

## What Is Verified Today

| Capability | Status | Evidence |
| :--- | :--- | :--- |
| SHA-256 hash-chained ledger (`src/server/ledger.ts`) | Verified | `npx tsx scripts/verify-core.ts` |
| ECDSA P-256 & secp256k1 passport verification (`src/server/x402.ts`) | Verified | `npx tsx scripts/verify-core.ts` |
| 5-step demo: enroll → authorize → fail-closed → ledger → replay reject | Verified | `npx tsx scripts/demo-verified-repo-access.ts` |
| Windows TPM 2.0 CNG key binding | Not yet demonstrated | Planned (requires Windows CNG host integration) |
| Git Credential Manager / ETW process attribution | Not yet demonstrated | Planned |

## Quick Start

```bash
npm install
npx tsx scripts/verify-core.ts
npx tsx scripts/demo-verified-repo-access.ts
npm run lint
npm run build
```

## Windows verification evidence

Use the Windows software job and its uploaded manifest for the exact commit and run attempt. The separate TPM inventory runs on another hosted runner. An inventory success means the probe completed. Hardware-backed signing and physical TPM attestation remain unverified even when a device reports ready.

After a fresh build in a clean checkout, run `npx --no-install tsx scripts/generate-verification-manifest.ts` for a local hash inventory. Local generation leaves Windows verification unconfirmed. The generated file is excluded from Git so it cannot identify an earlier commit as the current build.
