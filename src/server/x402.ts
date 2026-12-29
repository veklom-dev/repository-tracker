/**
 * Real ECDSA Machine Passport signing & fail-closed verification
 * for VEKLOM Verified Repository Access (CapabilityOS / x402 Gateway).
 *
 * Curve note:
 * - Default is `ECDSA_P256` (`prime256v1` / NIST P-256), which is compatible with
 *   Windows CNG / Microsoft Platform Crypto Provider (TPM 2.0).
 * - `ECDSA_SECP256K1` is retained for x402 / Web3 compatibility ONLY and is
 *   never claimed to be TPM-backed.
 */

import crypto from "crypto";

export type PassportAlgorithm = "ECDSA_P256" | "ECDSA_SECP256K1";

export interface X402PassportClaims {
  client_id: string;
  machine_id: string;
  repository: string;
  action: string;
  algorithm: PassportAlgorithm;
  key_backing: "TPM_CNG" | "SOFTWARE_KEY";
  issued_at: string;
  expires_at: string;
  nonce: string;
}

export interface SignedX402Passport {
  claims: X402PassportClaims;
  public_key_pem: string;
  signature_b64: string;
}

const CURVE_MAP: Record<PassportAlgorithm, string> = {
  ECDSA_P256: "prime256v1",
  ECDSA_SECP256K1: "secp256k1",
};

export function canonicalizeClaims(claims: X402PassportClaims): string {
  return JSON.stringify({
    action: claims.action,
    algorithm: claims.algorithm,
    client_id: claims.client_id,
    expires_at: claims.expires_at,
    issued_at: claims.issued_at,
    key_backing: claims.key_backing,
    machine_id: claims.machine_id,
    nonce: claims.nonce,
    repository: claims.repository,
  });
}

export function issueSignedPassport(
  repository: string,
  ttlMs = 365 * 24 * 60 * 60 * 1000,
  options?: {
    machine_id?: string;
    action?: string;
    algorithm?: PassportAlgorithm;
    nonce?: string;
  }
): SignedX402Passport {
  const algorithm: PassportAlgorithm = options?.algorithm ?? "ECDSA_P256";
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
    namedCurve: CURVE_MAP[algorithm],
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });

  const now = Date.now();
  const claims: X402PassportClaims = {
    client_id: `m2m_client_${crypto.randomBytes(6).toString("hex")}`,
    machine_id: options?.machine_id ?? `win_${crypto.randomBytes(6).toString("hex")}`,
    repository,
    action: options?.action ?? "git.clone",
    algorithm,
    key_backing: "SOFTWARE_KEY",
    issued_at: new Date(now).toISOString(),
    expires_at: new Date(now + ttlMs).toISOString(),
    nonce: options?.nonce ?? crypto.randomBytes(12).toString("hex"),
  };

  const payload = Buffer.from(canonicalizeClaims(claims), "utf-8");
  const signature = crypto.sign("sha256", payload, privateKey);

  return {
    claims,
    public_key_pem: publicKey,
    signature_b64: signature.toString("base64"),
  };
}

export interface PassportVerificationResult {
  valid: boolean;
  reason?: string;
  claims?: X402PassportClaims;
  public_key_fingerprint?: string;
}

export interface VerificationExpectation {
  expected_machine_id?: string;
  expected_repository?: string;
  expected_action?: string;
  expected_nonce?: string;
}

export function verifySignedPassport(
  input: unknown,
  expectation?: VerificationExpectation
): PassportVerificationResult {
  if (!input || typeof input !== "object") {
    return { valid: false, reason: "Passport payload must be a JSON object." };
  }

  const candidate = input as Partial<SignedX402Passport>;
  if (!candidate.claims || !candidate.public_key_pem || !candidate.signature_b64) {
    return {
      valid: false,
      reason: "Missing required fields: claims, public_key_pem, signature_b64.",
    };
  }

  const { claims, public_key_pem, signature_b64 } = candidate;
  if (claims.algorithm !== "ECDSA_P256" && claims.algorithm !== "ECDSA_SECP256K1") {
    return { valid: false, reason: `Unsupported algorithm: ${String(claims.algorithm)}` };
  }

  const exp = Date.parse(claims.expires_at);
  if (!Number.isFinite(exp) || exp <= Date.now()) {
    return { valid: false, reason: "Passport has expired or has an invalid expires_at timestamp." };
  }

  try {
    const payload = Buffer.from(canonicalizeClaims(claims), "utf-8");
    const sig = Buffer.from(signature_b64, "base64");
    const ok = crypto.verify("sha256", payload, public_key_pem, sig);
    if (!ok) {
      return { valid: false, reason: "ECDSA signature verification failed." };
    }

    if (expectation?.expected_machine_id && claims.machine_id !== expectation.expected_machine_id) {
      return {
        valid: false,
        reason: `Cross-machine replay rejected: expected machine_id ${expectation.expected_machine_id}, got ${claims.machine_id}.`,
      };
    }

    if (expectation?.expected_repository && claims.repository !== expectation.expected_repository) {
      return {
        valid: false,
        reason: `Unauthorized repository: expected ${expectation.expected_repository}, got ${claims.repository}.`,
      };
    }

    if (expectation?.expected_action && claims.action !== expectation.expected_action) {
      return {
        valid: false,
        reason: `Unauthorized action: expected ${expectation.expected_action}, got ${claims.action}.`,
      };
    }

    if (expectation?.expected_nonce && claims.nonce !== expectation.expected_nonce) {
      return {
        valid: false,
        reason: "Challenge nonce mismatch (replay or stale authorization rejected).",
      };
    }

    const fingerprint = crypto
      .createHash("sha256")
      .update(public_key_pem)
      .digest("hex")
      .substring(0, 32);

    return {
      valid: true,
      claims,
      public_key_fingerprint: `0x${fingerprint}`,
    };
  } catch {
    return { valid: false, reason: "Invalid public key PEM or malformed signature encoding." };
  }
}
