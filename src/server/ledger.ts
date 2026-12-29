/**
 * Append-only, SHA-256 hash-chained forensic ledger persisted to disk (JSONL).
 * Zero external native dependencies — uses Node built-in `fs` and `crypto`.
 *
 * Every line is a canonical JSON record linked to the previous line via `prev_hash`.
 * Mutating or deleting any historical line invalidates `verifyChain()`.
 */

import fs from "fs";
import path from "path";
import crypto from "crypto";

export interface LedgerEntry<T = unknown> {
  seq: number;
  id: string;
  type:
    | "identity.registered"
    | "metering.recorded"
    | "gateway.request"
    | "gateway.error"
    | "settlement.daily"
    | "x402.verified"
    | "x402.rejected"
    | "capability.receipt";
  timestamp: string;
  prev_hash: string;
  payload: T;
  hash: string;
}

export interface ChainVerificationResult {
  valid: boolean;
  entries: number;
  head_hash: string;
  broken_at_seq?: number;
  reason?: string;
}

const GENESIS_HASH = "0".repeat(64);

function computeEntryHash(entry: Omit<LedgerEntry, "hash">): string {
  const canonical = JSON.stringify({
    seq: entry.seq,
    id: entry.id,
    type: entry.type,
    timestamp: entry.timestamp,
    prev_hash: entry.prev_hash,
    payload: entry.payload,
  });
  return crypto.createHash("sha256").update(canonical).digest("hex");
}

export class ForensicLedger {
  private readonly filePath: string;
  private seq = 0;
  private headHash = GENESIS_HASH;
  private cache: LedgerEntry[] = [];

  constructor(dataDir = path.join(process.cwd(), "data")) {
    fs.mkdirSync(dataDir, { recursive: true });
    this.filePath = path.join(dataDir, "forensic-ledger.jsonl");
    this.loadExisting();
  }

  private loadExisting(): void {
    if (!fs.existsSync(this.filePath)) {
      return;
    }
    const raw = fs.readFileSync(this.filePath, "utf-8").trim();
    if (!raw) return;

    const lines = raw.split(/\r?\n/);
    for (const line of lines) {
      if (!line.trim()) continue;
      const entry = JSON.parse(line) as LedgerEntry;
      this.cache.push(entry);
      this.seq = entry.seq;
      this.headHash = entry.hash;
    }
  }

  append<T>(type: LedgerEntry["type"], payload: T): LedgerEntry<T> {
    const partial: Omit<LedgerEntry<T>, "hash"> = {
      seq: this.seq + 1,
      id: `ldgr_${crypto.randomBytes(8).toString("hex")}`,
      type,
      timestamp: new Date().toISOString(),
      prev_hash: this.headHash,
      payload,
    };
    const hash = computeEntryHash(partial);
    const entry: LedgerEntry<T> = { ...partial, hash };

    // Durably append before updating in-memory head state.
    fs.appendFileSync(this.filePath, `${JSON.stringify(entry)}\n`, { encoding: "utf-8", flag: "a" });
    this.seq = entry.seq;
    this.headHash = entry.hash;
    this.cache.unshift(entry);
    if (this.cache.length > 500) {
      this.cache.pop();
    }
    return entry;
  }

  list(limit = 100): LedgerEntry[] {
    return this.cache.slice(0, limit);
  }

  stats(): { entries: number; head_hash: string; file_path: string } {
    return {
      entries: this.seq,
      head_hash: this.headHash,
      file_path: this.filePath,
    };
  }

  verifyChain(): ChainVerificationResult {
    if (!fs.existsSync(this.filePath)) {
      return { valid: true, entries: 0, head_hash: GENESIS_HASH };
    }
    const raw = fs.readFileSync(this.filePath, "utf-8").trim();
    if (!raw) {
      return { valid: true, entries: 0, head_hash: GENESIS_HASH };
    }

    const lines = raw.split(/\r?\n/);
    let expectedPrev = GENESIS_HASH;
    let count = 0;

    for (const line of lines) {
      if (!line.trim()) continue;
      count += 1;
      let entry: LedgerEntry;
      try {
        entry = JSON.parse(line) as LedgerEntry;
      } catch {
        return {
          valid: false,
          entries: count,
          head_hash: expectedPrev,
          broken_at_seq: count,
          reason: "Malformed JSON entry in ledger file",
        };
      }

      if (entry.seq !== count) {
        return {
          valid: false,
          entries: count,
          head_hash: expectedPrev,
          broken_at_seq: entry.seq,
          reason: `Sequence mismatch: expected ${count}, got ${entry.seq}`,
        };
      }

      if (entry.prev_hash !== expectedPrev) {
        return {
          valid: false,
          entries: count,
          head_hash: expectedPrev,
          broken_at_seq: entry.seq,
          reason: "Previous hash linkage mismatch",
        };
      }

      const recomputed = computeEntryHash({
        seq: entry.seq,
        id: entry.id,
        type: entry.type,
        timestamp: entry.timestamp,
        prev_hash: entry.prev_hash,
        payload: entry.payload,
      });

      if (entry.hash !== recomputed) {
        return {
          valid: false,
          entries: count,
          head_hash: expectedPrev,
          broken_at_seq: entry.seq,
          reason: "Entry SHA-256 hash mismatch (tampering detected)",
        };
      }

      expectedPrev = entry.hash;
    }

    return { valid: true, entries: count, head_hash: expectedPrev };
  }
}
