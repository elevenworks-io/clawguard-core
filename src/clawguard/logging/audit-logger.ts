import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export type TrustContext = "TRUSTED" | "SEMI_TRUSTED" | "UNTRUSTED";
export type RiskLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type ActionType =
  | "tool_call"
  | "message"
  | "skill_load"
  | "plugin_load"
  | "session_start"
  | "session_end"
  | "config_change"
  | "taint_propagation"
  | "pii_detection"
  | "approval_request"
  | "approval_result"
  | "egress_allowed"
  | "egress_blocked"
  | "anomaly_detected"
  | "session_throttled"
  | "session_lockdown"
  | "session_unlocked";

export type AuditLogInput = {
  actionType: ActionType;
  riskLevel: RiskLevel;
  toolName?: string;
  modelUsed?: string;
  tokenCount?: { input: number; output: number };
  trustContext: TrustContext;
  detail?: string;
};

export type AuditLogEntry = AuditLogInput & {
  timestamp: string;
  hash: string;
  prevHash: string;
};

function computeHash(entry: Omit<AuditLogEntry, "hash">): string {
  const payload = JSON.stringify(entry);
  return crypto.createHash("sha256").update(payload).digest("hex");
}

export function createAuditLogger(logPath: string) {
  let prevHash = "GENESIS";
  const dir = path.dirname(logPath);
  if (dir) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }

  // Open file descriptor with append mode and restrictive permissions.
  // Using a fd + appendFileSync ensures writes are synchronous and flushed
  // immediately, which is critical for audit integrity.
  const fd = fs.openSync(logPath, "a", 0o600);

  return {
    log(input: AuditLogInput): void {
      const partial: Omit<AuditLogEntry, "hash"> = {
        ...input,
        timestamp: new Date().toISOString(),
        prevHash,
      };
      const hash = computeHash(partial);
      const entry: AuditLogEntry = { ...partial, hash };
      fs.appendFileSync(fd, JSON.stringify(entry) + "\n");
      prevHash = hash;
    },
    close(): void {
      fs.closeSync(fd);
    },
  };
}

export function verifyHashChain(logPath: string): {
  valid: boolean;
  entries: number;
  error?: string;
} {
  const content = fs.readFileSync(logPath, "utf-8").trim();
  if (!content) {
    return { valid: true, entries: 0 };
  }

  const lines = content.split("\n");
  let expectedPrevHash = "GENESIS";

  for (let i = 0; i < lines.length; i++) {
    const entry = JSON.parse(lines[i]) as AuditLogEntry;

    if (entry.prevHash !== expectedPrevHash) {
      return {
        valid: false,
        entries: i,
        error: `Chain broken at entry ${i}: expected prevHash=${expectedPrevHash}, got ${entry.prevHash}`,
      };
    }

    const { hash: storedHash, ...rest } = entry;
    const computedHash = computeHash(rest);
    if (computedHash !== storedHash) {
      return {
        valid: false,
        entries: i,
        error: `Hash mismatch at entry ${i}: entry has been tampered with`,
      };
    }

    expectedPrevHash = storedHash;
  }

  return { valid: true, entries: lines.length };
}
