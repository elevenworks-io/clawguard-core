import type { PiiCategory } from "../privacy/pii-detector.js";
import type { PiiAction } from "../privacy/pii-redactor.js";
import { redactPii } from "../privacy/pii-redactor.js";

export type EgressLogEntry = {
  domain: string;
  path: string;
  method: string;
  allowed: boolean;
  category?: string;
  reason?: string;
  triggeringTool?: string;
  responseStatus?: number;
  responseBytes?: number;
  durationMs?: number;
};

export type EgressLogInput = {
  url: string;
  method: string;
  allowed: boolean;
  category?: string;
  reason?: string;
  triggeringTool?: string;
  responseStatus?: number;
  responseBytes?: number;
  durationMs?: number;
};

/**
 * For egress logging, all PII categories are forced to "redact"
 * regardless of the global privacy config. URL paths in logs must
 * never contain personally identifiable information.
 */
const EGRESS_REDACT_ALL: Record<PiiCategory, PiiAction> = {
  EMAIL: "redact",
  PHONE: "redact",
  IBAN: "redact",
  CREDIT_CARD: "redact",
  GERMAN_ID: "redact",
  TAX_ID: "redact",
  SSN: "redact",
  IP_ADDRESS: "redact",
  NAME: "redact",
  ADDRESS: "redact",
};

function redactPath(pathAndQuery: string): string {
  const { redacted } = redactPii(pathAndQuery, EGRESS_REDACT_ALL);
  return redacted;
}

export function formatEgressLogEntry(input: EgressLogInput): EgressLogEntry {
  let domain: string;
  let pathAndQuery: string;
  try {
    const parsed = new URL(input.url);
    domain = parsed.hostname;
    pathAndQuery = parsed.pathname + parsed.search;
  } catch {
    domain = "unknown";
    pathAndQuery = "unknown";
  }

  return {
    domain,
    path: pathAndQuery === "unknown" ? pathAndQuery : redactPath(pathAndQuery),
    method: input.method,
    allowed: input.allowed,
    category: input.category,
    reason: input.reason,
    triggeringTool: input.triggeringTool,
    responseStatus: input.responseStatus,
    responseBytes: input.responseBytes,
    durationMs: input.durationMs,
  };
}
