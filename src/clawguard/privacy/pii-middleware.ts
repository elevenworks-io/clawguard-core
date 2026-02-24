import { loadClawGuardConfig } from "../config.js";
import type { PiiCategory, PiiMatch } from "./pii-detector.js";
import type { PiiAction } from "./pii-redactor.js";
import { redactPii } from "./pii-redactor.js";

export type ScanResult = {
  redacted: string;
  detections: Array<PiiMatch & { action: PiiAction }>;
};

export type ToolScanResult = {
  redactedParams: Record<string, unknown>;
  detections: Array<PiiMatch & { action: PiiAction; field: string }>;
};

type PrivacyOverrides = {
  enabled?: boolean;
  categories?: Partial<Record<PiiCategory, PiiAction>>;
};

function getCategoryActions(overrides?: PrivacyOverrides): Partial<Record<PiiCategory, PiiAction>> {
  const cfg = loadClawGuardConfig();
  const base = cfg.privacy.categories;
  // Only pass the subset of categories that the PII detector actually supports
  const actions: Partial<Record<PiiCategory, PiiAction>> = {
    EMAIL: base.EMAIL,
    PHONE: base.PHONE,
    IBAN: base.IBAN,
    CREDIT_CARD: base.CREDIT_CARD,
    TAX_ID: base.TAX_ID,
    IP_ADDRESS: base.IP_ADDRESS,
  };
  if (overrides?.categories) {
    Object.assign(actions, overrides.categories);
  }
  return actions;
}

export function createPiiMiddleware(overrides?: PrivacyOverrides) {
  const cfg = loadClawGuardConfig();
  const enabled = overrides?.enabled ?? cfg.privacy.enabled;

  function scanToolInputInner(params: Record<string, unknown>): ToolScanResult {
    if (!enabled) {
      return { redactedParams: params, detections: [] };
    }

    const actions = getCategoryActions(overrides);
    const redactedParams: Record<string, unknown> = {};
    const allDetections: Array<PiiMatch & { action: PiiAction; field: string }> = [];

    for (const [key, value] of Object.entries(params)) {
      if (typeof value === "string") {
        const result = redactPii(value, actions);
        redactedParams[key] = result.redacted;
        for (const d of result.detections) {
          allDetections.push({ ...d, field: key });
        }
      } else if (typeof value === "object" && value !== null && !Array.isArray(value)) {
        // Recursively scan nested objects
        const nested = scanToolInputInner(value as Record<string, unknown>);
        redactedParams[key] = nested.redactedParams;
        for (const d of nested.detections) {
          allDetections.push({ ...d, field: `${key}.${d.field}` });
        }
      } else {
        redactedParams[key] = value;
      }
    }

    return { redactedParams, detections: allDetections };
  }

  return {
    scanMessage(text: string): ScanResult {
      if (!enabled) {
        return { redacted: text, detections: [] };
      }
      const actions = getCategoryActions(overrides);
      return redactPii(text, actions);
    },

    scanToolInput(params: Record<string, unknown>): ToolScanResult {
      return scanToolInputInner(params);
    },
  };
}
