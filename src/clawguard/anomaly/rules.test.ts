import { describe, expect, it } from "vitest";
import { ANOMALY_RULE_NAMES, isValidReaction } from "./rules.js";

describe("Anomaly Rule Definitions", () => {
  it("defines all 8 rule names", () => {
    expect(ANOMALY_RULE_NAMES).toHaveLength(8);
    expect(ANOMALY_RULE_NAMES).toContain("rapid_critical_tools");
    expect(ANOMALY_RULE_NAMES).toContain("exec_burst");
    expect(ANOMALY_RULE_NAMES).toContain("fetch_exec_fetch");
    expect(ANOMALY_RULE_NAMES).toContain("untrusted_to_critical");
    expect(ANOMALY_RULE_NAMES).toContain("egress_blocked_burst");
    expect(ANOMALY_RULE_NAMES).toContain("risk_escalation");
    expect(ANOMALY_RULE_NAMES).toContain("token_volume_spike");
    expect(ANOMALY_RULE_NAMES).toContain("approval_timeout_streak");
  });

  it("validates reaction types", () => {
    expect(isValidReaction("warn")).toBe(true);
    expect(isValidReaction("throttle")).toBe(true);
    expect(isValidReaction("lockdown")).toBe(true);
    expect(isValidReaction("invalid")).toBe(false);
  });
});
