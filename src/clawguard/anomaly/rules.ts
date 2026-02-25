import type { AnomalyReaction } from "../config.js";

export type { AnomalyReaction };

export type AnomalyRuleName =
  | "rapid_critical_tools"
  | "exec_burst"
  | "fetch_exec_fetch"
  | "untrusted_to_critical"
  | "egress_blocked_burst"
  | "risk_escalation"
  | "token_volume_spike"
  | "approval_timeout_streak";

export const ANOMALY_RULE_NAMES: AnomalyRuleName[] = [
  "rapid_critical_tools",
  "exec_burst",
  "fetch_exec_fetch",
  "untrusted_to_critical",
  "egress_blocked_burst",
  "risk_escalation",
  "token_volume_spike",
  "approval_timeout_streak",
];

export type AnomalyEvent = {
  ruleName: AnomalyRuleName;
  reaction: AnomalyReaction;
  detail: string;
  timestamp: number;
};

const VALID_REACTIONS = new Set(["warn", "throttle", "lockdown"]);

export function isValidReaction(value: string): value is AnomalyReaction {
  return VALID_REACTIONS.has(value);
}
