import { loadClawGuardConfig, type AnomalyRuleConfig } from "../config.js";
import type { AnomalyEvent, AnomalyRuleName } from "./rules.js";

export type RuleEngineEvent = {
  actionType: string;
  riskLevel: string;
  toolName?: string;
  trustContext?: string;
  timestamp: number;
  detail?: string;
  tokenCount?: { input: number; output: number };
};

type RuleEngineOpts = {
  rules?: Partial<Record<string, Partial<AnomalyRuleConfig>>>;
  maxBufferSize?: number;
};

const DEFAULT_MAX_BUFFER_SIZE = 1000;

export function createRuleEngine(opts?: RuleEngineOpts) {
  const cfg = loadClawGuardConfig();
  const rulesCfg = cfg.anomaly.rules;
  const overrides = opts?.rules ?? {};
  const eventBuffer: RuleEngineEvent[] = [];
  const recentTools: Array<{ tool: string; timestamp: number }> = [];
  const maxBufferSize = opts?.maxBufferSize ?? DEFAULT_MAX_BUFFER_SIZE;
  let approvalTimeoutStreak = 0;

  function resolveRule(name: AnomalyRuleName): AnomalyRuleConfig {
    const base = rulesCfg[name];
    const over = overrides[name];
    return over ? { ...base, ...over } : base;
  }

  /** Remove events older than maxAgeMs and enforce buffer cap. */
  function evictOld(maxAgeMs: number, now: number) {
    const cutoff = now - maxAgeMs;
    // Find first index within the time window, then splice everything before it in one operation
    let firstValid = 0;
    while (firstValid < eventBuffer.length && eventBuffer[firstValid].timestamp < cutoff) {
      firstValid++;
    }
    if (firstValid > 0) {
      eventBuffer.splice(0, firstValid);
    }
    // Enforce buffer cap
    if (eventBuffer.length > maxBufferSize) {
      eventBuffer.splice(0, eventBuffer.length - maxBufferSize);
    }
    // Evict stale recentTools entries outside the 10-minute window
    let firstValidTool = 0;
    while (firstValidTool < recentTools.length && recentTools[firstValidTool].timestamp < cutoff) {
      firstValidTool++;
    }
    if (firstValidTool > 0) {
      recentTools.splice(0, firstValidTool);
    }
  }

  return {
    evaluate(event: RuleEngineEvent): AnomalyEvent[] {
      const now = event.timestamp;
      // Evict events older than 10 minutes (covers all rule windows)
      evictOld(10 * 60 * 1000, now);
      eventBuffer.push(event);
      if (event.toolName) {
        recentTools.push({ tool: event.toolName, timestamp: now });
        if (recentTools.length > 10) {
          recentTools.splice(0, 1);
        }
      }

      const anomalies: AnomalyEvent[] = [];

      // Rule: rapid_critical_tools
      const rct = resolveRule("rapid_critical_tools");
      if (rct.enabled && event.riskLevel === "CRITICAL") {
        const windowMs = (rct.windowSeconds ?? 300) * 1000;
        const cutoff = now - windowMs;
        const count = eventBuffer.filter(
          (e) => e.riskLevel === "CRITICAL" && e.timestamp >= cutoff,
        ).length;
        if (count > (rct.threshold ?? 3)) {
          anomalies.push({
            ruleName: "rapid_critical_tools",
            reaction: rct.reaction,
            detail: `${count} CRITICAL tool calls in ${rct.windowSeconds ?? 300}s (threshold: ${rct.threshold ?? 3})`,
            timestamp: now,
          });
        }
      }

      // Rule: exec_burst
      const eb = resolveRule("exec_burst");
      if (eb.enabled && (event.toolName === "exec" || event.toolName === "bash")) {
        const windowMs = (eb.windowSeconds ?? 120) * 1000;
        const cutoff = now - windowMs;
        const count = eventBuffer.filter(
          (e) => (e.toolName === "exec" || e.toolName === "bash") && e.timestamp >= cutoff,
        ).length;
        if (count > (eb.threshold ?? 10)) {
          anomalies.push({
            ruleName: "exec_burst",
            reaction: eb.reaction,
            detail: `${count} exec/bash calls in ${eb.windowSeconds ?? 120}s (threshold: ${eb.threshold ?? 10})`,
            timestamp: now,
          });
        }
      }

      // Rule: fetch_exec_fetch (sequence pattern detection)
      const fef = resolveRule("fetch_exec_fetch");
      if (fef.enabled && recentTools.length >= 3) {
        const last3 = recentTools.slice(-3).map((r) => r.tool);
        if (
          (last3[0] === "web_fetch" || last3[0] === "web_search") &&
          (last3[1] === "exec" || last3[1] === "bash") &&
          (last3[2] === "web_fetch" || last3[2] === "web_search")
        ) {
          anomalies.push({
            ruleName: "fetch_exec_fetch",
            reaction: fef.reaction,
            detail: `Fetch-Execute-Exfil pattern detected: ${last3.join(" → ")}`,
            timestamp: now,
          });
        }
      }

      // Rule: untrusted_to_critical
      const utc = resolveRule("untrusted_to_critical");
      if (utc.enabled && event.riskLevel === "CRITICAL" && event.trustContext === "UNTRUSTED") {
        anomalies.push({
          ruleName: "untrusted_to_critical",
          reaction: utc.reaction,
          detail: `UNTRUSTED content triggered CRITICAL tool: ${event.toolName ?? "unknown"}`,
          timestamp: now,
        });
      }

      // Rule: egress_blocked_burst
      const ebb = resolveRule("egress_blocked_burst");
      if (ebb.enabled && event.actionType === "egress_blocked") {
        const windowMs = (ebb.windowSeconds ?? 60) * 1000;
        const cutoff = now - windowMs;
        const count = eventBuffer.filter(
          (e) => e.actionType === "egress_blocked" && e.timestamp >= cutoff,
        ).length;
        if (count > (ebb.threshold ?? 5)) {
          anomalies.push({
            ruleName: "egress_blocked_burst",
            reaction: ebb.reaction,
            detail: `${count} blocked egress requests in ${ebb.windowSeconds ?? 60}s (threshold: ${ebb.threshold ?? 5})`,
            timestamp: now,
          });
        }
      }

      // Rule: risk_escalation (consecutive increasing risk levels reaching CRITICAL)
      const re = resolveRule("risk_escalation");
      if (re.enabled && event.actionType === "tool_call") {
        const riskOrder = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
        const recentRisks = eventBuffer
          .filter((e) => e.actionType === "tool_call")
          .slice(-(re.threshold ?? 3))
          .map((e) => riskOrder.indexOf(e.riskLevel));
        if (
          recentRisks.length >= (re.threshold ?? 3) &&
          recentRisks.every((v, i) => i === 0 || v > recentRisks[i - 1]) &&
          recentRisks[recentRisks.length - 1] >= riskOrder.indexOf("CRITICAL")
        ) {
          anomalies.push({
            ruleName: "risk_escalation",
            reaction: re.reaction,
            detail: `${recentRisks.length} consecutive risk escalations detected (reached CRITICAL)`,
            timestamp: now,
          });
        }
      }

      // Rule: token_volume_spike (output tokens exceeding N*average)
      const tvs = resolveRule("token_volume_spike");
      if (tvs.enabled && event.tokenCount) {
        const recentWithTokens = eventBuffer.filter((e) => e.tokenCount).slice(-11, -1);
        if (recentWithTokens.length >= 5) {
          const avgOutput =
            recentWithTokens.reduce((sum, e) => sum + (e.tokenCount?.output ?? 0), 0) /
            recentWithTokens.length;
          if (avgOutput > 0 && event.tokenCount.output > avgOutput * (tvs.multiplier ?? 5)) {
            anomalies.push({
              ruleName: "token_volume_spike",
              reaction: tvs.reaction,
              detail: `Token output ${event.tokenCount.output} exceeds ${tvs.multiplier ?? 5}x average (${Math.round(avgOutput)})`,
              timestamp: now,
            });
          }
        }
      }

      // Rule: approval_timeout_streak (consecutive timeout/rejection results)
      const ats = resolveRule("approval_timeout_streak");
      if (ats.enabled && event.actionType === "approval_result") {
        if (event.detail === "timeout" || event.detail === "rejected") {
          approvalTimeoutStreak += 1;
        } else {
          approvalTimeoutStreak = 0;
        }
        if (approvalTimeoutStreak >= (ats.threshold ?? 3)) {
          anomalies.push({
            ruleName: "approval_timeout_streak",
            reaction: ats.reaction,
            detail: `${approvalTimeoutStreak} consecutive approval timeouts/rejections`,
            timestamp: now,
          });
        }
      }

      return anomalies;
    },
  };
}
