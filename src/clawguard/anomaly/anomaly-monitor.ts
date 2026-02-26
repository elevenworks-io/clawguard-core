import { loadClawGuardConfig } from "../config.js";
import { createRuleEngine, type RuleEngineEvent } from "./rule-engine.js";
import type { AnomalyEvent } from "./rules.js";
import { createSessionProfile } from "./session-profile.js";
import { createSessionRestrictor, type SessionState } from "./session-restrictor.js";

export type MonitorEvent = RuleEngineEvent & {
  tokenCount?: { input: number; output: number };
};

export type MonitorResult = {
  anomalies: AnomalyEvent[];
  profileAlerts: Array<{ metric: string; detail: string }>;
  restricted: boolean;
  sessionState: SessionState;
};

type MonitorOpts = {
  enabled?: boolean;
};

export function createAnomalyMonitor(opts?: MonitorOpts) {
  const cfg = loadClawGuardConfig();
  const enabled = opts?.enabled ?? cfg.anomaly.enabled;

  const ruleEngine = createRuleEngine();
  const profile = createSessionProfile({
    windowSize: cfg.anomaly.profiling.windowSize,
    deviationThreshold: cfg.anomaly.profiling.deviationThreshold,
  });
  const restrictor = createSessionRestrictor();

  return {
    processEvent(event: MonitorEvent): MonitorResult {
      if (!enabled) {
        return { anomalies: [], profileAlerts: [], restricted: false, sessionState: "normal" };
      }

      const anomalies = ruleEngine.evaluate(event);

      const profileAlerts = cfg.anomaly.profiling.enabled
        ? profile.update({
            riskLevel: event.riskLevel,
            toolName: event.toolName,
            tokenOutput: event.tokenCount?.output ?? 0,
            isEgressRequest:
              event.actionType === "egress_allowed" || event.actionType === "egress_blocked",
            timestamp: event.timestamp,
          })
        : [];

      for (const anomaly of anomalies) {
        restrictor.applyReaction(anomaly.reaction, anomaly.ruleName);
      }

      for (const _alert of profileAlerts) {
        restrictor.applyReaction(cfg.anomaly.profiling.reaction, "profiling");
      }

      return {
        anomalies,
        profileAlerts: profileAlerts.map((a) => ({ metric: a.metric, detail: a.detail })),
        restricted: restrictor.getState() !== "normal",
        sessionState: restrictor.getState(),
      };
    },

    getSessionState(): SessionState {
      return restrictor.getState();
    },

    isToolAllowed(toolName: string): boolean {
      if (!enabled) {
        return true;
      }
      return restrictor.isToolAllowed(toolName);
    },

    getBlockReason(toolName: string): string | undefined {
      if (!enabled) {
        return undefined;
      }
      return restrictor.getBlockReason(toolName);
    },

    unlock(): void {
      restrictor.unlock();
    },

    shutdown(): void {
      restrictor.shutdown();
    },
  };
}
