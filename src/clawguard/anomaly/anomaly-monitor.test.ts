import { describe, expect, it } from "vitest";
import { createAnomalyMonitor, type MonitorEvent } from "./anomaly-monitor.js";

function makeEvent(overrides: Partial<MonitorEvent> = {}): MonitorEvent {
  return {
    actionType: "tool_call",
    riskLevel: "LOW",
    toolName: "read",
    trustContext: "TRUSTED",
    timestamp: Date.now(),
    tokenCount: { input: 100, output: 100 },
    ...overrides,
  };
}

describe("Anomaly Monitor", () => {
  it("allows normal LOW-risk tool calls", () => {
    const monitor = createAnomalyMonitor();
    const result = monitor.processEvent(makeEvent());
    expect(result.anomalies).toHaveLength(0);
    expect(result.restricted).toBe(false);
  });

  it("detects and locks down on rapid CRITICAL tools", () => {
    const monitor = createAnomalyMonitor();
    const now = Date.now();
    let locked = false;
    for (let i = 0; i < 5; i++) {
      const result = monitor.processEvent(
        makeEvent({ riskLevel: "CRITICAL", toolName: "exec", timestamp: now + i * 1000 }),
      );
      if (result.anomalies.some((a) => a.ruleName === "rapid_critical_tools")) {
        locked = true;
      }
    }
    expect(locked).toBe(true);
    expect(monitor.getSessionState()).toBe("locked");
  });

  it("reports restriction for non-LOW tools after lockdown", () => {
    const monitor = createAnomalyMonitor();
    const now = Date.now();
    for (let i = 0; i < 5; i++) {
      monitor.processEvent(
        makeEvent({ riskLevel: "CRITICAL", toolName: "exec", timestamp: now + i * 1000 }),
      );
    }
    expect(monitor.isToolAllowed("exec")).toBe(false);
    expect(monitor.isToolAllowed("read")).toBe(true);
  });

  it("returns anomaly details in processEvent result", () => {
    const monitor = createAnomalyMonitor();
    const now = Date.now();
    for (let i = 0; i < 3; i++) {
      monitor.processEvent(
        makeEvent({ riskLevel: "CRITICAL", toolName: "exec", timestamp: now + i * 1000 }),
      );
    }
    const result = monitor.processEvent(
      makeEvent({ riskLevel: "CRITICAL", toolName: "exec", timestamp: now + 4000 }),
    );
    expect(result.anomalies.length).toBeGreaterThan(0);
    expect(result.anomalies[0].detail).toBeDefined();
  });

  it("does nothing when disabled", () => {
    const monitor = createAnomalyMonitor({ enabled: false });
    const now = Date.now();
    for (let i = 0; i < 10; i++) {
      monitor.processEvent(
        makeEvent({ riskLevel: "CRITICAL", toolName: "exec", timestamp: now + i * 1000 }),
      );
    }
    expect(monitor.getSessionState()).toBe("normal");
  });

  it("can be manually unlocked", () => {
    const monitor = createAnomalyMonitor();
    const now = Date.now();
    for (let i = 0; i < 5; i++) {
      monitor.processEvent(
        makeEvent({ riskLevel: "CRITICAL", toolName: "exec", timestamp: now + i * 1000 }),
      );
    }
    expect(monitor.getSessionState()).toBe("locked");
    monitor.unlock();
    expect(monitor.getSessionState()).toBe("normal");
  });
});
