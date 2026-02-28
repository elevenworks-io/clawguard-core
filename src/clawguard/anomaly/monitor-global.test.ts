import { afterEach, describe, expect, it, vi } from "vitest";

vi.unmock("./monitor-global.js");

import { getGlobalAnomalyMonitor, resetGlobalAnomalyMonitor } from "./monitor-global.js";

describe("Global Anomaly Monitor Singleton", () => {
  afterEach(() => {
    resetGlobalAnomalyMonitor();
  });

  it("returns the same instance across calls", () => {
    const a = getGlobalAnomalyMonitor();
    const b = getGlobalAnomalyMonitor();
    expect(a).toBe(b);
  });

  it("returns a fresh instance after reset", () => {
    const a = getGlobalAnomalyMonitor();
    resetGlobalAnomalyMonitor();
    const b = getGlobalAnomalyMonitor();
    expect(a).not.toBe(b);
  });

  it("accumulates state across calls", () => {
    const monitor = getGlobalAnomalyMonitor();
    const now = Date.now();
    for (let i = 0; i < 4; i++) {
      monitor.processEvent({
        actionType: "tool_call",
        riskLevel: "CRITICAL",
        toolName: "exec",
        trustContext: "TRUSTED",
        timestamp: now + i * 1000,
      });
    }
    // State should have accumulated — the monitor should be locked after 4 CRITICAL events
    expect(monitor.getSessionState()).toBe("locked");
  });
});
