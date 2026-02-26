import { describe, expect, it } from "vitest";
import { createSessionProfile, type ProfileEvent } from "./session-profile.js";

function makeEvent(overrides: Partial<ProfileEvent> = {}): ProfileEvent {
  return {
    riskLevel: "LOW",
    toolName: "read",
    tokenOutput: 100,
    isEgressRequest: false,
    timestamp: Date.now(),
    ...overrides,
  };
}

describe("Session Profile", () => {
  it("does not alert with insufficient data", () => {
    const profile = createSessionProfile({ windowSize: 100, deviationThreshold: 2.0 });
    const alerts = profile.update(makeEvent());
    expect(alerts).toHaveLength(0);
  });

  it("does not alert on normal data", () => {
    const profile = createSessionProfile({ windowSize: 20, deviationThreshold: 2.0 });
    for (let i = 0; i < 20; i++) {
      profile.update(makeEvent({ tokenOutput: 100 }));
    }
    const alerts = profile.update(makeEvent({ tokenOutput: 110 }));
    expect(alerts).toHaveLength(0);
  });

  it("alerts on token volume spike (>2 sigma)", () => {
    const profile = createSessionProfile({ windowSize: 20, deviationThreshold: 2.0 });
    for (let i = 0; i < 20; i++) {
      profile.update(makeEvent({ tokenOutput: 100 }));
    }
    const alerts = profile.update(makeEvent({ tokenOutput: 5000 }));
    expect(alerts.some((a) => a.metric === "token_output")).toBe(true);
  });

  it("alerts on critical tool frequency spike", () => {
    const profile = createSessionProfile({ windowSize: 20, deviationThreshold: 2.0 });
    for (let i = 0; i < 20; i++) {
      profile.update(makeEvent({ riskLevel: i % 5 === 0 ? "CRITICAL" : "LOW" }));
    }
    for (let i = 0; i < 5; i++) {
      profile.update(makeEvent({ riskLevel: "CRITICAL" }));
    }
    const alerts = profile.update(makeEvent({ riskLevel: "CRITICAL" }));
    expect(alerts.some((a) => a.metric === "critical_tool_rate")).toBe(true);
  });

  it("respects window size (old events drop off)", () => {
    const profile = createSessionProfile({ windowSize: 10, deviationThreshold: 2.0 });
    for (let i = 0; i < 10; i++) {
      profile.update(makeEvent({ tokenOutput: 5000 }));
    }
    for (let i = 0; i < 5; i++) {
      const alerts = profile.update(makeEvent({ tokenOutput: 5000 }));
      expect(alerts.filter((a) => a.metric === "token_output")).toHaveLength(0);
    }
  });

  it("returns stats snapshot", () => {
    const profile = createSessionProfile({ windowSize: 10, deviationThreshold: 2.0 });
    for (let i = 0; i < 10; i++) {
      profile.update(makeEvent({ tokenOutput: 100 }));
    }
    const stats = profile.getStats();
    expect(stats.tokenOutputMean).toBeCloseTo(100, 0);
    expect(stats.eventCount).toBe(10);
  });
});
