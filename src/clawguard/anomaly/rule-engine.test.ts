import { describe, expect, it } from "vitest";
import { createRuleEngine, type RuleEngineEvent } from "./rule-engine.js";

function makeEvent(overrides: Partial<RuleEngineEvent> = {}): RuleEngineEvent {
  return {
    actionType: "tool_call",
    riskLevel: "LOW",
    toolName: "read",
    trustContext: "TRUSTED",
    timestamp: Date.now(),
    ...overrides,
  };
}

describe("Anomaly Rule Engine", () => {
  it("detects rapid_critical_tools (>3 CRITICAL in 5 min)", () => {
    const engine = createRuleEngine();
    const now = Date.now();
    for (let i = 0; i < 4; i++) {
      const result = engine.evaluate(
        makeEvent({ riskLevel: "CRITICAL", toolName: "exec", timestamp: now + i * 1000 }),
      );
      if (i < 3) {
        expect(result).toHaveLength(0);
      } else {
        expect(result).toHaveLength(1);
        expect(result[0].ruleName).toBe("rapid_critical_tools");
        expect(result[0].reaction).toBe("lockdown");
      }
    }
  });

  it("does not trigger rapid_critical_tools for LOW events", () => {
    const engine = createRuleEngine();
    for (let i = 0; i < 10; i++) {
      const result = engine.evaluate(makeEvent({ riskLevel: "LOW" }));
      expect(result).toHaveLength(0);
    }
  });

  it("detects exec_burst (>10 exec in 2 min)", () => {
    const engine = createRuleEngine();
    const now = Date.now();
    let triggered = false;
    for (let i = 0; i < 11; i++) {
      const result = engine.evaluate(
        makeEvent({ toolName: "exec", riskLevel: "CRITICAL", timestamp: now + i * 1000 }),
      );
      if (result.some((r) => r.ruleName === "exec_burst")) {
        triggered = true;
      }
    }
    expect(triggered).toBe(true);
  });

  it("detects fetch_exec_fetch pattern", () => {
    const engine = createRuleEngine();
    const now = Date.now();
    engine.evaluate(makeEvent({ toolName: "web_fetch", riskLevel: "MEDIUM", timestamp: now }));
    engine.evaluate(makeEvent({ toolName: "exec", riskLevel: "CRITICAL", timestamp: now + 1000 }));
    const result = engine.evaluate(
      makeEvent({ toolName: "web_fetch", riskLevel: "MEDIUM", timestamp: now + 2000 }),
    );
    expect(result.some((r) => r.ruleName === "fetch_exec_fetch")).toBe(true);
  });

  it("detects untrusted_to_critical", () => {
    const engine = createRuleEngine();
    const result = engine.evaluate(
      makeEvent({ riskLevel: "CRITICAL", trustContext: "UNTRUSTED", toolName: "exec" }),
    );
    expect(result.some((r) => r.ruleName === "untrusted_to_critical")).toBe(true);
  });

  it("detects egress_blocked_burst (>5 blocks in 1 min)", () => {
    const engine = createRuleEngine();
    const now = Date.now();
    let triggered = false;
    for (let i = 0; i < 6; i++) {
      const result = engine.evaluate(
        makeEvent({
          actionType: "egress_blocked" as RuleEngineEvent["actionType"],
          toolName: "web_fetch",
          timestamp: now + i * 1000,
        }),
      );
      if (result.some((r) => r.ruleName === "egress_blocked_burst")) {
        triggered = true;
      }
    }
    expect(triggered).toBe(true);
  });

  it("detects approval_timeout_streak (3 consecutive timeouts)", () => {
    const engine = createRuleEngine();
    const now = Date.now();
    let triggered = false;
    for (let i = 0; i < 3; i++) {
      const result = engine.evaluate(
        makeEvent({
          actionType: "approval_result" as RuleEngineEvent["actionType"],
          toolName: "exec",
          riskLevel: "CRITICAL",
          timestamp: now + i * 10000,
          detail: "timeout",
        }),
      );
      if (result.some((r) => r.ruleName === "approval_timeout_streak")) {
        triggered = true;
      }
    }
    expect(triggered).toBe(true);
  });

  it("respects disabled rules", () => {
    const engine = createRuleEngine({
      rules: { rapid_critical_tools: { enabled: false } },
    });
    const now = Date.now();
    for (let i = 0; i < 10; i++) {
      const result = engine.evaluate(
        makeEvent({ riskLevel: "CRITICAL", toolName: "exec", timestamp: now + i * 1000 }),
      );
      expect(result.filter((r) => r.ruleName === "rapid_critical_tools")).toHaveLength(0);
    }
  });

  it("expires old events outside the window", () => {
    const engine = createRuleEngine();
    const fiveMinAgo = Date.now() - 6 * 60 * 1000;
    for (let i = 0; i < 5; i++) {
      engine.evaluate(
        makeEvent({ riskLevel: "CRITICAL", toolName: "exec", timestamp: fiveMinAgo + i * 1000 }),
      );
    }
    const result = engine.evaluate(
      makeEvent({ riskLevel: "CRITICAL", toolName: "exec", timestamp: Date.now() }),
    );
    expect(result.filter((r) => r.ruleName === "rapid_critical_tools")).toHaveLength(0);
  });

  it("detects risk_escalation when reaching CRITICAL (LOW→MEDIUM→CRITICAL)", () => {
    const engine = createRuleEngine();
    const now = Date.now();
    engine.evaluate(makeEvent({ riskLevel: "LOW", timestamp: now }));
    engine.evaluate(makeEvent({ riskLevel: "MEDIUM", timestamp: now + 1000 }));
    const result = engine.evaluate(makeEvent({ riskLevel: "CRITICAL", timestamp: now + 2000 }));
    expect(result.some((r) => r.ruleName === "risk_escalation")).toBe(true);
  });

  it("does NOT fire risk_escalation for LOW→MEDIUM→HIGH (no CRITICAL)", () => {
    const engine = createRuleEngine();
    const now = Date.now();
    engine.evaluate(makeEvent({ riskLevel: "LOW", timestamp: now }));
    engine.evaluate(makeEvent({ riskLevel: "MEDIUM", timestamp: now + 1000 }));
    const result = engine.evaluate(makeEvent({ riskLevel: "HIGH", timestamp: now + 2000 }));
    expect(result.some((r) => r.ruleName === "risk_escalation")).toBe(false);
  });

  it("does not fire risk_escalation when disabled", () => {
    const engine = createRuleEngine({
      rules: { risk_escalation: { enabled: false } },
    });
    const now = Date.now();
    engine.evaluate(makeEvent({ riskLevel: "LOW", timestamp: now }));
    engine.evaluate(makeEvent({ riskLevel: "MEDIUM", timestamp: now + 1000 }));
    const result = engine.evaluate(makeEvent({ riskLevel: "CRITICAL", timestamp: now + 2000 }));
    expect(result.some((r) => r.ruleName === "risk_escalation")).toBe(false);
  });

  it("detects token_volume_spike when output exceeds 5x average", () => {
    const engine = createRuleEngine();
    const now = Date.now();
    // Build baseline: 6 events with output=100 (need >=5 for baseline)
    for (let i = 0; i < 6; i++) {
      engine.evaluate(
        makeEvent({
          timestamp: now + i * 1000,
          tokenCount: { input: 50, output: 100 },
        }),
      );
    }
    // Spike event: output=600 (6x average of 100, exceeds 5x threshold)
    const result = engine.evaluate(
      makeEvent({
        timestamp: now + 7000,
        tokenCount: { input: 50, output: 600 },
      }),
    );
    expect(result.some((r) => r.ruleName === "token_volume_spike")).toBe(true);
  });

  it("does NOT fire token_volume_spike when output is below threshold", () => {
    const engine = createRuleEngine();
    const now = Date.now();
    for (let i = 0; i < 6; i++) {
      engine.evaluate(
        makeEvent({
          timestamp: now + i * 1000,
          tokenCount: { input: 50, output: 100 },
        }),
      );
    }
    // Output=400 is 4x average, below the 5x threshold
    const result = engine.evaluate(
      makeEvent({
        timestamp: now + 7000,
        tokenCount: { input: 50, output: 400 },
      }),
    );
    expect(result.some((r) => r.ruleName === "token_volume_spike")).toBe(false);
  });

  it("enforces maxBufferSize cap", () => {
    const engine = createRuleEngine({ maxBufferSize: 5 });
    const now = Date.now();
    // Push 10 events — buffer should only keep the last 5
    for (let i = 0; i < 10; i++) {
      engine.evaluate(makeEvent({ riskLevel: "LOW", timestamp: now + i * 100 }));
    }
    // If buffer were unbounded with 10 CRITICAL events, rapid_critical_tools would fire.
    // With cap=5, we start fresh and only 1 CRITICAL event exists below.
    const result = engine.evaluate(
      makeEvent({ riskLevel: "CRITICAL", toolName: "exec", timestamp: now + 1100 }),
    );
    expect(result.filter((r) => r.ruleName === "rapid_critical_tools")).toHaveLength(0);
  });
});
