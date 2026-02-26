import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createSessionRestrictor } from "./session-restrictor.js";

describe("Session Restrictor", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it("starts in NORMAL state", () => {
    const restrictor = createSessionRestrictor();
    expect(restrictor.getState()).toBe("normal");
  });

  it("transitions to THROTTLED on throttle reaction", () => {
    const restrictor = createSessionRestrictor();
    restrictor.applyReaction("throttle", "exec_burst");
    expect(restrictor.getState()).toBe("throttled");
  });

  it("transitions to LOCKED on lockdown reaction", () => {
    const restrictor = createSessionRestrictor();
    restrictor.applyReaction("lockdown", "rapid_critical_tools");
    expect(restrictor.getState()).toBe("locked");
  });

  it("WARN does not change state", () => {
    const restrictor = createSessionRestrictor();
    restrictor.applyReaction("warn", "risk_escalation");
    expect(restrictor.getState()).toBe("normal");
  });

  it("allows LOW tools when locked", () => {
    const restrictor = createSessionRestrictor();
    restrictor.applyReaction("lockdown", "rapid_critical_tools");
    expect(restrictor.isToolAllowed("read")).toBe(true);
  });

  it("blocks HIGH tools when locked", () => {
    const restrictor = createSessionRestrictor();
    restrictor.applyReaction("lockdown", "rapid_critical_tools");
    expect(restrictor.isToolAllowed("exec")).toBe(false);
  });

  it("blocks MEDIUM tools when locked", () => {
    const restrictor = createSessionRestrictor();
    restrictor.applyReaction("lockdown", "rapid_critical_tools");
    expect(restrictor.isToolAllowed("write")).toBe(false);
  });

  it("rate-limits exec when throttled", () => {
    const restrictor = createSessionRestrictor({ throttleCooldownSeconds: 60 });
    restrictor.applyReaction("throttle", "exec_burst");
    expect(restrictor.isToolAllowed("exec")).toBe(true);
    expect(restrictor.isToolAllowed("exec")).toBe(false);
    vi.advanceTimersByTime(61_000);
    expect(restrictor.isToolAllowed("exec")).toBe(true);
  });

  it("auto-lifts throttle after cooldown", () => {
    const restrictor = createSessionRestrictor({ throttleCooldownSeconds: 300 });
    restrictor.applyReaction("throttle", "exec_burst");
    expect(restrictor.getState()).toBe("throttled");
    vi.advanceTimersByTime(301_000);
    expect(restrictor.getState()).toBe("normal");
  });

  it("auto-lifts lockdown after timeout", () => {
    const restrictor = createSessionRestrictor({ lockdownTimeoutSeconds: 1800 });
    restrictor.applyReaction("lockdown", "rapid_critical_tools");
    expect(restrictor.getState()).toBe("locked");
    vi.advanceTimersByTime(1801_000);
    expect(restrictor.getState()).toBe("normal");
  });

  it("can be manually unlocked", () => {
    const restrictor = createSessionRestrictor();
    restrictor.applyReaction("lockdown", "rapid_critical_tools");
    expect(restrictor.getState()).toBe("locked");
    restrictor.unlock();
    expect(restrictor.getState()).toBe("normal");
  });

  it("lockdown overrides throttle", () => {
    const restrictor = createSessionRestrictor();
    restrictor.applyReaction("throttle", "exec_burst");
    expect(restrictor.getState()).toBe("throttled");
    restrictor.applyReaction("lockdown", "rapid_critical_tools");
    expect(restrictor.getState()).toBe("locked");
  });

  it("provides blocking reason", () => {
    const restrictor = createSessionRestrictor();
    restrictor.applyReaction("lockdown", "rapid_critical_tools");
    const reason = restrictor.getBlockReason("exec");
    expect(reason).toContain("LOCKDOWN");
    expect(reason).toContain("rapid_critical_tools");
  });

  it("shutdown clears timers", () => {
    const restrictor = createSessionRestrictor();
    restrictor.applyReaction("lockdown", "rapid_critical_tools");
    restrictor.shutdown();
    expect(restrictor.getState()).toBe("locked");
  });
});
