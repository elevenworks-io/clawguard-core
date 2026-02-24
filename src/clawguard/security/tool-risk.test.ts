import { describe, expect, it } from "vitest";
import { classifyToolRisk, requiresHumanApproval, TOOL_RISK_MAP } from "./tool-risk.js";

describe("Tool Risk Classification", () => {
  it("classifies read as LOW", () => {
    expect(classifyToolRisk("read")).toBe("LOW");
  });

  it("classifies write as MEDIUM", () => {
    expect(classifyToolRisk("write")).toBe("MEDIUM");
  });

  it("classifies exec as CRITICAL", () => {
    expect(classifyToolRisk("exec")).toBe("CRITICAL");
  });

  it("classifies browser as HIGH", () => {
    expect(classifyToolRisk("browser")).toBe("HIGH");
  });

  it("classifies message as HIGH", () => {
    expect(classifyToolRisk("message")).toBe("HIGH");
  });

  it("classifies gateway as CRITICAL", () => {
    expect(classifyToolRisk("gateway")).toBe("CRITICAL");
  });

  it("classifies cron as CRITICAL", () => {
    expect(classifyToolRisk("cron")).toBe("CRITICAL");
  });

  it("classifies unknown tools as MEDIUM by default", () => {
    expect(classifyToolRisk("some_unknown_tool")).toBe("MEDIUM");
  });

  it("requires human approval for HIGH risk", () => {
    expect(requiresHumanApproval("HIGH")).toBe(true);
  });

  it("requires human approval for CRITICAL risk", () => {
    expect(requiresHumanApproval("CRITICAL")).toBe(true);
  });

  it("does not require human approval for LOW risk", () => {
    expect(requiresHumanApproval("LOW")).toBe(false);
  });

  it("does not require human approval for MEDIUM risk", () => {
    expect(requiresHumanApproval("MEDIUM")).toBe(false);
  });

  it("has all critical tools mapped", () => {
    for (const [, level] of Object.entries(TOOL_RISK_MAP)) {
      expect(typeof level).toBe("string");
      expect(["LOW", "MEDIUM", "HIGH", "CRITICAL"]).toContain(level);
    }
  });
});
