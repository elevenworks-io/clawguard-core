import { describe, expect, it } from "vitest";
import { isAllowedSkillSource, requiresManifest } from "./skill-policy.js";

describe("ClawGuard Skill Policy", () => {
  it("allows local skill sources", () => {
    expect(isAllowedSkillSource("local")).toBe(true);
  });

  it("rejects clawhub source", () => {
    expect(isAllowedSkillSource("clawhub")).toBe(false);
  });

  it("rejects npm source", () => {
    expect(isAllowedSkillSource("npm")).toBe(false);
  });

  it("rejects remote source", () => {
    expect(isAllowedSkillSource("remote")).toBe(false);
  });

  it("requires manifest by default", () => {
    expect(requiresManifest()).toBe(true);
  });
});
