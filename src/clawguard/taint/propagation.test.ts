import { describe, expect, it } from "vitest";
import { computeOutputTrust } from "./propagation.js";

describe("Trust Propagation", () => {
  it("TRUSTED + TRUSTED = TRUSTED", () => {
    expect(computeOutputTrust(["TRUSTED", "TRUSTED"])).toBe("TRUSTED");
  });

  it("TRUSTED + SEMI_TRUSTED = SEMI_TRUSTED", () => {
    expect(computeOutputTrust(["TRUSTED", "SEMI_TRUSTED"])).toBe("SEMI_TRUSTED");
  });

  it("TRUSTED + UNTRUSTED = UNTRUSTED", () => {
    expect(computeOutputTrust(["TRUSTED", "UNTRUSTED"])).toBe("UNTRUSTED");
  });

  it("SEMI_TRUSTED + SEMI_TRUSTED = SEMI_TRUSTED", () => {
    expect(computeOutputTrust(["SEMI_TRUSTED", "SEMI_TRUSTED"])).toBe("SEMI_TRUSTED");
  });

  it("SEMI_TRUSTED + UNTRUSTED = UNTRUSTED", () => {
    expect(computeOutputTrust(["SEMI_TRUSTED", "UNTRUSTED"])).toBe("UNTRUSTED");
  });

  it("single UNTRUSTED contaminates all", () => {
    expect(computeOutputTrust(["TRUSTED", "TRUSTED", "UNTRUSTED"])).toBe("UNTRUSTED");
  });

  it("empty input defaults to UNTRUSTED", () => {
    expect(computeOutputTrust([])).toBe("UNTRUSTED");
  });

  it("single TRUSTED stays TRUSTED", () => {
    expect(computeOutputTrust(["TRUSTED"])).toBe("TRUSTED");
  });
});
