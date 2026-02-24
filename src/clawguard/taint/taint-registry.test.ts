import { describe, expect, it } from "vitest";
import { createTaintRegistry } from "./taint-registry.js";

describe("Taint Registry", () => {
  it("registers TRUSTED content and retrieves it", () => {
    const reg = createTaintRegistry();
    reg.register("msg-1", { trustLevel: "TRUSTED", source: "user_chat" });
    expect(reg.getTrust("msg-1")).toBe("TRUSTED");
  });

  it("returns UNTRUSTED for unknown content IDs", () => {
    const reg = createTaintRegistry();
    expect(reg.getTrust("unknown-id")).toBe("UNTRUSTED");
  });

  it("registers UNTRUSTED email content", () => {
    const reg = createTaintRegistry();
    reg.register("email-1", { trustLevel: "UNTRUSTED", source: "email" });
    expect(reg.getTrust("email-1")).toBe("UNTRUSTED");
  });

  it("registers SEMI_TRUSTED web_fetch", () => {
    const reg = createTaintRegistry();
    reg.register("fetch-1", { trustLevel: "SEMI_TRUSTED", source: "web_fetch" });
    expect(reg.getTrust("fetch-1")).toBe("SEMI_TRUSTED");
  });

  it("updates trust level on re-register", () => {
    const reg = createTaintRegistry();
    reg.register("msg-1", { trustLevel: "TRUSTED", source: "user_chat" });
    reg.register("msg-1", { trustLevel: "UNTRUSTED", source: "email" });
    expect(reg.getTrust("msg-1")).toBe("UNTRUSTED");
  });

  it("evicts oldest entries at max size", () => {
    const reg = createTaintRegistry({ maxEntries: 3 });
    reg.register("a", { trustLevel: "TRUSTED", source: "user_chat" });
    reg.register("b", { trustLevel: "TRUSTED", source: "user_chat" });
    reg.register("c", { trustLevel: "TRUSTED", source: "user_chat" });
    reg.register("d", { trustLevel: "TRUSTED", source: "user_chat" });
    // "a" should have been evicted
    expect(reg.getTrust("a")).toBe("UNTRUSTED"); // default for missing
    expect(reg.getTrust("b")).toBe("TRUSTED");
    expect(reg.getTrust("d")).toBe("TRUSTED");
  });

  it("lists all entries", () => {
    const reg = createTaintRegistry();
    reg.register("x", { trustLevel: "TRUSTED", source: "user_chat" });
    reg.register("y", { trustLevel: "UNTRUSTED", source: "email" });
    const all = reg.entries();
    expect(all).toHaveLength(2);
    expect(all.map((e) => e.contentId).toSorted()).toEqual(["x", "y"]);
  });
});
