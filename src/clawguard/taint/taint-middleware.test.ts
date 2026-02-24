import { describe, expect, it } from "vitest";
import { createTaintMiddleware } from "./taint-middleware.js";

describe("Taint Middleware", () => {
  it("user_chat = TRUSTED", () => {
    const mw = createTaintMiddleware();
    mw.tagInput("msg-1", "user_chat");
    expect(mw.getInputTrust("msg-1")).toBe("TRUSTED");
  });

  it("email = UNTRUSTED", () => {
    const mw = createTaintMiddleware();
    mw.tagInput("email-1", "email");
    expect(mw.getInputTrust("email-1")).toBe("UNTRUSTED");
  });

  it("web_fetch = SEMI_TRUSTED", () => {
    const mw = createTaintMiddleware();
    mw.tagInput("fetch-1", "web_fetch");
    expect(mw.getInputTrust("fetch-1")).toBe("SEMI_TRUSTED");
  });

  it("tool output trust from mixed inputs", () => {
    const mw = createTaintMiddleware();
    mw.tagInput("msg-1", "user_chat"); // TRUSTED
    mw.tagInput("fetch-1", "web_fetch"); // SEMI_TRUSTED
    const trust = mw.computeToolOutputTrust(["msg-1", "fetch-1"]);
    expect(trust).toBe("SEMI_TRUSTED");
  });

  it("chained tool calls propagate taint", () => {
    const mw = createTaintMiddleware();
    mw.tagInput("msg-1", "user_chat"); // TRUSTED
    mw.tagInput("fetch-1", "web_fetch"); // SEMI_TRUSTED
    mw.registerToolOutput("tool-out-1", ["msg-1", "fetch-1"]); // SEMI_TRUSTED
    expect(mw.getInputTrust("tool-out-1")).toBe("SEMI_TRUSTED");

    // Chain: tool-out-1 feeds into another tool
    mw.registerToolOutput("tool-out-2", ["tool-out-1"]);
    expect(mw.getInputTrust("tool-out-2")).toBe("SEMI_TRUSTED");
  });

  it("mixed chain produces lowest trust", () => {
    const mw = createTaintMiddleware();
    mw.tagInput("msg-1", "user_chat"); // TRUSTED
    mw.tagInput("email-1", "email"); // UNTRUSTED
    mw.registerToolOutput("tool-out-1", ["msg-1", "email-1"]); // UNTRUSTED
    expect(mw.getInputTrust("tool-out-1")).toBe("UNTRUSTED");
  });
});
