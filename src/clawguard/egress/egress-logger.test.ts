import { describe, expect, it } from "vitest";
import { formatEgressLogEntry, type EgressLogEntry } from "./egress-logger.js";

describe("Egress Logger", () => {
  it("formats an allowed request entry", () => {
    const entry = formatEgressLogEntry({
      url: "https://api.anthropic.com/v1/messages",
      method: "POST",
      allowed: true,
      category: "llm_providers",
      triggeringTool: "web_fetch",
    });
    expect(entry.domain).toBe("api.anthropic.com");
    expect(entry.path).toBe("/v1/messages");
    expect(entry.method).toBe("POST");
    expect(entry.allowed).toBe(true);
    expect(entry.category).toBe("llm_providers");
    expect(entry.triggeringTool).toBe("web_fetch");
  });

  it("formats a blocked request entry", () => {
    const entry = formatEgressLogEntry({
      url: "https://evil.com/exfil?data=secret",
      method: "GET",
      allowed: false,
      reason: "not in allowlist",
      triggeringTool: "web_fetch",
    });
    expect(entry.domain).toBe("evil.com");
    expect(entry.allowed).toBe(false);
    expect(entry.reason).toContain("not in allowlist");
  });

  it("redacts PII from URL path", () => {
    const entry = formatEgressLogEntry({
      url: "https://api.example.com/users/user@example.com/data",
      method: "GET",
      allowed: true,
      category: "custom",
      triggeringTool: "web_fetch",
    });
    expect(entry.path).not.toContain("user@example.com");
    expect(entry.path).toContain("[EMAIL-1]");
  });

  it("redacts PII with IBAN in query string", () => {
    const entry = formatEgressLogEntry({
      url: "https://api.example.com/pay?iban=DE89370400440532013000",
      method: "POST",
      allowed: true,
      category: "custom",
      triggeringTool: "web_fetch",
    });
    expect(entry.path).not.toContain("DE89370400440532013000");
    expect(entry.path).toContain("[IBAN-1]");
  });

  it("handles invalid URLs gracefully", () => {
    const entry = formatEgressLogEntry({
      url: "not-a-url",
      method: "GET",
      allowed: false,
      reason: "Invalid URL",
      triggeringTool: "web_fetch",
    });
    expect(entry.domain).toBe("unknown");
    expect(entry.path).toBe("unknown");
  });

  it("includes response metadata when provided", () => {
    const entry: EgressLogEntry = formatEgressLogEntry({
      url: "https://api.anthropic.com/v1/messages",
      method: "POST",
      allowed: true,
      category: "llm_providers",
      triggeringTool: "web_fetch",
      responseStatus: 200,
      responseBytes: 4096,
      durationMs: 250,
    });
    expect(entry.responseStatus).toBe(200);
    expect(entry.responseBytes).toBe(4096);
    expect(entry.durationMs).toBe(250);
  });
});
