import { describe, expect, it } from "vitest";
import { createPiiMiddleware } from "./pii-middleware.js";

describe("PII Middleware", () => {
  it("scans and redacts tool input (IBAN in command string)", () => {
    const mw = createPiiMiddleware({ categories: { IBAN: "redact" } });
    const result = mw.scanToolInput({ command: "transfer DE89370400440532013000" });
    expect(result.redactedParams.command).toContain("[IBAN-1]");
    expect(result.detections).toHaveLength(1);
    expect(result.detections[0].field).toBe("command");
  });

  it("scans message text for EMAIL", () => {
    const mw = createPiiMiddleware({ categories: { EMAIL: "warn" } });
    const result = mw.scanMessage("Contact user@example.com");
    expect(result.detections).toHaveLength(1);
    expect(result.detections[0].category).toBe("EMAIL");
  });

  it("redacts in message when category is redact", () => {
    const mw = createPiiMiddleware({ categories: { EMAIL: "redact" } });
    const result = mw.scanMessage("Contact user@example.com");
    expect(result.redacted).toBe("Contact [EMAIL-1]");
  });

  it("preserves message when category is warn", () => {
    const mw = createPiiMiddleware({ categories: { EMAIL: "warn" } });
    const result = mw.scanMessage("Contact user@example.com");
    expect(result.redacted).toBe("Contact user@example.com");
    expect(result.detections).toHaveLength(1);
  });

  it("does nothing when disabled", () => {
    const mw = createPiiMiddleware({ enabled: false });
    const result = mw.scanMessage("Contact user@example.com");
    expect(result.redacted).toBe("Contact user@example.com");
    expect(result.detections).toHaveLength(0);
  });

  it("scans string values in arrays", () => {
    const mw = createPiiMiddleware({ categories: { EMAIL: "redact" } });
    const result = mw.scanToolInput({
      files: ["readme.txt", "user@example.com", "data.csv"],
    });
    const arr = result.redactedParams.files as string[];
    expect(arr[0]).toBe("readme.txt");
    expect(arr[1]).toContain("[EMAIL-1]");
    expect(arr[2]).toBe("data.csv");
    expect(result.detections[0].field).toBe("files[1]");
  });

  it("scans all string values in nested tool params", () => {
    const mw = createPiiMiddleware({ categories: { EMAIL: "redact" } });
    const result = mw.scanToolInput({
      config: { recipient: "user@example.com" },
      subject: "Hello",
    });
    expect((result.redactedParams.config as Record<string, unknown>).recipient).toContain(
      "[EMAIL-1]",
    );
    expect(result.detections[0].field).toBe("config.recipient");
  });
});
