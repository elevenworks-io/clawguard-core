import { describe, expect, it } from "vitest";
import { redactPii } from "./pii-redactor.js";

describe("PII Redactor", () => {
  it("redacts email when action is redact", () => {
    const result = redactPii("Contact user@example.com", { EMAIL: "redact" });
    expect(result.redacted).toBe("Contact [EMAIL-1]");
    expect(result.detections).toHaveLength(1);
    expect(result.detections[0].action).toBe("redact");
  });

  it("does not redact when action is allow", () => {
    const result = redactPii("Contact user@example.com", { EMAIL: "allow" });
    expect(result.redacted).toBe("Contact user@example.com");
    expect(result.detections).toHaveLength(1);
    expect(result.detections[0].action).toBe("allow");
  });

  it("marks as detected but does not redact when action is warn", () => {
    const result = redactPii("Contact user@example.com", { EMAIL: "warn" });
    expect(result.redacted).toBe("Contact user@example.com");
    expect(result.detections).toHaveLength(1);
    expect(result.detections[0].action).toBe("warn");
  });

  it("redacts IBAN with numbered placeholder", () => {
    const result = redactPii("IBAN: DE89370400440532013000", { IBAN: "redact" });
    expect(result.redacted).toContain("[IBAN-1]");
    expect(result.redacted).not.toContain("DE89");
  });

  it("numbers multiple redactions sequentially", () => {
    const result = redactPii("a@b.com and c@d.de", { EMAIL: "redact" });
    expect(result.redacted).toContain("[EMAIL-1]");
    expect(result.redacted).toContain("[EMAIL-2]");
  });

  it("handles mixed actions across categories", () => {
    const result = redactPii("email: user@example.com, IP: 192.168.1.1", {
      EMAIL: "redact",
      IP_ADDRESS: "warn",
    });
    expect(result.redacted).toContain("[EMAIL-1]");
    expect(result.redacted).toContain("192.168.1.1"); // warn = not redacted
    expect(result.detections).toHaveLength(2);
  });

  it("clean text returns no detections", () => {
    const result = redactPii("Hello world", {});
    expect(result.redacted).toBe("Hello world");
    expect(result.detections).toHaveLength(0);
  });
});
