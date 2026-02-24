import { describe, expect, it } from "vitest";
import { detectPii } from "./pii-detector.js";

describe("PII Detector", () => {
  it("detects email addresses", () => {
    const matches = detectPii("Contact user@example.com for info");
    expect(matches).toHaveLength(1);
    expect(matches[0].category).toBe("EMAIL");
    expect(matches[0].value).toBe("user@example.com");
  });

  it("detects multiple emails", () => {
    const matches = detectPii("a@b.com and c@d.de");
    expect(matches.filter((m) => m.category === "EMAIL")).toHaveLength(2);
  });

  it("detects German phone numbers", () => {
    const matches = detectPii("Call +49 151 12345678");
    expect(matches).toHaveLength(1);
    expect(matches[0].category).toBe("PHONE");
  });

  it("detects German IBAN", () => {
    const matches = detectPii("IBAN: DE89 3704 0044 0532 0130 00");
    expect(matches).toHaveLength(1);
    expect(matches[0].category).toBe("IBAN");
  });

  it("detects IBAN without spaces", () => {
    const matches = detectPii("DE89370400440532013000");
    expect(matches).toHaveLength(1);
    expect(matches[0].category).toBe("IBAN");
  });

  it("detects Visa credit card (Luhn-validated)", () => {
    // 4111 1111 1111 1111 is a well-known Luhn-valid test number
    const matches = detectPii("Card: 4111 1111 1111 1111");
    const cc = matches.filter((m) => m.category === "CREDIT_CARD");
    expect(cc).toHaveLength(1);
  });

  it("detects German Tax ID", () => {
    // 11-digit number starting with non-zero
    const matches = detectPii("Steuer-ID: 12345678911");
    const taxId = matches.filter((m) => m.category === "TAX_ID");
    expect(taxId).toHaveLength(1);
  });

  it("detects IPv4 addresses", () => {
    const matches = detectPii("Server at 192.168.1.1");
    expect(matches).toHaveLength(1);
    expect(matches[0].category).toBe("IP_ADDRESS");
  });

  it("does not detect PII in normal text", () => {
    const matches = detectPii("Hello, this is a normal sentence.");
    expect(matches).toHaveLength(0);
  });

  it("does not produce false positives for short numbers", () => {
    const matches = detectPii("3 items at $42");
    expect(matches).toHaveLength(0);
  });

  it("includes value, start, and end positions", () => {
    const text = "email: test@example.com here";
    const matches = detectPii(text);
    expect(matches).toHaveLength(1);
    const m = matches[0];
    expect(m.value).toBe("test@example.com");
    expect(m.start).toBe(7);
    expect(m.end).toBe(23);
    expect(text.slice(m.start, m.end)).toBe("test@example.com");
  });
});
