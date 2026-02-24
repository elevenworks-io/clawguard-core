import { detectPii, type PiiCategory, type PiiMatch } from "./pii-detector.js";

export type PiiAction = "redact" | "warn" | "allow";

export type RedactResult = {
  redacted: string;
  detections: Array<PiiMatch & { action: PiiAction }>;
};

export function redactPii(
  text: string,
  categoryActions: Partial<Record<PiiCategory, PiiAction>>,
): RedactResult {
  const matches = detectPii(text);
  const detections: Array<PiiMatch & { action: PiiAction }> = [];
  const counters: Partial<Record<PiiCategory, number>> = {};

  // Track all detections with their actions
  for (const match of matches) {
    const action = categoryActions[match.category] ?? "allow";
    detections.push({ ...match, action });
  }

  // Apply redactions from end to start to preserve positions
  let result = text;
  const toRedact = detections
    .filter((d) => d.action === "redact")
    .toSorted((a, b) => b.start - a.start);

  // Count forward for numbering
  const numberMap = new Map<number, number>(); // match index in detections -> number
  for (const detection of detections) {
    if (detection.action === "redact") {
      const count = (counters[detection.category] ?? 0) + 1;
      counters[detection.category] = count;
      numberMap.set(detections.indexOf(detection), count);
    }
  }

  for (const redaction of toRedact) {
    const idx = detections.indexOf(redaction);
    const num = numberMap.get(idx) ?? 1;
    const placeholder = `[${redaction.category}-${num}]`;
    result = result.slice(0, redaction.start) + placeholder + result.slice(redaction.end);
  }

  return { redacted: result, detections };
}
