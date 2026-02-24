export type PiiCategory = "EMAIL" | "PHONE" | "IBAN" | "CREDIT_CARD" | "TAX_ID" | "IP_ADDRESS";

export type PiiMatch = {
  category: PiiCategory;
  value: string;
  start: number;
  end: number;
};

type PatternDef = {
  category: PiiCategory;
  regex: RegExp;
  postValidate?: (match: string) => boolean;
};

function luhnCheck(digits: string): boolean {
  let sum = 0;
  let alternate = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = Number.parseInt(digits[i], 10);
    if (alternate) {
      n *= 2;
      if (n > 9) {
        n -= 9;
      }
    }
    sum += n;
    alternate = !alternate;
  }
  return sum % 10 === 0;
}

const PATTERNS: PatternDef[] = [
  {
    category: "EMAIL",
    regex: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
  },
  {
    category: "PHONE",
    regex: /(?:\+49|0049|0)[\s/-]?[1-9]\d{1,4}[\s/-]?\d{3,10}/g,
    postValidate: (m) => m.replace(/[\s/-]/g, "").replace(/^(?:\+49|0049)/, "0").length >= 10,
  },
  {
    category: "IBAN",
    regex: /\bDE\s?\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{2}\b/gi,
  },
  {
    category: "CREDIT_CARD",
    regex: /\b(?:\d{4}[\s-]?){3,4}\d{1,4}\b/g,
    postValidate: (m) => {
      const digits = m.replace(/[\s-]/g, "");
      return digits.length >= 13 && digits.length <= 19 && luhnCheck(digits);
    },
  },
  {
    category: "TAX_ID",
    regex: /\b[1-9]\d{10}\b/g,
    postValidate: (m) => m.length === 11,
  },
  {
    category: "IP_ADDRESS",
    regex: /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g,
  },
];

export function detectPii(text: string): PiiMatch[] {
  const matches: PiiMatch[] = [];

  for (const pattern of PATTERNS) {
    const regex = new RegExp(pattern.regex.source, pattern.regex.flags);
    let match: RegExpExecArray | null;
    while ((match = regex.exec(text)) !== null) {
      const value = match[0];
      if (pattern.postValidate && !pattern.postValidate(value)) {
        continue;
      }
      matches.push({
        category: pattern.category,
        value,
        start: match.index,
        end: match.index + value.length,
      });
    }
  }

  // Sort by start position, then longer matches first for dedup
  const sorted = matches.toSorted((a, b) => a.start - b.start || b.end - a.end);

  // Remove matches fully contained within a longer match
  const deduped: PiiMatch[] = [];
  for (const m of sorted) {
    const isContained = deduped.some((prev) => prev.start <= m.start && prev.end >= m.end);
    if (!isContained) {
      deduped.push(m);
    }
  }

  return deduped;
}
