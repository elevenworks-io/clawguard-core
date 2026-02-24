export type PiiCategory =
  | "EMAIL"
  | "PHONE"
  | "IBAN"
  | "CREDIT_CARD"
  | "GERMAN_ID"
  | "TAX_ID"
  | "SSN"
  | "IP_ADDRESS"
  | "NAME"
  | "ADDRESS";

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

  // German Personalausweis-Nr: 1 letter + 8 alphanumeric (e.g. T220001293 or L01X00T47)
  {
    category: "GERMAN_ID",
    regex: /\b[A-Z][A-Z0-9]{9}\b/g,
    // Must contain at least one digit to reduce false positives on normal words
    postValidate: (m) => /\d/.test(m),
  },

  // US Social Security Number: XXX-XX-XXXX
  {
    category: "SSN",
    regex: /\b\d{3}-\d{2}-\d{4}\b/g,
    // SSN area number cannot be 000, 666, or 900-999
    postValidate: (m) => {
      const area = Number.parseInt(m.slice(0, 3), 10);
      return area !== 0 && area !== 666 && area < 900;
    },
  },

  // German names: "Herr/Frau Nachname" or "Vorname Nachname" after salutation keywords
  {
    category: "NAME",
    regex:
      /(?:(?:Herr|Frau|Hr\.|Fr\.|Sehr geehrte[r]?)\s+)([A-ZÄÖÜ][a-zäöüß]+(?:\s+[A-ZÄÖÜ][a-zäöüß]+){0,2})/g,
  },

  // German addresses: Street + housenumber, PLZ + Stadt
  {
    category: "ADDRESS",
    regex:
      /\b[A-ZÄÖÜ][a-zäöüß]+\s?(?:straße|str\.|gasse|weg|allee|platz|ring|damm|ufer)\s+\d{1,4}[a-z]?\b/gi,
  },
  {
    category: "ADDRESS",
    regex: /\b\d{5}\s+[A-ZÄÖÜ][a-zäöüß]+(?:\s+[a-zäöüß]+)?\b/g,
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
