/**
 * Fail-Closed Dual-End PII Redaction Gateway (Ch14 §14.2 / §14.5).
 *
 * Redacts PII BEFORE rendering to Human Approval UI (Need-to-Know masking) AND before
 * shipping logs/telemetry. If any detector throws, fails CLOSED to `[REDACTED_PII_ERROR]`
 * — NEVER Fail-Open plaintext!
 */

interface PiiRule {
  readonly label: string;
  readonly pattern: RegExp;
  readonly replacement: string;
}

const PII_RULES: readonly PiiRule[] = [
  {
    label: "api_key",
    pattern: /\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b/g,
    replacement: "[REDACTED_API_KEY]",
  },
  {
    label: "bearer_jwt",
    pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    replacement: "[REDACTED_JWT]",
  },
  {
    label: "email",
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    replacement: "[REDACTED_EMAIL]",
  },
  {
    label: "cn_mobile",
    pattern: /(?<!\d)1[3-9]\d{9}(?!\d)/g,
    replacement: "[REDACTED_PHONE]",
  },
  {
    label: "cn_id_card",
    pattern: /(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)/g,
    replacement: "[REDACTED_ID_CARD]",
  },
  {
    label: "bank_card",
    pattern: /(?<!\d)(?:62|4|5[1-5])\d{14,17}(?!\d)/g,
    replacement: "[REDACTED_BANK_CARD]",
  },
];

export interface RedactionOutcome {
  readonly redactedText: string;
  readonly triggeredLabels: string[];
}

export function redactPiiFailClosed(
  input: string,
  options?: { readonly forceFailureForTest?: boolean },
): RedactionOutcome {
  try {
    if (options?.forceFailureForTest) {
      throw new Error("Simulated PII detector outage");
    }
    let out = input;
    const triggered = new Set<string>();
    for (const rule of PII_RULES) {
      rule.pattern.lastIndex = 0;
      if (rule.pattern.test(out)) {
        triggered.add(rule.label);
        rule.pattern.lastIndex = 0;
        out = out.replace(rule.pattern, rule.replacement);
      }
    }
    return {
      redactedText: out,
      triggeredLabels: Array.from(triggered),
    };
  } catch {
    // Fail-Closed invariant: NEVER emit raw plaintext when PII gateway malfunctions!
    return {
      redactedText: "[REDACTED_PII_GATEWAY_FAIL_CLOSED]",
      triggeredLabels: ["fail_closed_error"],
    };
  }
}

export function redactObjectForApprovalUi(
  obj: Record<string, unknown>,
): { readonly redacted: Record<string, unknown>; readonly fieldsRedacted: string[] } {
  const fieldsRedacted = new Set<string>();

  const walk = (val: unknown, keyPath: string): unknown => {
    if (typeof val === "string") {
      const res = redactPiiFailClosed(val);
      if (res.triggeredLabels.length > 0) {
        fieldsRedacted.add(keyPath);
      }
      return res.redactedText;
    }
    if (Array.isArray(val)) {
      return val.map((item, idx) => walk(item, `${keyPath}[${idx}]`));
    }
    if (val && typeof val === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
        out[k] = walk(v, keyPath ? `${keyPath}.${k}` : k);
      }
      return out;
    }
    return val;
  };

  return {
    redacted: walk(obj, "") as Record<string, unknown>,
    fieldsRedacted: Array.from(fieldsRedacted),
  };
}
