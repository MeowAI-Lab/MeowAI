/**
 * Deterministic RFC 8785 JSON Canonicalization Scheme (JCS), SHA-256 Digest & Unpadded Base64Url.
 */

import { createHash } from "node:crypto";

export function canonicalizeJcs(value: unknown): string {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value as number)) {
      throw new Error("JCS_NON_FINITE_NUMBER: NaN/Infinity forbidden in RFC 8785 JCS");
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (t === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJcs(item)).join(",")}]`;
  }
  if (t === "object") {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record)
      .filter((k) => record[k] !== undefined)
      .sort();
    const pairs = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJcs(record[k])}`);
    return `{${pairs.join(",")}}`;
  }
  throw new Error(`JCS_UNSUPPORTED_TYPE: ${t}`);
}

export function sha256CanonicalHex(value: unknown): string {
  const bytes = Buffer.from(canonicalizeJcs(value), "utf8");
  return createHash("sha256").update(bytes).digest("hex");
}

export function toBase64UrlUnpadded(buf: Buffer | Uint8Array | string): string {
  const b = typeof buf === "string" ? Buffer.from(buf, "utf8") : Buffer.from(buf);
  return b.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function fromBase64UrlUnpadded(encoded: string): Buffer {
  if (!/^[A-Za-z0-9_-]+$/.test(encoded)) {
    throw new Error("INVALID_BASE64URL: padding or illegal character detected");
  }
  const padLen = (4 - (encoded.length % 4)) % 4;
  const padded = encoded.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  return Buffer.from(padded, "base64");
}
