/**
 * Zero-Float-Drift Exact Cost Accounting (BigInt Microdollars & Fraction Parsing).
 *
 * Enforces Ch17 §17.3 / §17.5 / §17.13 invariants:
 * - NEVER uses IEEE-754 float arithmetic for USD billing.
 * - `outputTokens` ALREADY INCLUDES `reasoningTokens`; asserts `0 <= reasoningTokens <= outputTokens`
 *   to permanently prevent 2x reasoning double-billing!
 * - Accepts backend exact `Fraction` strings (e.g. `"459/125000"` from MeowRAG/MeowFlow/MeowHarness/MeowGate)
 *   or exact decimal strings.
 */

export interface ExactPricingRateMicroUsdPerMillion {
  readonly inputUncached: bigint;
  readonly cacheRead: bigint;
  readonly cacheWrite: bigint;
  readonly output: bigint;
}

export interface ExactUsageCounts {
  readonly inputUncachedTokens: number;
  readonly cacheReadTokens: number;
  readonly cacheWriteTokens: number;
  readonly outputTokens: number;
  readonly reasoningTokens: number;
}

export const DEFAULT_MODEL_RATES_MICRO_USD_PER_M: Record<string, ExactPricingRateMicroUsdPerMillion> = {
  "claude-sonnet-4-5": {
    inputUncached: 3_000_000n,
    cacheRead: 300_000n,
    cacheWrite: 3_750_000n,
    output: 15_000_000n,
  },
  "gpt-5-mini": {
    inputUncached: 250_000n,
    cacheRead: 25_000n,
    cacheWrite: 250_000n,
    output: 2_000_000n,
  },
};

export function assertUsageConservation(usage: ExactUsageCounts): void {
  if (
    usage.inputUncachedTokens < 0 ||
    usage.cacheReadTokens < 0 ||
    usage.cacheWriteTokens < 0 ||
    usage.outputTokens < 0 ||
    usage.reasoningTokens < 0
  ) {
    throw new Error("USAGE_CONSERVATION_ERROR: negative token count");
  }
  if (usage.reasoningTokens > usage.outputTokens) {
    throw new Error(
      `USAGE_CONSERVATION_ERROR: reasoningTokens (${usage.reasoningTokens}) > outputTokens (${usage.outputTokens})`,
    );
  }
}

/**
 * Compute exact cost in micro-USD (1 USD = 1_000_000 microUSD), rounding up to protect budget fail-closed.
 * NEVER adds reasoningTokens on top of outputTokens (outputTokens already includes reasoningTokens).
 */
export function computeExactCostMicroUsd(
  usage: ExactUsageCounts,
  rate: ExactPricingRateMicroUsdPerMillion,
): bigint {
  assertUsageConservation(usage);
  const numerator =
    BigInt(usage.inputUncachedTokens) * rate.inputUncached +
    BigInt(usage.cacheReadTokens) * rate.cacheRead +
    BigInt(usage.cacheWriteTokens) * rate.cacheWrite +
    BigInt(usage.outputTokens) * rate.output;
  const denom = 1_000_000n;
  // Ceiling integer division for fail-closed spend tracking
  return numerator === 0n ? 0n : (numerator + denom - 1n) / denom;
}

/** Parse Python `fractions.Fraction` strings like `"459/125000"` or decimals like `"0.003672"` into exact micro-USD. */
export function parseFractionOrDecimalToMicroUsd(raw: string): bigint {
  const trimmed = raw.trim();
  if (!trimmed || trimmed === "0") return 0n;
  if (trimmed.includes("/")) {
    const [numStr, denStr] = trimmed.split("/");
    if (!numStr || !denStr) return 0n;
    const num = BigInt(numStr.trim());
    const den = BigInt(denStr.trim());
    if (den <= 0n || num < 0n) {
      throw new Error(`Invalid exact fraction cost: ${raw}`);
    }
    return (num * 1_000_000n + den - 1n) / den;
  }
  if (!/^\d+(\.\d+)?$/.test(trimmed)) {
    throw new Error(`Invalid decimal cost string: ${raw}`);
  }
  const [wholePart = "0", fracPart = ""] = trimmed.split(".");
  const paddedFrac = (fracPart + "000000").slice(0, 6);
  const extraDigits = fracPart.slice(6);
  const roundUp = /[1-9]/.test(extraDigits) ? 1n : 0n;
  return BigInt(wholePart) * 1_000_000n + BigInt(paddedFrac) + roundUp;
}

export function formatMicroUsd(microUsd: bigint): string {
  const negative = microUsd < 0n;
  const abs = negative ? -microUsd : microUsd;
  const dollars = abs / 1_000_000n;
  const frac = (abs % 1_000_000n).toString().padStart(6, "0");
  return `${negative ? "-" : ""}$${dollars}.${frac}`;
}

export function computeCacheHitRatio(usage: ExactUsageCounts): number {
  const totalIn = usage.inputUncachedTokens + usage.cacheReadTokens + usage.cacheWriteTokens;
  if (totalIn <= 0) return 0;
  return Math.round((usage.cacheReadTokens / totalIn) * 10_000) / 10_000;
}

/** Managed Live Spend Cap validator (rejects lowering below already-spent amount, Ch17 §17.13). */
export function validateSpendCapUpdate(
  currentSpentMicroUsd: bigint,
  requestedCapMicroUsd: bigint,
): { ok: true; newCapMicroUsd: bigint } | { ok: false; code: "CAP_BELOW_SPENT"; message: string } {
  if (requestedCapMicroUsd < currentSpentMicroUsd) {
    return {
      ok: false,
      code: "CAP_BELOW_SPENT",
      message: `Requested cap (${formatMicroUsd(requestedCapMicroUsd)}) cannot be lower than already-spent (${formatMicroUsd(currentSpentMicroUsd)}).`,
    };
  }
  return { ok: true, newCapMicroUsd: requestedCapMicroUsd };
}
