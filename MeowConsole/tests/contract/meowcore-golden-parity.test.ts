import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { canonicalizeJcs, sha256CanonicalHex } from "@/server/crypto/jcs";
import {
  issueHmacUiChallenge,
  verifyHmacUiChallenge,
  type HmacChallengePayload,
} from "@/server/crypto/receipts";

interface JcsGoldenVector {
  readonly name: string;
  readonly input: unknown;
  readonly expected_jcs: string;
  readonly expected_sha256: string;
}

interface HmacGoldenVector {
  readonly name: string;
  readonly hmac_secret: string;
  readonly payload: HmacChallengePayload;
  readonly expected_challenge: string;
}

interface GoldenContractFile {
  readonly version: string;
  readonly jcs_vectors: readonly JcsGoldenVector[];
  readonly hmac_challenge_vectors: readonly HmacGoldenVector[];
}

describe("MeowCore <-> MeowConsole JCS & HMAC Golden Contract Parity", () => {
  const vendoredPath = path.resolve(
    process.cwd(),
    "tests/fixtures/jcs_hmac_golden_vectors.json",
  );
  const siblingCorePath = path.resolve(
    process.cwd(),
    "../MeowCore/contracts/jcs_hmac_golden_vectors.json",
  );
  const goldenPath = fs.existsSync(vendoredPath) ? vendoredPath : siblingCorePath;

  it("matches MeowCore RFC 8785 UTF-16 JCS & SHA-256 digests byte-for-byte", () => {
    expect(fs.existsSync(goldenPath)).toBe(true);
    const data = JSON.parse(fs.readFileSync(goldenPath, "utf8")) as GoldenContractFile;
    if (fs.existsSync(vendoredPath) && fs.existsSync(siblingCorePath)) {
      expect(fs.readFileSync(vendoredPath, "utf8")).toBe(fs.readFileSync(siblingCorePath, "utf8"));
    }
    expect(data.jcs_vectors.length).toBeGreaterThanOrEqual(4);

    for (const vec of data.jcs_vectors) {
      expect(canonicalizeJcs(vec.input), vec.name).toBe(vec.expected_jcs);
      expect(sha256CanonicalHex(vec.input), vec.name).toBe(vec.expected_sha256);
    }
  });

  it("matches MeowCore stateless HMAC-SHA256 UI Challenge byte-for-byte and verifies cleanly", () => {
    const data = JSON.parse(fs.readFileSync(goldenPath, "utf8")) as GoldenContractFile;
    expect(data.hmac_challenge_vectors.length).toBeGreaterThanOrEqual(1);

    for (const hvec of data.hmac_challenge_vectors) {
      const actual = issueHmacUiChallenge(hvec.payload, hvec.hmac_secret);
      expect(actual, hvec.name).toBe(hvec.expected_challenge);

      const check = verifyHmacUiChallenge(hvec.expected_challenge, hvec.hmac_secret, {
        ticketId: hvec.payload.ticketId,
        tenantId: hvec.payload.tenantId,
        actionDigest: hvec.payload.actionDigest,
        expectedVersion: hvec.payload.expectedVersion,
        policyVersion: hvec.payload.policyVersion,
      });
      expect(check.ok).toBe(true);
    }
  });
});
