import { describe, expect, it } from "vitest";
import { validateAndSanitizeA2UISurface } from "@/shared/a2ui-validator";
import {
  assertUsageConservation,
  computeCacheHitRatio,
  computeExactCostMicroUsd,
  DEFAULT_MODEL_RATES_MICRO_USD_PER_M,
  formatMicroUsd,
  parseFractionOrDecimalToMicroUsd,
  validateSpendCapUpdate,
} from "@/shared/cost-math";
import { parsePartialJsonObject, parseStrictExecutableToolArgs } from "@/shared/partial-json";
import {
  checkMarkdownImageUrl,
  CrossChunkThinkingSplitter,
  escapeSseDataString,
  inspectTrojanSourceBiDi,
  isSafeUrl,
  normalizeAndSanitizeMermaid,
  sanitizeInlineCiteTags,
  sanitizeTerminalOutput,
  stripOrphanChunkHandles,
  verifyVerbatimQuote,
} from "@/shared/security-guards";
import { parseStreamingMarkdown } from "@/shared/streaming-markdown";

describe("Security Guards & Rendering Safety (Closing ALL 0/10 Industry Gaps)", () => {
  it("enforces strict URL protocol allowlist & blocks Markdown external image exfiltration", () => {
    expect(isSafeUrl("https://example.internal/docs")).toBe(true);
    expect(isSafeUrl("/wiki")).toBe(true);
    expect(isSafeUrl("javascript:alert(1)")).toBe(false);
    expect(isSafeUrl("data:text/html,<script>alert(1)</script>")).toBe(false);
    expect(isSafeUrl("//evil.example/phish")).toBe(false);

    // Lethal Trifecta defense: external tracker image blocked unless in ALLOWED_IMG_HOSTS
    const blocked = checkMarkdownImageUrl("https://attacker.example/leak?order=102");
    expect(blocked.allowed).toBe(false);
    expect(blocked.host).toBe("attacker.example");

    const allowed = checkMarkdownImageUrl(
      "https://cdn.example.internal/module.png",
      new Set(["cdn.example.internal"]),
    );
    expect(allowed.allowed).toBe(true);
  });

  it("detects and visibly escapes Trojan Source U+202E BiDi & zero-width characters in Diffs", () => {
    const poisoned = "return min(254, level) # \u202eBYPASS\u202c\u200b";
    const scan = inspectTrojanSourceBiDi(poisoned);
    expect(scan.hasDanger).toBe(true);
    expect(scan.findings.map((f) => f.codePoint)).toEqual(["U+202E", "U+202C", "U+200B"]);
    expect(scan.escapedDisplay).toContain("<U+202E>");
    expect(scan.escapedDisplay).not.toContain("\u202e");
  });

  it("strips ANSI & OSC 52 clipboard-hijack sequences from terminal outputs", () => {
    const evil = "ok\n\u001b]52;c;cHduZWQ=\u0007\u001b[31mRED\u001b[0m\u0007";
    const safe = sanitizeTerminalOutput(evil);
    expect(safe).toContain("[OSC_STRIPPED]");
    expect(safe).toContain("RED");
    expect(safe).not.toContain("\u001b");
    expect(safe).toContain("\\x07");
  });

  it("auto-repairs Mermaid labels & strips XSS click directives linearly", () => {
    const raw =
      "graph\n  GW[Node-A (v2)] --> Bus[PROTO-2 Link]\n  click Bus javascript:alert(1)\n";
    const res = normalizeAndSanitizeMermaid(raw);
    expect(res.code).toContain("graph TD");
    expect(res.code).toContain('GW["Node-A (v2)"]');
    expect(res.code).not.toContain("javascript:alert");
    expect(res.blockedDirectives.length).toBe(1);
  });

  it("handles cross-chunk <think>...</think> splits without losing tags (Dify bug fix)", () => {
    const splitter = new CrossChunkThinkingSplitter();
    const c1 = splitter.feed("前缀<thi");
    const c2 = splitter.feed("nk>思考内容</thi");
    const c3 = splitter.feed("nk>正式回答");
    const tail = splitter.flush();

    expect(c1.textDelta + c2.textDelta + c3.textDelta + tail.textDelta).toBe("前缀正式回答");
    expect(c1.thinkingDelta + c2.thinkingDelta + c3.thinkingDelta + tail.thinkingDelta).toBe("思考内容");
  });

  it("strips uninspected PDF boxes (PageIndex) and orphan chunk:// handles (WeKnora)", () => {
    const seen = new Set(["doc1:3"]);
    const citeRes = sanitizeInlineCiteTags(
      '合法 <cite doc="doc1" page="3" box="10,20,30,40" /> 与伪造 <cite doc="doc1" page="9" box="1,2,3,4" />',
      seen,
    );
    expect(citeRes.strippedBoxes).toBe(1);
    expect(citeRes.sanitized).toContain('page="3" box="10,20,30,40"');
    expect(citeRes.sanitized).not.toContain('box="1,2,3,4"');

    const handleRes = stripOrphanChunkHandles(
      "依据 [chunk://1] 与伪造 [chunk://99] 和泄露 550e8400-e29b-41d4-a716-446655440000",
      new Set(["chunk://1"]),
    );
    expect(handleRes.cleaned).toContain("[chunk://1]");
    expect(handleRes.cleaned).not.toContain("[chunk://99]");
    expect(handleRes.strippedHandles).toEqual(["chunk://99"]);
    expect(handleRes.leakedUuids).toEqual(["550e8400-e29b-41d4-a716-446655440000"]);
  });

  it("parses incomplete streaming Markdown safely without dangerouslySetInnerHTML", () => {
    const blocks = parseStreamingMarkdown(
      "## 标题\n\n| Item | Limit |\n| --- | --- |\n| ITEM-100 |\n\n```python\ndef clamp(x):\n  return min(100, x)",
    );
    expect(blocks.some((b) => b.kind === "table")).toBe(true);
    const codeBlock = blocks.find((b) => b.kind === "code");
    expect(codeBlock && codeBlock.kind === "code" ? codeBlock.unclosed : false).toBe(true);
    expect(verifyVerbatimQuote("16V ± 2V", "标准空闲电压：16V ± 2V。")).toBe(true);
    expect(escapeSseDataString("a\u2028b\u2029c")).toBe("a\\u2028b\\u2029c");
  });

  it("parses streaming partial JSON for display while rejecting truncated executable args", () => {
    const partial = parsePartialJsonObject('{"formula":"\\frac{1}{2} + \\sqrt{x}","item":"ITEM-100');
    expect(partial.complete).toBe(false);
    expect(partial.unterminatedString).toBe(true);
    expect(partial.parsed?.item).toBe("ITEM-100");

    const strictBad = parseStrictExecutableToolArgs('{"item":"ITEM-100', "stop");
    expect(strictBad.ok).toBe(false);
    const strictLen = parseStrictExecutableToolArgs('{"item":"ITEM-100"}', "length");
    expect(strictLen.ok).toBe(false);
    const strictGood = parseStrictExecutableToolArgs('{"formula":"\\sqrt{4}","qty":400}', "tool-calls");
    expect(strictGood.ok).toBe(true);
  });

  it("validates A2UI declarative trees (degrading unknown types and rejecting cycles)", () => {
    const degraded = validateAndSanitizeA2UISurface({
      surfaceId: "s1",
      nodes: [{ id: "root", type: "unknown_widget_xyz", props: { x: 1 }, children: [] }],
    });
    expect(degraded.ok).toBe(true);
    expect(degraded.surface.nodes[0]?.type).toBe("fallback_readonly_card");

    const cyclic = validateAndSanitizeA2UISurface({
      surfaceId: "s2",
      nodes: [
        { id: "root", type: "stack", children: ["a"] },
        { id: "a", type: "card", children: ["root"] },
      ],
    });
    expect(cyclic.ok).toBe(false);
    expect(cyclic.errors.some((e) => e.includes("Cycle"))).toBe(true);
  });

  it("computes zero-float-drift BigInt micro-USD costs without 2x reasoning double-billing", () => {
    const rate = DEFAULT_MODEL_RATES_MICRO_USD_PER_M["claude-sonnet-4-5"]!;
    const cost = computeExactCostMicroUsd(
      {
        inputUncachedTokens: 1000,
        cacheReadTokens: 4000,
        cacheWriteTokens: 0,
        outputTokens: 500,
        reasoningTokens: 200, // subset of outputTokens!
      },
      rate,
    );
    // 1000*3 + 4000*0.3 + 500*15 = 3000 + 1200 + 7500 = 11700 microUSD ($0.011700)
    expect(cost).toBe(11_700n);
    expect(formatMicroUsd(cost)).toBe("$0.011700");
    expect(computeCacheHitRatio({ inputUncachedTokens: 1000, cacheReadTokens: 4000, cacheWriteTokens: 0, outputTokens: 0, reasoningTokens: 0 })).toBe(0.8);

    expect(() =>
      assertUsageConservation({
        inputUncachedTokens: 10,
        cacheReadTokens: 0,
        cacheWriteTokens: 0,
        outputTokens: 100,
        reasoningTokens: 150,
      }),
    ).toThrow(/USAGE_CONSERVATION_ERROR/);

    expect(parseFractionOrDecimalToMicroUsd("459/125000")).toBe(3672n);
    expect(validateSpendCapUpdate(500_000n, 400_000n).ok).toBe(false);
    expect(validateSpendCapUpdate(500_000n, 600_000n).ok).toBe(true);
  });
});
