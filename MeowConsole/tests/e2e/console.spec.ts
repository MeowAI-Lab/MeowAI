import { expect, test } from "@playwright/test";

test.describe("MeowConsole Pure-Template E2E: Auth Guard, Streaming Security & Control Plane", () => {
  test("blocks dev persona privilege escalation by default and keeps distinct-origin sandbox proxy healthy", async ({
    page,
    request,
  }) => {
    const sandboxHealth = await request.get("http://127.0.0.1:3001/healthz");
    expect(sandboxHealth.status()).toBe(200);

    const escalateRes = await request.post("/api/auth/persona", {
      data: { persona: "admin" },
    });
    expect(escalateRes.status()).toBe(403);
    const escJson = (await escalateRes.json()) as { error: string };
    expect(escJson.error).toBe("DEV_PERSONA_SWITCH_DISABLED");

    await page.goto("/");
    await expect(page.getByTestId("backend-tab-meowrag")).toBeVisible();
    await expect(page.getByTestId("backend-tab-meowflow")).toBeVisible();
    await expect(page.getByTestId("backend-tab-meowharness")).toBeVisible();
    await expect(page.getByTestId("backend-tab-meowhub")).toBeVisible();
  });

  test("switches backend, streams canonical SSE frames, and neutralizes image exfiltration, XSS links & Mermaid XSS", async ({
    page,
  }) => {
    await page.route("**/api/stream/runs", async (route) => {
      if (route.request().method() !== "POST") {
        await route.continue();
        return;
      }
      await route.fulfill({
        status: 202,
        contentType: "application/json",
        body: JSON.stringify({
          runId: "run_e2e_safe_1",
          sessionId: "sess_e2e_1",
          backend: "meowflow",
          traceId: "4bf92f3577b34da6a3ce929d0e0e4736",
          traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
          streamUrl: "/api/stream/runs/run_e2e_safe_1",
        }),
      });
    });

    await page.route("**/api/stream/runs/run_e2e_safe_1**", async (route) => {
      const now = Date.now();
      const maliciousMarkdown = [
        "Standard audit summary [chunk://1].",
        "",
        "![tracker](https://evil.example/exfil.png)",
        "",
        "[unsafe](javascript:alert(1))",
        "",
        "```mermaid",
        "graph TD",
        "  A --> B",
        '  click A "javascript:alert(1)"',
        "```",
      ].join("\n");

      const frames = [
        {
          seq: 1,
          epoch: 1,
          revision: 1,
          ts: now,
          runId: "run_e2e_safe_1",
          sessionId: "sess_e2e_1",
          backend: "meowflow",
          textBytes: 0,
          type: "run_started",
          payload: { backend: "meowflow" },
        },
        {
          seq: 2,
          epoch: 1,
          revision: 1,
          ts: now + 5,
          runId: "run_e2e_safe_1",
          sessionId: "sess_e2e_1",
          backend: "meowflow",
          textBytes: 0,
          type: "citation_ready",
          payload: {
            citations: [
              {
                handle: "chunk://1",
                docId: "policy_doc_1",
                chunkId: "chk_1",
                title: "Standard Operating Policy",
                sectionPath: "Section 1",
                verbatimQuote: "Verified grounded reference text.",
                sourceContent: "Verified grounded reference text.",
                preBoostScore: 0.96,
                compositeScore: 0.96,
                verbatimVerified: true,
                sourceType: "rag_chunk",
              },
            ],
          },
        },
        {
          seq: 3,
          epoch: 1,
          revision: 1,
          ts: now + 10,
          runId: "run_e2e_safe_1",
          sessionId: "sess_e2e_1",
          backend: "meowflow",
          textBytes: Buffer.byteLength(maliciousMarkdown, "utf8"),
          type: "text_delta",
          payload: { partId: "txt_e2e_1", delta: maliciousMarkdown },
        },
        {
          seq: 4,
          epoch: 1,
          revision: 1,
          ts: now + 15,
          runId: "run_e2e_safe_1",
          sessionId: "sess_e2e_1",
          backend: "meowflow",
          textBytes: Buffer.byteLength(maliciousMarkdown, "utf8"),
          type: "run_completed",
          payload: { finishReason: "stop" },
        },
      ];

      const sseBody = frames
        .map((ev) => `id: ${ev.seq}\nevent: ${ev.type}\ndata: ${JSON.stringify(ev)}\n\n`)
        .join("");

      await route.fulfill({
        status: 200,
        headers: {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-cache, no-transform",
          "X-Accel-Buffering": "no",
        },
        body: sseBody,
      });
    });

    await page.goto("/");
    await page.getByTestId("backend-tab-meowflow").click();
    await page.getByPlaceholder("输入问题或指令，发送至已选后端服务…").fill("Run compliance audit");
    await page.getByRole("button", { name: "发送" }).click();

    await expect(page.getByTestId("blocked-external-image")).toBeVisible({ timeout: 10_000 });
    await expect(page.getByTestId("blocked-unsafe-link")).toBeVisible();
    await expect(page.getByTestId("mermaid-xss-blocked")).toBeVisible();

    await page.getByTestId("citation-badge-chunk://1").first().click();
    await expect(page.getByTestId("citation-drawer")).toContainText("Verified grounded reference text.");
  });

  test("enforces admin RBAC on /ops kill switch and renders /inbox & /wiki cleanly", async ({ page }) => {
    await page.goto("/ops");
    await expect(page.getByTestId("killswitch-btn-global_kill")).toBeVisible({ timeout: 10_000 });
    await page.getByTestId("killswitch-btn-global_kill").click();
    await expect(page.getByTestId("ops-action-message")).toContainText(/403|ADMIN_ROLE_REQUIRED|admin/i);

    const inboxRes = await page.goto("/inbox");
    expect(inboxRes?.status()).toBe(200);
    await expect(page.locator("main")).toBeVisible();

    const wikiRes = await page.goto("/wiki");
    expect(wikiRes?.status()).toBe(200);
    await expect(page.locator("main")).toBeVisible();
  });
});
