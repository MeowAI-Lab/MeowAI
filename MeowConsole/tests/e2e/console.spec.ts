import { expect, test } from "@playwright/test";

test.describe("MeowConsole End-to-End Streaming, HITL Crypto & Security Flows", () => {
  test("streams RAG response with citation drawer, blocks external image exfiltration & XSS link", async ({ page }) => {
    await page.goto("/");
    await page.getByTestId("scenario-chip-rag_citation").click();
    await expect(page.getByTestId("blocked-external-image")).toBeVisible({ timeout: 10_000 });
    await expect(page.getByTestId("blocked-unsafe-link")).toBeVisible();
    await expect(page.getByTestId("mermaid-xss-blocked")).toBeVisible();
    await page.getByTestId("citation-badge-chunk://1").first().click();
    await expect(page.getByTestId("citation-drawer")).toContainText("16V±2V");
  });

  test("enforces SoD self-approval denial then approves with dual-authority receipt after switching to approver", async ({ page }) => {
    await page.goto("/");
    await page.getByTestId("scenario-chip-flow_approval").click();
    const approveBtn = page.getByRole("button", { name: /批准并签名提交/ }).first();
    await expect(approveBtn).toBeVisible({ timeout: 10_000 });

    // As engineer (requester), self-approval MUST be blocked!
    await approveBtn.click();
    await expect(page.getByText(/DENIED_SELF_APPROVAL/)).toBeVisible();

    // Switch persona to independent approver (陈总监) -> succeeds with Ed25519 receipt!
    await page.getByTestId("persona-switcher").selectOption("approver");
    await approveBtn.click();
    await expect(page.getByText(/双权威 Ed25519 回执已落链/)).toBeVisible();
  });

  test("mounts SEP-1865 MCP App inside distinct-origin double-iframe & flags Trojan Source BiDi diff", async ({ page }) => {
    await page.goto("/");
    await page.getByTestId("scenario-chip-harness_mcp_app").click();
    await expect(page.getByTestId("trojan-source-bidi-alert")).toBeVisible({ timeout: 10_000 });
    await expect(page.getByTestId("mcp-app-bridge-log")).toContainText("双层沙箱挂载成功", { timeout: 10_000 });
  });
});
