/**
 * Standalone Distinct-Origin Outer Sandbox Proxy Server (:3001) for MCP Apps (SEP-1865).
 *
 * Serves ONLY `/sandbox-proxy.html` and `/healthz` on an isolated origin (`127.0.0.1:3001`)
 * with strict CSP, `X-Content-Type-Options: nosniff`, and explicit `frame-ancestors` allowlist.
 */

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.SANDBOX_PROXY_PORT ?? 3001);
const HOST = process.env.SANDBOX_PROXY_HOST ?? "127.0.0.1";
const ALLOWED_ANCESTORS =
  process.env.SANDBOX_ALLOWED_ANCESTORS ?? "http://127.0.0.1:3000 http://localhost:3000";

const proxyHtmlPath = path.join(__dirname, "public", "sandbox-proxy.html");

const server = http.createServer((req, res) => {
  const url = (req.url ?? "/").split("?")[0];
  if (url === "/healthz") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ status: "ok", role: "mcp-apps-outer-sandbox-proxy", port: PORT }));
    return;
  }

  if (url === "/sandbox-proxy.html" || url === "/") {
    const html = fs.readFileSync(proxyHtmlPath, "utf8");
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "Content-Security-Policy": [
        "default-src 'none'",
        "script-src 'unsafe-inline'",
        "style-src 'unsafe-inline'",
        "connect-src 'none'",
        "frame-src 'self' data: blob:",
        `frame-ancestors ${ALLOWED_ANCESTORS}`,
      ].join("; "),
    });
    res.end(html);
    return;
  }

  res.writeHead(404, { "Content-Type": "text/plain" });
  res.end("Not Found");
});

server.listen(PORT, HOST, () => {
  console.log(`[MeowConsole Sandbox Proxy] listening on http://${HOST}:${PORT}/sandbox-proxy.html`);
});
