/**
 * Standalone Distinct-Origin Outer Sandbox Proxy Server (:3001) for MCP Apps (SEP-1865).
 *
 * Serves ONLY `/sandbox-proxy.html` and `/healthz` on an isolated origin (`127.0.0.1:3001`)
 * with strict CSP, `X-Content-Type-Options: nosniff`, cached async-loaded HTML,
 * and dynamically injected `SANDBOX_ALLOWED_ANCESTORS` (both in CSP `frame-ancestors` and runtime JS allowlist).
 */

import http from "node:http";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ANCESTORS = "http://127.0.0.1:3000 http://localhost:3000";
const proxyHtmlPath = path.join(__dirname, "public", "sandbox-proxy.html");

const PLACEHOLDER_RE =
  /\/\*__SANDBOX_ALLOWED_ANCESTORS__\*\/[\s\S]*?\/\*__END_SANDBOX_ALLOWED_ANCESTORS__\*\//;

export function parseAllowedAncestors(raw = process.env.SANDBOX_ALLOWED_ANCESTORS ?? DEFAULT_ANCESTORS) {
  const parts = String(raw)
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const origins = [];
  for (const candidate of parts) {
    try {
      const parsed = new URL(candidate);
      if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        if (!origins.includes(parsed.origin)) {
          origins.push(parsed.origin);
        }
      }
    } catch {
      // Ignore malformed origin entries
    }
  }
  return origins.length > 0 ? origins : ["http://127.0.0.1:3000", "http://localhost:3000"];
}

export function renderSandboxProxyHtml(templateHtml, allowedOrigins) {
  const safeJson = JSON.stringify(allowedOrigins).replace(/</g, "\\u003c");
  if (!PLACEHOLDER_RE.test(templateHtml)) {
    throw new Error("SANDBOX_TEMPLATE_MISSING_ANCESTORS_PLACEHOLDER");
  }
  return templateHtml.replace(PLACEHOLDER_RE, safeJson);
}

export async function createSandboxProxyServer(options = {}) {
  const port = Number(options.port ?? process.env.SANDBOX_PROXY_PORT ?? 3001);
  const allowedOrigins = parseAllowedAncestors(options.allowedAncestors);
  const cspAncestors = allowedOrigins.join(" ");

  // Cache rendered sandbox-proxy.html asynchronously once at startup (zero blocking disk I/O per request)
  const templateHtml = await readFile(proxyHtmlPath, "utf8");
  const cachedHtml = renderSandboxProxyHtml(templateHtml, allowedOrigins);
  const cachedHtmlBytes = Buffer.from(cachedHtml, "utf8");

  const cspHeader = [
    "default-src 'none'",
    "script-src 'unsafe-inline'",
    "style-src 'unsafe-inline'",
    "img-src data: blob:",
    "connect-src 'none'",
    "frame-src 'self' data: blob:",
    "base-uri 'none'",
    `frame-ancestors ${cspAncestors}`,
  ].join("; ");

  const server = http.createServer((req, res) => {
    const url = (req.url ?? "/").split("?")[0];
    if (url === "/healthz") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ status: "ok", role: "mcp-apps-outer-sandbox-proxy", port }));
      return;
    }

    if (url === "/sandbox-proxy.html" || url === "/") {
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Length": String(cachedHtmlBytes.byteLength),
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": cspHeader,
      });
      res.end(cachedHtmlBytes);
      return;
    }

    res.writeHead(404, { "Content-Type": "text/plain" });
    res.end("Not Found");
  });

  return { server, cachedHtml, allowedOrigins, cspHeader };
}

const isMainEntry =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMainEntry) {
  const port = Number(process.env.SANDBOX_PROXY_PORT ?? 3001);
  const host = process.env.SANDBOX_PROXY_HOST ?? "127.0.0.1";
  const { server } = await createSandboxProxyServer({ port });
  server.listen(port, host, () => {
    console.log(`[MeowConsole Sandbox Proxy] listening on http://${host}:${port}/sandbox-proxy.html`);
  });
}
