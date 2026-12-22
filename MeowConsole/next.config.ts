import type { NextConfig } from "next";

const isDev = process.env.NODE_ENV !== "production";
const sandboxOrigin = process.env.NEXT_PUBLIC_SANDBOX_PROXY_ORIGIN ?? "http://127.0.0.1:3001";

const cspHeader = [
  "default-src 'self'",
  isDev ? "script-src 'self' 'unsafe-inline' 'unsafe-eval'" : "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline'",
  // SafeMarkdown blocks external images by default until explicit user consent or NEXT_PUBLIC_ALLOWED_IMG_HOSTS allowlist
  "img-src 'self' data: blob: https:",
  "font-src 'self' data:",
  isDev
    ? `connect-src 'self' ws://127.0.0.1:3000 ws://localhost:3000 ${sandboxOrigin}`
    : `connect-src 'self' ${sandboxOrigin}`,
  `frame-src 'self' ${sandboxOrigin}`,
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
].join("; ");

const nextConfig: NextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  output: "standalone",
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: [
          { key: "Content-Security-Policy", value: cspHeader },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
          { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
        ],
      },
    ];
  },
};

export default nextConfig;
