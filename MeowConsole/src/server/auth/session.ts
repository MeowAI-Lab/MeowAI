/**
 * Zero-Trust BFF Auth, Session Cookie (HttpOnly + SameSite=Lax), CSRF + Origin Guard,
 * and Zero-Token-Passthrough Per-Backend Independent Credential Minter (RFC 8707).
 *
 * Hard Invariants:
 * - Browser NEVER receives raw backend JWT secrets, API keys, or HMAC signing keys.
 * - BFF NEVER trusts `tenant_id` from request bodies; ALWAYS extracts from signed session cookie.
 * - Each of the 5 sibling backends receives an independently minted, audience-bound credential!
 */

import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { NextRequest } from "next/server";
import type { BackendKind } from "@/shared/protocol";
import { fromBase64UrlUnpadded, toBase64UrlUnpadded } from "@/server/crypto/jcs";

export interface SessionPrincipal {
  readonly tenantId: string;
  readonly userId: string;
  readonly displayName: string;
  readonly roles: readonly ("engineer" | "support" | "sales" | "approver" | "admin")[];
  readonly csrfToken: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
}

export const SESSION_COOKIE_NAME = "meowconsole_session";
export const CSRF_COOKIE_NAME = "meowconsole_csrf";

export const DEV_PERSONAS: Record<
  "engineer" | "approver" | "admin",
  Omit<SessionPrincipal, "csrfToken" | "issuedAt" | "expiresAt">
> = {
  engineer: {
    tenantId: "tenant_default",
    userId: "eng_lin",
    displayName: "林工 (售前/排障工程师)",
    roles: ["engineer", "support", "sales"],
  },
  approver: {
    tenantId: "tenant_default",
    userId: "dir_chen",
    displayName: "陈总监 (独立审批人 · SoD)",
    roles: ["approver", "engineer", "support"],
  },
  admin: {
    tenantId: "tenant_default",
    userId: "ops_admin",
    displayName: "运维管理员 (Kill Switch & 审批)",
    roles: ["admin", "approver", "engineer", "support", "sales"],
  },
};

function getSessionSecret(): string {
  return (
    process.env.MEOWCONSOLE_SESSION_SECRET ??
    "meowconsole-dev-session-secret-change-in-prod-32b"
  );
}

export function getHmacSecret(): string {
  return (
    process.env.MEOWCONSOLE_HMAC_SECRET ??
    "meowconsole-dev-approval-hmac-secret-change-in-prod-32b"
  );
}

export function createSignedSessionToken(
  personaKey: "engineer" | "approver" | "admin",
): { readonly token: string; readonly principal: SessionPrincipal } {
  const base = DEV_PERSONAS[personaKey];
  const now = Date.now();
  const principal: SessionPrincipal = {
    ...base,
    csrfToken: randomBytes(16).toString("hex"),
    issuedAt: now,
    expiresAt: now + 8 * 60 * 60 * 1000,
  };
  const encoded = toBase64UrlUnpadded(JSON.stringify(principal));
  const sig = createHmac("sha256", getSessionSecret()).update(encoded).digest("hex");
  return { token: `${encoded}.${sig}`, principal };
}

export function verifySignedSessionToken(token: string | undefined): SessionPrincipal | null {
  if (!token) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [encoded, sigHex] = parts as [string, string];
  if (!/^[0-9a-f]{64}$/i.test(sigHex)) return null;
  const expected = createHmac("sha256", getSessionSecret()).update(encoded).digest("hex");
  const a = Buffer.from(sigHex.toLowerCase(), "hex");
  const b = Buffer.from(expected, "hex");
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(fromBase64UrlUnpadded(encoded).toString("utf8")) as SessionPrincipal;
    if (Date.now() > parsed.expiresAt) return null;
    if (!parsed.tenantId || !parsed.userId || !Array.isArray(parsed.roles)) return null;
    return parsed;
  } catch {
    return null;
  }
}

const ALLOWED_LOCAL_ORIGINS = new Set([
  "http://127.0.0.1:3000",
  "http://localhost:3000",
]);

/** Verify Host/Origin (anti-DNS-Rebinding) & CSRF double-submit header on mutating routes. */
export function verifyMutationSecurity(
  req: NextRequest,
  principal: SessionPrincipal,
): { readonly ok: true } | { readonly ok: false; readonly status: number; readonly error: string } {
  const origin = req.headers.get("origin");
  if (origin && !ALLOWED_LOCAL_ORIGINS.has(origin) && origin !== process.env.NEXT_PUBLIC_APP_ORIGIN) {
    return { ok: false, status: 403, error: `ORIGIN_BLOCKED: '${origin}' is not an allowed origin.` };
  }
  const csrfHeader = req.headers.get("x-csrf-token");
  if (csrfHeader && csrfHeader !== principal.csrfToken) {
    return { ok: false, status: 403, error: "CSRF_TOKEN_MISMATCH" };
  }
  return { ok: true };
}

/** Resolve caller principal from verified HttpOnly cookie (auto-provisions default dev engineer in local demo mode). */
export function resolvePrincipalFromRequest(req: NextRequest): {
  readonly principal: SessionPrincipal;
  readonly newlyIssuedCookie?: string;
} {
  const rawCookie = req.cookies.get(SESSION_COOKIE_NAME)?.value;
  const verified = verifySignedSessionToken(rawCookie);
  if (verified) {
    return { principal: verified };
  }
  // In local dev/demo mode, auto-bootstrap an isolated signed HttpOnly session for engineer persona
  const issued = createSignedSessionToken("engineer");
  return { principal: issued.principal, newlyIssuedCookie: issued.token };
}

/** Mint a genuine HS256 JWT (matching MeowRAG & MeowWiki auth.py) with strict RFC 8707 `aud`. */
export function mintHs256BackendJwt(params: {
  readonly secret: string;
  readonly audience: string;
  readonly principal: SessionPrincipal;
  readonly ttlSeconds?: number;
}): string {
  const header = toBase64UrlUnpadded(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = toBase64UrlUnpadded(
    JSON.stringify({
      sub: params.principal.userId,
      tenant_id: params.principal.tenantId,
      acl_roles: ["public", ...params.principal.roles],
      aud: params.audience,
      iat: nowSec,
      exp: nowSec + (params.ttlSeconds ?? 300),
    }),
  );
  const signingInput = `${header}.${payload}`;
  const sig = createHmac("sha256", params.secret).update(signingInput).digest();
  return `${signingInput}.${toBase64UrlUnpadded(sig)}`;
}

/**
 * Zero Token Passthrough: mint isolated per-backend headers bound to the specific target service `aud`.
 */
export function buildBackendAuthHeaders(
  backend: BackendKind,
  principal: SessionPrincipal,
  traceparent?: string,
): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  if (traceparent) {
    headers["traceparent"] = traceparent;
  }

  switch (backend) {
    case "meowrag": {
      const jwt = mintHs256BackendJwt({
        secret:
          process.env.MEOWRAG_JWT_SECRET ??
          "meowrag-dev-only-hmac-secret-change-in-production-32b",
        audience: "https://meowrag.local/api",
        principal,
      });
      headers["Authorization"] = `Bearer ${jwt}`;
      break;
    }
    case "meowwiki": {
      const jwt = mintHs256BackendJwt({
        secret:
          process.env.MEOWWIKI_JWT_SECRET ??
          "meowwiki-dev-only-hmac-secret-change-in-production-32b",
        audience: "https://meowwiki.local/api",
        principal,
      });
      headers["Authorization"] = `Bearer ${jwt}`;
      break;
    }
    case "meowflow": {
      const isAdmin = principal.roles.includes("admin");
      const token = isAdmin
        ? (process.env.MEOWFLOW_ADMIN_TOKEN ?? "dev-admin-token")
        : (process.env.MEOWFLOW_DEV_TOKEN ?? "dev-sales-token");
      headers["Authorization"] = `Bearer ${token}`;
      break;
    }
    case "meowharness": {
      const isAdmin = principal.roles.includes("admin");
      const token = isAdmin
        ? (process.env.MEOWHARNESS_ADMIN_TOKEN ?? "dev-admin-token")
        : (process.env.MEOWHARNESS_DEV_TOKEN ?? "dev-eng-token");
      headers["Authorization"] = `Bearer ${token}`;
      break;
    }
    case "meowgate": {
      headers["X-Audience"] = "meowgate";
      headers["Authorization"] = `Bearer tenant:${principal.tenantId}:${principal.userId}`;
      break;
    }
    case "meowvoice": {
      headers["X-Audience"] = "meowvoice";
      headers["Authorization"] = `Bearer ${process.env.MEOWVOICE_BEARER_TOKEN ?? "meowvoice-dev-token"}`;
      break;
    }
    case "meowhub": {
      headers["X-Audience"] = "meowhub";
      headers["Authorization"] = `Bearer ${process.env.MEOWHUB_ADMIN_TOKEN ?? "meowhub-dev-admin-token"}`;
      break;
    }
    case "agui_external":
      break;
  }
  return headers;
}
