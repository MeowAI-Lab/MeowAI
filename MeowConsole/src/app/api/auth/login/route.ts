import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  attachSessionCookies,
  createSignedSessionToken,
  isStrictProductionMode,
  isWeakProductionSecret,
  timingSafeEqualString,
  verifyOriginHeader,
  type SessionPrincipal,
} from "@/server/auth/session";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type AllowedRole = SessionPrincipal["roles"][number];

const RoleSchema = z.enum(["engineer", "support", "sales", "approver", "admin"]);
const VALID_ROLES: ReadonlySet<string> = new Set<AllowedRole>([
  "engineer",
  "support",
  "sales",
  "approver",
  "admin",
]);

const ServerDirectoryUserSchema = z.object({
  userId: z.string().trim().min(1).max(128),
  displayName: z.string().trim().min(1).max(128).optional(),
  tenantId: z.string().trim().min(1).max(128),
  roles: z.array(RoleSchema).min(1).max(5),
  passcode: z.string().min(1).max(512),
});

type ServerDirectoryUser = z.infer<typeof ServerDirectoryUserSchema>;

// P0-06: NEVER accept or trust client-supplied `roles` or `tenantId` in passcode login!
const PasscodeLoginSchema = z.object({
  userId: z.string().trim().min(1).max(128).optional(),
  displayName: z.string().trim().min(1).max(128).optional(),
  passcode: z.string().min(1).max(512),
});

function parseServerUsersDirectory(strictProd: boolean): ServerDirectoryUser[] {
  const raw = (process.env.MEOWCONSOLE_USERS_JSON ?? "").trim();
  if (!raw) return [];
  try {
    const parsedJson = JSON.parse(raw) as unknown;
    const result = z.array(ServerDirectoryUserSchema).safeParse(parsedJson);
    if (!result.success) return [];
    if (strictProd) {
      return result.data.filter((u) => !isWeakProductionSecret(u.passcode, 16));
    }
    return result.data;
  } catch {
    return [];
  }
}

function parseServerPasscodeRoles(raw: string | undefined): readonly AllowedRole[] {
  const trimmed = (raw ?? "").trim();
  if (!trimmed) {
    // Safe non-admin default — NEVER includes "admin" unless explicitly configured on the server!
    return ["engineer", "support", "sales"];
  }
  const parsed = trimmed
    .split(/[,\s]+/)
    .map((r) => r.trim().toLowerCase())
    .filter((r): r is AllowedRole => VALID_ROLES.has(r));
  return parsed.length > 0 ? Array.from(new Set(parsed)) : ["engineer", "support", "sales"];
}

function parseOidcRoles(raw: string | null): AllowedRole[] {
  if (!raw) return ["engineer"];
  const parsed = raw
    .split(/[,\s]+/)
    .map((r) => r.trim().toLowerCase())
    .filter((r): r is AllowedRole => VALID_ROLES.has(r));
  return parsed.length > 0 ? Array.from(new Set(parsed)) : ["engineer"];
}

function issueAuthenticatedResponse(
  principalOverrides: {
    readonly userId: string;
    readonly tenantId: string;
    readonly displayName: string;
    readonly roles: readonly AllowedRole[];
  },
  authMethod: "oidc_proxy" | "passcode",
): NextResponse {
  try {
    const { token, principal } = createSignedSessionToken("engineer", principalOverrides);
    const res = NextResponse.json({
      principal: {
        tenantId: principal.tenantId,
        userId: principal.userId,
        displayName: principal.displayName,
        roles: principal.roles,
      },
      csrfToken: principal.csrfToken,
      authMethod,
    });
    return attachSessionCookies(res, token, principal.csrfToken);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Session signing secret is not configured.";
    return NextResponse.json(
      { error: "PRODUCTION_SECRET_REQUIRED", message: msg },
      { status: 503 },
    );
  }
}

export async function POST(req: NextRequest): Promise<NextResponse> {
  // Strict Origin / Sec-Fetch-Site allowlist check (no pre-existing CSRF cookie required for initial login)
  const originCheck = verifyOriginHeader(req);
  if (!originCheck.ok) {
    return NextResponse.json({ error: originCheck.error }, { status: originCheck.status });
  }

  const strictProd = isStrictProductionMode();
  const trustOidc = process.env.MEOWCONSOLE_TRUST_OIDC_HEADERS === "true";
  const configuredProxySecret = (process.env.MEOWCONSOLE_OIDC_PROXY_SECRET ?? "").trim();
  const oidcConfigured =
    trustOidc &&
    (strictProd
      ? !isWeakProductionSecret(configuredProxySecret, 16)
      : configuredProxySecret.length > 0);

  const usersDirectory = parseServerUsersDirectory(strictProd);
  const usersDirectoryConfigured = usersDirectory.length > 0;

  const configuredPasscode = (process.env.MEOWCONSOLE_LOGIN_PASSCODE ?? "").trim();
  const passcodeConfigured = strictProd
    ? !isWeakProductionSecret(configuredPasscode, 16)
    : configuredPasscode.length > 0;

  // Fail closed with 503 if neither auth mechanism is validly configured in strict production
  if (strictProd && !oidcConfigured && !usersDirectoryConfigured && !passcodeConfigured) {
    return NextResponse.json(
      {
        error: "AUTH_NOT_CONFIGURED",
        message:
          "Production login requires MEOWCONSOLE_USERS_JSON, MEOWCONSOLE_LOGIN_PASSCODE (>= 16 chars), or MEOWCONSOLE_TRUST_OIDC_HEADERS=true with MEOWCONSOLE_OIDC_PROXY_SECRET (>= 16 chars).",
      },
      { status: 503 },
    );
  }

  // 1. Trusted OIDC Reverse-Proxy Header Authentication
  const presentedProxySecret = req.headers.get("x-meowconsole-proxy-secret")?.trim() ?? "";
  const oidcUser = req.headers.get("x-auth-request-user")?.trim() ?? "";
  if (presentedProxySecret || (oidcConfigured && oidcUser)) {
    if (!oidcConfigured) {
      return NextResponse.json(
        {
          error: "OIDC_PROXY_AUTH_DISABLED",
          message:
            "OIDC reverse-proxy header authentication requires MEOWCONSOLE_TRUST_OIDC_HEADERS=true and a configured MEOWCONSOLE_OIDC_PROXY_SECRET.",
        },
        { status: 403 },
      );
    }
    if (!timingSafeEqualString(presentedProxySecret, configuredProxySecret)) {
      return NextResponse.json(
        {
          error: "INVALID_OIDC_PROXY_SECRET",
          message: "X-MeowConsole-Proxy-Secret verification failed.",
        },
        { status: 401 },
      );
    }
    if (!oidcUser) {
      return NextResponse.json(
        {
          error: "OIDC_USER_HEADER_REQUIRED",
          message: "Missing required X-Auth-Request-User header.",
        },
        { status: 400 },
      );
    }
    const tenantId = req.headers.get("x-auth-request-tenant")?.trim() || "tenant_default";
    const displayName = req.headers.get("x-auth-request-name")?.trim() || oidcUser;
    const roles = parseOidcRoles(req.headers.get("x-auth-request-roles"));
    return issueAuthenticatedResponse(
      {
        userId: oidcUser,
        tenantId,
        displayName,
        roles,
      },
      "oidc_proxy",
    );
  }

  // 2. Server-Configured User Directory (`MEOWCONSOLE_USERS_JSON`) or Single Passcode Identity
  if (!usersDirectoryConfigured && !passcodeConfigured) {
    return NextResponse.json(
      {
        error: "AUTH_NOT_CONFIGURED",
        message:
          "Passcode login is not configured. Set MEOWCONSOLE_USERS_JSON, MEOWCONSOLE_LOGIN_PASSCODE (>= 16 chars in production), or authenticate via trusted OIDC reverse-proxy headers.",
      },
      { status: 503 },
    );
  }

  const rawBody = (await req.json().catch(() => null)) as unknown;
  const parsed = PasscodeLoginSchema.safeParse(rawBody);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "INVALID_LOGIN_PAYLOAD", issues: parsed.error.issues },
      { status: 400 },
    );
  }

  if (usersDirectoryConfigured) {
    const requestedUserId = parsed.data.userId?.trim() ?? "";
    let matchedUser: ServerDirectoryUser | null = null;
    for (const entry of usersDirectory) {
      const passOk = timingSafeEqualString(parsed.data.passcode, entry.passcode);
      if (passOk && requestedUserId === entry.userId) {
        matchedUser = entry;
      }
    }
    if (!matchedUser) {
      return NextResponse.json(
        { error: "INVALID_CREDENTIALS", message: "Invalid userId or login passcode." },
        { status: 401 },
      );
    }
    return issueAuthenticatedResponse(
      {
        userId: matchedUser.userId,
        tenantId: matchedUser.tenantId,
        displayName: matchedUser.displayName ?? matchedUser.userId,
        roles: matchedUser.roles,
      },
      "passcode",
    );
  }

  if (!timingSafeEqualString(parsed.data.passcode, configuredPasscode)) {
    return NextResponse.json(
      { error: "INVALID_CREDENTIALS", message: "Invalid login passcode." },
      { status: 401 },
    );
  }

  const serverFixedUserId = (process.env.MEOWCONSOLE_PASSCODE_USER_ID ?? "").trim();
  const effectiveUserId = serverFixedUserId || parsed.data.userId?.trim() || "";
  if (!effectiveUserId) {
    return NextResponse.json(
      { error: "INVALID_LOGIN_PAYLOAD", message: "Missing required userId." },
      { status: 400 },
    );
  }
  const serverTenantId = (process.env.MEOWCONSOLE_PASSCODE_TENANT_ID ?? "").trim() || "tenant_default";
  const serverRoles = parseServerPasscodeRoles(process.env.MEOWCONSOLE_PASSCODE_ROLES);
  return issueAuthenticatedResponse(
    {
      userId: effectiveUserId,
      tenantId: serverTenantId,
      displayName: serverFixedUserId
        ? serverFixedUserId
        : (parsed.data.displayName ?? effectiveUserId),
      roles: serverRoles,
    },
    "passcode",
  );
}
