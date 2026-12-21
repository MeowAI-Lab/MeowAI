import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  CSRF_COOKIE_NAME,
  SESSION_COOKIE_NAME,
  createSignedSessionToken,
  resolvePrincipalFromRequest,
} from "@/server/auth/session";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function attachSessionCookies(res: NextResponse, token: string, csrfToken: string): NextResponse {
  res.cookies.set(SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    path: "/",
    maxAge: 8 * 60 * 60,
  });
  res.cookies.set(CSRF_COOKIE_NAME, csrfToken, {
    httpOnly: false,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    path: "/",
    maxAge: 8 * 60 * 60,
  });
  return res;
}

export async function GET(req: NextRequest): Promise<NextResponse> {
  const { principal, newlyIssuedCookie } = resolvePrincipalFromRequest(req);
  const res = NextResponse.json({
    principal: {
      tenantId: principal.tenantId,
      userId: principal.userId,
      displayName: principal.displayName,
      roles: principal.roles,
    },
    csrfToken: principal.csrfToken,
  });
  if (newlyIssuedCookie) {
    attachSessionCookies(res, newlyIssuedCookie, principal.csrfToken);
  }
  return res;
}

const SwitchSchema = z.object({
  persona: z.enum(["engineer", "approver", "admin"]),
});

function isDevPersonaSwitchEnabled(): boolean {
  return (
    process.env.NODE_ENV !== "production" &&
    process.env.MEOWCONSOLE_ENABLE_DEV_PERSONA_SWITCH === "true"
  );
}

function isSameOriginRequest(req: NextRequest): boolean {
  const origin = req.headers.get("origin");
  if (!origin) return true;
  const host = req.headers.get("host");
  if (!host) return false;
  try {
    return new URL(origin).host.toLowerCase() === host.toLowerCase();
  } catch {
    return false;
  }
}

export async function POST(req: NextRequest): Promise<NextResponse> {
  // W0-04: Fail-closed — NEVER allow unauthenticated persona/admin privilege escalation by default or in production!
  if (!isDevPersonaSwitchEnabled()) {
    return NextResponse.json(
      {
        error: "DEV_PERSONA_SWITCH_DISABLED",
        message:
          "Persona switching is disabled. Set MEOWCONSOLE_ENABLE_DEV_PERSONA_SWITCH=true in local dev only.",
      },
      { status: 403 },
    );
  }
  if (!isSameOriginRequest(req)) {
    return NextResponse.json({ error: "CSRF_ORIGIN_MISMATCH" }, { status: 403 });
  }
  const body = (await req.json().catch(() => null)) as unknown;
  const parsed = SwitchSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "INVALID_PERSONA" }, { status: 400 });
  }
  const { token, principal } = createSignedSessionToken(parsed.data.persona);
  const res = NextResponse.json({
    principal: {
      tenantId: principal.tenantId,
      userId: principal.userId,
      displayName: principal.displayName,
      roles: principal.roles,
    },
    csrfToken: principal.csrfToken,
  });
  return attachSessionCookies(res, token, principal.csrfToken);
}
