import { afterEach, describe, expect, it } from "vitest";
import { NextRequest } from "next/server";
import { POST as switchPersonaPost } from "@/app/api/auth/persona/route";
import { UIMessageSchema } from "@/shared/protocol";
import { ConsoleRuntime } from "@/server/runtime";
import type { SessionPrincipal } from "@/server/auth/session";

describe("Wave 0 Security: Persona Escalation Guard & Session Owner Isolation", () => {
  const origSwitch = process.env.MEOWCONSOLE_ENABLE_DEV_PERSONA_SWITCH;

  afterEach(() => {
    if (origSwitch === undefined) {
      delete process.env.MEOWCONSOLE_ENABLE_DEV_PERSONA_SWITCH;
    } else {
      process.env.MEOWCONSOLE_ENABLE_DEV_PERSONA_SWITCH = origSwitch;
    }
  });

  it("blocks POST /api/auth/persona by default (W0-04 fail-closed admin escalation guard)", async () => {
    delete process.env.MEOWCONSOLE_ENABLE_DEV_PERSONA_SWITCH;
    const req = new NextRequest("http://localhost:3000/api/auth/persona", {
      method: "POST",
      headers: { "content-type": "application/json", host: "localhost:3000" },
      body: JSON.stringify({ persona: "admin" }),
    });
    const res = await switchPersonaPost(req);
    expect(res.status).toBe(403);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("DEV_PERSONA_SWITCH_DISABLED");
  });

  it("blocks cross-origin persona switch even when dev flag is explicitly enabled", async () => {
    process.env.MEOWCONSOLE_ENABLE_DEV_PERSONA_SWITCH = "true";
    const crossOriginReq = new NextRequest("http://localhost:3000/api/auth/persona", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        host: "localhost:3000",
        origin: "https://evil.attacker.example",
      },
      body: JSON.stringify({ persona: "admin" }),
    });
    const crossRes = await switchPersonaPost(crossOriginReq);
    expect(crossRes.status).toBe(403);

    const sameOriginReq = new NextRequest("http://localhost:3000/api/auth/persona", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        host: "localhost:3000",
        origin: "http://localhost:3000",
      },
      body: JSON.stringify({ persona: "approver" }),
    });
    const okRes = await switchPersonaPost(sameOriginReq);
    expect(okRes.status).toBe(200);
  });

  it("enforces same-tenant ownerId isolation on sessions while permitting same-tenant admin (W0-05)", () => {
    const rt = new ConsoleRuntime(":memory:");
    const now = Date.now();
    const exp = now + 3_600_000;
    const alice: SessionPrincipal = {
      tenantId: "tenant-1",
      userId: "user-alice",
      displayName: "Alice",
      roles: ["engineer"],
      csrfToken: "csrf-a",
      issuedAt: now,
      expiresAt: exp,
    };
    const bob: SessionPrincipal = {
      tenantId: "tenant-1",
      userId: "user-bob",
      displayName: "Bob",
      roles: ["engineer"],
      csrfToken: "csrf-b",
      issuedAt: now,
      expiresAt: exp,
    };
    const sameTenantAdmin: SessionPrincipal = {
      tenantId: "tenant-1",
      userId: "user-admin",
      displayName: "Admin",
      roles: ["admin"],
      csrfToken: "csrf-adm",
      issuedAt: now,
      expiresAt: exp,
    };
    const otherTenantAdmin: SessionPrincipal = {
      tenantId: "tenant-2",
      userId: "user-evil-admin",
      displayName: "Other Admin",
      roles: ["admin"],
      csrfToken: "csrf-evil",
      issuedAt: now,
      expiresAt: exp,
    };

    const sess = rt.getOrCreateSession(alice, "sess_alice_private", "meowrag", "Alice Secret");
    rt.appendSessionMessage(
      alice,
      sess.sessionId,
      UIMessageSchema.parse({
        id: "m1",
        role: "user",
        parts: [{ type: "text", partId: "p1", phase: "final", text: "confidential" }],
        createdAt: new Date().toISOString(),
      }),
    );

    // Bob (same tenant, different owner) MUST NOT read, list, rename, fork, delete, or overwrite Alice's session
    expect(rt.listSessions(bob)).toHaveLength(0);
    expect(rt.getSessionMessages(bob, sess.sessionId)).toBeNull();
    expect(rt.renameOrTagSession(bob, sess.sessionId, { title: "hijacked" })).toBeNull();
    expect(rt.forkSession(bob, sess.sessionId)).toBeNull();
    expect(rt.softDeleteSession(bob, sess.sessionId)).toBe(false);

    // Passing Alice's sessionId from Bob MUST NOT clobber Alice's stored session
    const bobSess = rt.getOrCreateSession(bob, sess.sessionId, "meowrag", "Bob Attempt");
    expect(bobSess.sessionId).not.toBe(sess.sessionId);
    expect(rt.getSessionMessages(alice, sess.sessionId)).toHaveLength(1);

    // Same-tenant admin can inspect; cross-tenant admin CANNOT
    expect(rt.getSessionMessages(sameTenantAdmin, sess.sessionId)).toHaveLength(1);
    expect(rt.getSessionMessages(otherTenantAdmin, sess.sessionId)).toBeNull();
  });
});
