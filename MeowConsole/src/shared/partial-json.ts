/**
 * O(N) Lexical Partial-JSON Parser for Live UI Card Streaming (Ch02 §2.6 / Cline / DeepAgents).
 *
 * CRITICAL INVARIANTS:
 * - Used STRICTLY for read-only live UI previews; NEVER for executing L1/L2 tools!
 * - Implements Cline's `!hasUnterminatedString(raw)` guard before attempting repair on
 *   truncated payloads so `finish_reason === "length"` never silently corrupts edits.
 * - Fixes LaTeX backslash escapes (`\sqrt`, `\frac`, `\alpha`) before `JSON.parse`.
 */

export function hasUnterminatedJsonString(input: string): boolean {
  let inString = false;
  let escaped = false;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
    } else if (ch === '"') {
      inString = true;
    }
  }
  return inString;
}

/** Repair invalid LaTeX backslash escapes inside JSON strings (e.g., \sqrt, \alpha, \frac). */
export function repairLatexJsonBackslashes(input: string): string {
  // Replace single backslash NOT followed by valid JSON escape char (but double-escape \frac / \f when followed by letters like \frac)
  let out = input.replace(/(?<!\\)\\f(?=[a-zA-Z])/g, "\\\\f");
  out = out.replace(/(?<!\\)\\(?!["\\/bfnrtu])/g, "\\\\");
  return out;
}

export interface PartialJsonResult {
  readonly parsed: Record<string, unknown> | null;
  readonly complete: boolean;
  readonly unterminatedString: boolean;
}

/**
 * O(N) auto-closing partial JSON parser for streaming UI card rendering.
 * Never throws; returns `{ parsed: null, complete: false }` if not yet a JSON object.
 */
export function parsePartialJsonObject(raw: string): PartialJsonResult {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{")) {
    return { parsed: null, complete: false, unterminatedString: false };
  }

  const repaired = repairLatexJsonBackslashes(trimmed);
  try {
    const exact = JSON.parse(repaired) as unknown;
    if (exact && typeof exact === "object" && !Array.isArray(exact)) {
      return {
        parsed: exact as Record<string, unknown>,
        complete: true,
        unterminatedString: false,
      };
    }
  } catch {
    // Fall through to O(N) auto-closer for streaming display preview
  }

  const unterminated = hasUnterminatedJsonString(repaired);
  const stack: string[] = [];
  let inString = false;
  let escaped = false;
  let buf = "";

  for (let i = 0; i < repaired.length; i += 1) {
    const ch = repaired[i]!;
    buf += ch;
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
    } else if (ch === "{") {
      stack.push("}");
    } else if (ch === "[") {
      stack.push("]");
    } else if (ch === "}" || ch === "]") {
      if (stack.length > 0 && stack[stack.length - 1] === ch) {
        stack.pop();
      }
    }
  }

  if (inString) {
    if (escaped) buf = buf.slice(0, -1);
    buf += '"';
  }
  // Trim trailing dangling comma or colon before closing structures
  buf = buf.replace(/,\s*$/, "");
  if (/:\s*$/.test(buf)) {
    buf += "null";
  }
  // If we have an orphan object key like `{"foo"` without `:`, drop that incomplete trailing key
  buf = buf.replace(/,\s*"[^"]*"\s*$/, "");
  if (/^\{\s*"[^"]*"\s*$/.test(buf)) {
    return { parsed: {}, complete: false, unterminatedString: unterminated };
  }

  while (stack.length > 0) {
    buf += stack.pop()!;
  }

  try {
    const partial = JSON.parse(buf) as unknown;
    if (partial && typeof partial === "object" && !Array.isArray(partial)) {
      return {
        parsed: partial as Record<string, unknown>,
        complete: false,
        unterminatedString: unterminated,
      };
    }
  } catch {
    // Return null cleanly on unrecoverable partial frame
  }
  return { parsed: null, complete: false, unterminatedString: unterminated };
}

/**
 * Strict tool-argument parser for executable invocations:
 * Rejects truncated payloads (`hasUnterminatedString` or incomplete JSON) fail-closed!
 */
export function parseStrictExecutableToolArgs(
  raw: string,
  finishReason?: string,
): { ok: true; args: Record<string, unknown> } | { ok: false; errorCode: string } {
  if (finishReason === "length") {
    return { ok: false, errorCode: "TOOL_ARGS_TRUNCATED_BY_LENGTH" };
  }
  if (hasUnterminatedJsonString(raw)) {
    return { ok: false, errorCode: "TOOL_ARGS_UNTERMINATED_STRING" };
  }
  try {
    const parsed = JSON.parse(repairLatexJsonBackslashes(raw)) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, errorCode: "TOOL_ARGS_NOT_OBJECT" };
    }
    return { ok: true, args: parsed as Record<string, unknown> };
  } catch {
    return { ok: false, errorCode: "TOOL_ARGS_INVALID_JSON" };
  }
}
