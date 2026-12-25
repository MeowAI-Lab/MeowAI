# MeowHarness Versioned Prompt Guidelines (`PROMPTS.md`)

## Static Prefix Rules (Drawers 1–4)
- Keep static system instructions, sorted tool schemas, RepoMap snapshot, and L1 `SKILL.md` index strictly immutable across turns.
- Never interpolate timestamps, random IDs, or dynamic todo counts into the static system prefix.
- Avoid the Skills Progressive-Disclosure Cache Paradox: for small bounded rulebooks (<= 50 rules, <= 12K tokens) under high RPM, keep rules static rather than churning tool/prompt definitions mid-session.

## Dynamic Tail Rules (Drawers 5–6)
- Append `@file` `<system-reminder>` lazy pointers, `<todo_recap>`, and `[TeamClock ...]` strictly at the latest user turn tail.
- Format all deterministic verifier rejections with `[VIOLATION] ... | [FIX] ... | [DOC] ...`.
