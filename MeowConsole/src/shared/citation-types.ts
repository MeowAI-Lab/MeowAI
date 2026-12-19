/**
 * Citation, Verbatim Grounding, PDF/Markdown Deep-Jump, PreBoostScore & Conflict Adjudication Types.
 */

import { z } from "zod";

export const NormalizedBBoxSchema = z.object({
  /** 0-1000 normalized coordinates (PageIndex / WeKnora sourceloc convention) */
  x1: z.number().min(0).max(1000),
  y1: z.number().min(0).max(1000),
  x2: z.number().min(0).max(1000),
  y2: z.number().min(0).max(1000),
});
export type NormalizedBBox = z.infer<typeof NormalizedBBoxSchema>;

export const CitationRecordSchema = z.object({
  /** Session-scoped opaque handle e.g. `chunk://1` (WeKnora handle boundary) */
  handle: z.string(),
  docId: z.string(),
  chunkId: z.string(),
  title: z.string(),
  sectionPath: z.string().optional(),
  verbatimQuote: z.string(),
  sourceContent: z.string().optional(),
  sourceUrl: z.string().optional(),
  pageNo: z.number().int().positive().optional(),
  lineRange: z.string().optional(),
  charStart: z.number().int().nonnegative().optional(),
  charEnd: z.number().int().nonnegative().optional(),
  bbox: NormalizedBBoxSchema.optional(),
  /** True only when model visually inspected the PDF page image (PageIndex _SeenPages guard) */
  bboxVisuallyVerified: z.boolean().default(false),
  /** WeKnora PreBoostScore invariant: refusal gates MUST check preBoostScore, never boosted composite! */
  preBoostScore: z.number().min(0).max(1).optional(),
  compositeScore: z.number().min(0).max(1).optional(),
  /** Deterministic verbatim quote containment verification (Ragas QuotedSpansAlignment / Ch11) */
  verbatimVerified: z.boolean().default(true),
  staleWarning: z.boolean().default(false),
  sourceType: z.enum(["rag_chunk", "wiki_page", "raw_source", "pdf_page", "code_line"]).default("rag_chunk"),
});
export type CitationRecord = z.infer<typeof CitationRecordSchema>;

export const ConflictRecordSchema = z.object({
  conflictId: z.string(),
  entity: z.string(),
  claimA: z.object({
    text: z.string(),
    sourceHandle: z.string(),
    effectiveDate: z.string(),
  }),
  claimB: z.object({
    text: z.string(),
    sourceHandle: z.string(),
    effectiveDate: z.string(),
  }),
  status: z.enum(["contested", "resolved_a", "resolved_b", "marked_obsolete"]).default("contested"),
  resolvedBy: z.string().optional(),
  resolutionNote: z.string().optional(),
});
export type ConflictRecord = z.infer<typeof ConflictRecordSchema>;

export const MemoryItemSchema = z.object({
  memoryId: z.string(),
  scope: z.enum(["session", "user", "app"]),
  key: z.string(),
  content: z.string(),
  sourceSessionId: z.string(),
  humanLocked: z.boolean().default(false),
  updatedAt: z.string(),
});
export type MemoryItem = z.infer<typeof MemoryItemSchema>;
