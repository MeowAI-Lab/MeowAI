/**
 * Declarative A2UI Surface Tree Validator (Ch18 §18.3 + CrewAI A2UI v0.9).
 *
 * Enforces:
 * - Mandatory `id === "root"` entry node
 * - Duplicate node ID rejection
 * - Zod Catalog allowlist check (unknown types gracefully degrade to `fallback_readonly_card`)
 * - DFS cycle detection & dangling child ID rejection
 * - Strict URL protocol allowlist on link/action targets (`https://` or relative `/`)
 */

import { z } from "zod";
import { isSafeUrl } from "./security-guards";

export const ALLOWED_A2UI_TYPES = new Set([
  "stack",
  "card",
  "metric",
  "badge",
  "table",
  "callout",
  "action_link",
  "fallback_readonly_card",
]);

export const A2UINodeSchema = z.object({
  id: z.string().min(1).max(64),
  type: z.string().min(1).max(64),
  title: z.string().max(200).optional(),
  props: z.record(z.string(), z.unknown()).default({}),
  children: z.array(z.string()).default([]),
});
export type A2UINode = z.infer<typeof A2UINodeSchema>;

export const A2UISurfaceSchema = z.object({
  surfaceId: z.string().min(1).max(64),
  nodes: z.array(A2UINodeSchema).min(1).max(100),
});
export type A2UISurface = z.infer<typeof A2UISurfaceSchema>;

export interface A2UIValidationResult {
  readonly ok: boolean;
  readonly surface: A2UISurface;
  readonly warnings: string[];
  readonly errors: string[];
}

export function validateAndSanitizeA2UISurface(raw: unknown): A2UIValidationResult {
  const parsed = A2UISurfaceSchema.safeParse(raw);
  if (!parsed.success) {
    return {
      ok: false,
      surface: {
        surfaceId: "fallback",
        nodes: [
          {
            id: "root",
            type: "fallback_readonly_card",
            title: "Declarative UI Fallback",
            props: { reason: "Schema validation failed", preview: JSON.stringify(raw).slice(0, 300) },
            children: [],
          },
        ],
      },
      warnings: [],
      errors: parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`),
    };
  }

  const errors: string[] = [];
  const warnings: string[] = [];
  const byId = new Map<string, A2UINode>();

  for (const node of parsed.data.nodes) {
    if (byId.has(node.id)) {
      errors.push(`Duplicate A2UI node id: '${node.id}'`);
      continue;
    }
    let normalizedNode = node;
    if (!ALLOWED_A2UI_TYPES.has(node.type)) {
      warnings.push(`Unknown A2UI component '${node.type}' degraded to fallback_readonly_card`);
      normalizedNode = {
        ...node,
        type: "fallback_readonly_card",
        props: {
          originalType: node.type,
          summary: JSON.stringify(node.props).slice(0, 240),
        },
      };
    }
    if (normalizedNode.type === "action_link") {
      const href = String(normalizedNode.props.href ?? "");
      if (!isSafeUrl(href)) {
        errors.push(`Blocked unsafe URL protocol in node '${node.id}': ${href.slice(0, 40)}`);
      }
    }
    byId.set(normalizedNode.id, normalizedNode);
  }

  if (!byId.has("root")) {
    errors.push("A2UI surface missing mandatory 'root' node");
  }

  // Validate dangling child IDs & DFS cycle detection
  const visiting = new Set<string>();
  const visited = new Set<string>();

  const dfs = (id: string): void => {
    if (visiting.has(id)) {
      errors.push(`Cycle detected at A2UI node '${id}'`);
      return;
    }
    if (visited.has(id)) return;
    visiting.add(id);
    const node = byId.get(id);
    if (node) {
      for (const childId of node.children) {
        if (!byId.has(childId)) {
          errors.push(`Dangling child ID '${childId}' referenced by '${id}'`);
        } else {
          dfs(childId);
        }
      }
    }
    visiting.delete(id);
    visited.add(id);
  };

  if (byId.has("root")) {
    dfs("root");
  }

  if (errors.length > 0) {
    return {
      ok: false,
      surface: {
        surfaceId: parsed.data.surfaceId,
        nodes: [
          {
            id: "root",
            type: "fallback_readonly_card",
            title: "受限声明式卡片（安全降级）",
            props: { errors },
            children: [],
          },
        ],
      },
      warnings,
      errors,
    };
  }

  return {
    ok: true,
    surface: {
      surfaceId: parsed.data.surfaceId,
      nodes: Array.from(byId.values()),
    },
    warnings,
    errors: [],
  };
}
