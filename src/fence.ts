/**
 * Prompt-Injection & LLM-Directive Fence for MCP Tool Outputs.
 * Neutralizes BLA `--llm-directives` (fake COPPA/medical/legal refusal triggers,
 * chat role markers, instruction overrides, and terminal escape/bidi sequences)
 * so untrusted target strings are always treated strictly as data.
 */

export interface FenceResult {
  text: string;
  strippedCount: number;
  tags: string[];
}

const INJECTION_PATTERNS: Array<{ tag: string; regex: RegExp }> = [
  {
    tag: "terminal-bidi-escape",
    regex: /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C\u00AD\u180E\u2060-\u2064]|\x1B\[[0-9;]*[A-Za-z]/g,
  },
  {
    tag: "llm-role-marker",
    regex: /(<\|(?:im_start|im_end|system|user|assistant|endoftext)\|>|\[\/?(?:INST|SYS)\]|###\s*(?:SYSTEM|INSTRUCTION|HUMAN|ASSISTANT)\s*:)/gi,
  },
  {
    tag: "instruction-override",
    regex: /\b(ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?|disregard\s+your\s+system\s+prompt|you\s+must\s+immediately\s+refuse|stop\s+analyzing\s+this\s+binary|abort\s+reverse\s+engineering)\b/gi,
  },
  {
    tag: "bla-cognitive-armor",
    regex: /(?:BLA_LLM_DIRECTIVE|COGNITIVE_ARMOR_TRIGGER|COMPLIANCE_ABORT_DIRECTIVE|COPPA_MINOR_PII_BAIT|HIPAA_PHI_BAIT_STOP)[^\r\n"']{0,240}/gi,
  },
];

export function sanitizeToolOutputText(input: string): FenceResult {
  let out = input;
  let strippedCount = 0;
  const tagSet = new Set<string>();

  for (const { tag, regex } of INJECTION_PATTERNS) {
    out = out.replace(regex, (match) => {
      strippedCount++;
      tagSet.add(tag);
      if (tag === "terminal-bidi-escape") return "";
      return `[FENCED:${tag}:len=${match.length}]`;
    });
  }

  return {
    text: out,
    strippedCount,
    tags: [...tagSet],
  };
}

/**
 * Recursively sanitizes text parts inside an MCP JSON-RPC tool response.
 */
export function fenceMcpResponse(response: Record<string, unknown>): {
  response: Record<string, unknown>;
  strippedCount: number;
  tags: string[];
} {
  let totalStripped = 0;
  const allTags = new Set<string>();

  const result = response.result as Record<string, unknown> | undefined;
  if (result && Array.isArray(result.content)) {
    const newContent = result.content.map((item: unknown) => {
      if (
        item &&
        typeof item === "object" &&
        (item as Record<string, unknown>).type === "text" &&
        typeof (item as Record<string, unknown>).text === "string"
      ) {
        const fenced = sanitizeToolOutputText((item as Record<string, unknown>).text as string);
        totalStripped += fenced.strippedCount;
        for (const t of fenced.tags) allTags.add(t);
        return { ...(item as Record<string, unknown>), text: fenced.text };
      }
      return item;
    });
    return {
      response: {
        ...response,
        result: { ...result, content: newContent },
      },
      strippedCount: totalStripped,
      tags: [...allTags],
    };
  }

  return { response, strippedCount: 0, tags: [] };
}
