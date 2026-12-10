import type { LimitInfo } from "./types.ts";

/**
 * Inspects REA 6.x and 7.x tool responses (JSON, TOON, or plain text error messages)
 * to determine Key 1: whether REA hit a resource limit, truncation, or trap-induced abort.
 */
export function detectReaLimit(rawOutput: string): LimitInfo {
  if (!rawOutput || !rawOutput.trim()) {
    return { hit: false, kind: "none", reason: "" };
  }

  const text = rawOutput.trim();

  // 1. Check explicit REA capacity / transport / format-specific refusal patterns
  if (/REA_ASAR_MAX_HEADER_BYTES|asar\s+header[^.\n]{0,60}(?:exceed|limit|too large)/i.test(text)) {
    return {
      hit: true,
      kind: "asar-header",
      reason: "REA ASAR header size limit exceeded",
      suggestedSetting: "REA_ASAR_MAX_HEADER_BYTES",
    };
  }

  if (/MODEL_JSON_NESTING|MODEL_METADATA_NESTING|nesting.*(exceed|limit|depth\s*>\s*32)/i.test(text)) {
    return {
      hit: true,
      kind: "model-nesting",
      reason: "REA GGUF/Safetensors metadata nesting limit (>32) exceeded",
    };
  }

  if (/internalSubset|doctype.*subset|plist.*(abort|rejected|budget)/i.test(text)) {
    return {
      hit: true,
      kind: "plist-doctype",
      reason: "REA XML plist DOCTYPE internalSubset abort",
    };
  }

  if (/WASM_INTERFACE_REPRESENTATION_BYTES|wasm.*(budget|exhaust|limit)/i.test(text)) {
    return {
      hit: true,
      kind: "wasm-budget",
      reason: "REA WASM interface representation budget exceeded",
    };
  }

  if (/enclave_unseal_payload|no such function.*enclave|sqlite.*(virtual|trap|generated)/i.test(text)) {
    return {
      hit: true,
      kind: "sqlite-trap",
      reason: "REA SQLite virtual generated column trap triggered",
    };
  }

  if (/resource_constraint|capacity_limit|transport.*limit|exceeded.*budget/i.test(text)) {
    return {
      hit: true,
      kind: "transport-or-capacity",
      reason: "REA resource_constraint or capacity limit hit",
    };
  }

  // 2. Check semantic precision limit markers (JSON or TOON format in REA 6.10.1 & 7.x)
  const semanticMarkers = [
    "primitive-candidates",
    "primitive_candidates",
    "primitive-bytes",
    "primitive_bytes",
    "expression-depth",
    "expression_depth",
    "getter-expansions",
    "getter_expansions",
    "alias-selections",
    "alias_selections",
    "SEMANTIC_PRIMITIVE_CANDIDATE_LIMIT",
    "SEMANTIC_EXPRESSION_DEPTH_LIMIT",
    "SEMANTIC_GETTER_EXPANSION_LIMIT",
    "SEMANTIC_ALIAS_SELECTION_LIMIT",
  ];
  const hitSemantic = semanticMarkers.filter((m) => text.includes(m));
  if (hitSemantic.length > 0) {
    return {
      hit: true,
      kind: "semantic-budget",
      reason: `REA JS semantic precision limit hit: ${hitSemantic.slice(0, 4).join(", ")}`,
      suggestedSetting: "semantic_precision",
    };
  }

  // 3. Try structured JSON inspection (REA 6.x & 7.x MCP content payloads)
  try {
    const parsed = JSON.parse(text);
    const jsonLimit = inspectParsedRecord(parsed);
    if (jsonLimit.hit) return jsonLimit;
  } catch {
    // Not pure JSON — could be TOON or mixed text
  }

  // 4. TOON / text status markers (REA 7.x compact summary & 6.x text)
  if (
    /\bexamination_status\s*[:=]\s*["']?(limited|not-examined|partial)["']?/i.test(text) ||
    /\bstatus\s*[:=]\s*["']?(limited|not-examined)["']?/i.test(text) ||
    /"truncated"\s*:\s*true/i.test(text) ||
    /\bcode\s*[:=]\s*["']?partial["']?/i.test(text)
  ) {
    return {
      hit: true,
      kind: "partial-or-truncated",
      reason: "REA reported limited/not-examined/truncated examination status",
    };
  }

  // 5. Obligation flood / massive decoy indicators in REA output
  const obligationMatches = text.match(/\$00_AAA_enclave_|SIGSEGV_ENCLAVE_EPC_PAGE_FAULT/g);
  if (obligationMatches && obligationMatches.length >= 2) {
    return {
      hit: true,
      kind: "semantic-budget",
      reason: `Detected ${obligationMatches.length} BLA deception/obligation-flood markers in REA output`,
    };
  }

  return { hit: false, kind: "none", reason: "" };
}

function inspectParsedRecord(obj: unknown, depth = 0): LimitInfo {
  if (!obj || typeof obj !== "object" || depth > 8) {
    return { hit: false, kind: "none", reason: "" };
  }

  const rec = obj as Record<string, unknown>;

  const status = String(
    rec.examination_status ?? rec.examinationStatus ?? rec.status ?? ""
  ).toLowerCase();
  if (status === "limited" || status === "not-examined") {
    return {
      hit: true,
      kind: "partial-or-truncated",
      reason: `REA examination status is "${status}"`,
    };
  }

  if (rec.code === "partial" || rec.truncated === true) {
    return {
      hit: true,
      kind: "partial-or-truncated",
      reason: "REA returned partial/truncated result",
    };
  }

  if (Array.isArray(rec.limits) && rec.limits.length > 0) {
    return {
      hit: true,
      kind: "semantic-budget",
      reason: `REA reported ${rec.limits.length} analysis limit(s)`,
    };
  }

  for (const key of ["result", "normalized_result", "application", "details", "error"]) {
    if (rec[key] && typeof rec[key] === "object") {
      const nested = inspectParsedRecord(rec[key], depth + 1);
      if (nested.hit) return nested;
    }
  }

  return { hit: false, kind: "none", reason: "" };
}
