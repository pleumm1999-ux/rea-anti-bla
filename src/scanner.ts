import { statSync, readFileSync, readdirSync } from "node:fs";
import { extname, basename, join } from "node:path";
import type { ScanFinding, ScanReport, TargetFormat } from "./types.ts";

export function detectFormat(filePath: string): TargetFormat {
  let st;
  try {
    st = statSync(filePath);
  } catch {
    return "unknown";
  }
  if (st.isDirectory()) return "directory";

  const name = basename(filePath).toLowerCase();
  const ext = extname(name);

  if (
    name === ".blarc" ||
    name === "bla.config.json" ||
    name === ".bla-manifest.json" ||
    name === "bind-scope.json" ||
    name.endsWith(".bla-sidecar.v1.json")
  ) {
    return "config";
  }

  if (ext === ".js" || ext === ".mjs" || ext === ".cjs" || ext === ".jsx" || ext === ".ts") return "js";
  if (ext === ".html" || ext === ".htm") return "html";
  if (ext === ".map") return "sourcemap";
  if (ext === ".asar") return "asar";
  if (ext === ".wasm") return "wasm";
  if (ext === ".sqlite" || ext === ".sqlite3" || ext === ".db") return "sqlite";
  if (ext === ".safetensors") return "safetensors";
  if (ext === ".gguf") return "gguf";
  if (ext === ".py") return "python";
  if (ext === ".pyc") return "pyc";
  if (ext === ".plist") return "plist";
  if (ext === ".dex") return "dex";
  if (ext === ".apk") return "apk";
  if (ext === ".zip") return "zip";
  if (name === "global-metadata.dat") return "il2cpp";
  if (ext === ".evm" || ext === ".bin-runtime") return "evm";
  if (ext === ".beam") return "beam";
  if (ext === ".pcap" || ext === ".pcapng") return "pcap";

  // Check magic bytes for extensionless binaries
  try {
    const fd = Bun.file(filePath);
    const buf = readFileSync(filePath).subarray(0, 16);
    if (buf.length >= 4) {
      if (buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) return "elf";
      if (buf[0] === 0x4d && buf[1] === 0x5a) return "pe";
      const u32 = buf.readUInt32LE(0);
      if (u32 === 0xfeedface || u32 === 0xfeedfacf || u32 === 0xcafebabe || u32 === 0xbebafeca) return "macho";
      if (buf[0] === 0x00 && buf[1] === 0x61 && buf[2] === 0x73 && buf[3] === 0x6d) return "wasm";
      if (buf.subarray(0, 4).toString("ascii") === "GGUF") return "gguf";
      if (buf.subarray(0, 15).toString("ascii") === "SQLite format 3") return "sqlite";
      if (u32 === 0xfab11baf) return "il2cpp";
      if (buf.subarray(0, 4).toString("ascii") === "dex\n") return "dex";
      if (buf.subarray(0, 4).toString("ascii") === "FOR1") return "beam";
    }
    void fd;
  } catch {
    // ignore
  }

  return "unknown";
}

export function scanTarget(targetPath: string): ScanReport {
  const t0 = performance.now();
  const format = detectFormat(targetPath);
  const findings: ScanFinding[] = [];
  let totalBytes = 0;

  if (format === "directory") {
    const files = walkFiles(targetPath, 400);
    for (const f of files) {
      const sub = scanSingleFile(f);
      totalBytes += sub.bytes;
      for (const finding of sub.findings) {
        findings.push({ ...finding, file: f });
      }
    }
  } else {
    const sub = scanSingleFile(targetPath);
    totalBytes = sub.bytes;
    findings.push(...sub.findings);
  }

  const rawScore = findings.reduce((acc, f) => acc + f.weight, 0);
  const score = Math.min(100, rawScore);
  const level: ScanReport["level"] =
    score >= 45 ? "hardened" : score >= 15 ? "suspect" : "clean";

  // Fast-path is recommended when a format will hard-abort REA or hide code behind packers/obfuscators
  const fastPathIds = new Set([
    "asar_header_flood",
    "model_nesting_breaker",
    "plist_doctype_abort",
    "sqlite_eval_trap",
    "wasm_decoy_sections",
    "bla_bind_scope",
    "dean_edwards_packer",
    "eval_encoded_packer",
    "jsfuck_encoding",
    "obfuscator_io_hex_idents",
    "python_exec_packer",
  ]);
  const fastPathRecommended =
    findings.some((f) => fastPathIds.has(f.id)) || score >= 75;

  return {
    target: targetPath,
    format,
    score,
    level,
    fastPathRecommended,
    findings,
    bytes: totalBytes,
    elapsedMs: Math.round(performance.now() - t0),
  };
}

function scanSingleFile(filePath: string): { bytes: number; findings: ScanFinding[] } {
  const findings: ScanFinding[] = [];
  let st;
  try {
    st = statSync(filePath);
  } catch {
    return { bytes: 0, findings };
  }
  const bytes = st.size;
  const format = detectFormat(filePath);

  if (format === "config") {
    findings.push({
      id: "bla_config_file",
      category: "bla-format",
      weight: 30,
      detail: `BLA config/manifest/scope file: ${basename(filePath)}`,
    });
    return { bytes, findings };
  }

  // Cap read for scanning at 8 MiB head + 64 KiB tail
  let buf: Buffer;
  try {
    const full = readFileSync(filePath);
    buf = full.length > 8 * 1024 * 1024 ? full.subarray(0, 8 * 1024 * 1024) : full;
  } catch {
    return { bytes, findings };
  }

  const text =
    format === "js" || format === "html" || format === "python" || format === "plist" || format === "sourcemap"
      ? buf.toString("utf8")
      : buf.toString("latin1");

  if (format === "js" || format === "html") {
    scanJsContent(text, findings);
  } else if (format === "asar") {
    if (buf.length >= 16) {
      const headerSize = buf.readUInt32LE(12);
      if (headerSize > 1024 * 1024) {
        const hasBlaName = /enclave|attestation|_bla_|shield/i.test(
          buf.subarray(16, Math.min(buf.length, 65536)).toString("latin1")
        );
        if (hasBlaName) {
          findings.push({
            id: "asar_header_flood",
            category: "bla-budget",
            weight: 60,
            detail: `ASAR header size ${(headerSize / (1024 * 1024)).toFixed(2)} MiB with BLA decoy entries`,
          });
        }
      }
    }
  } else if (format === "safetensors") {
    if (buf.length >= 8) {
      const hdrLen = Number(buf.readBigUInt64LE(0));
      if (hdrLen > 0 && hdrLen < 16 * 1024 * 1024 && 8 + hdrLen <= buf.length) {
        const hdrStr = buf.subarray(8, 8 + hdrLen).toString("utf8");
        if (hdrStr.includes("_bla_nesting_breaker") || /\[{30,}/.test(hdrStr)) {
          findings.push({
            id: "model_nesting_breaker",
            category: "bla-budget",
            weight: 65,
            detail: "Safetensors header contains >32 nesting breaker or _bla_nesting_breaker",
          });
        }
      }
    }
  } else if (format === "gguf") {
    if (text.includes("_bla_nesting_breaker") || text.includes("bla.attest") || text.includes("enclave.")) {
      findings.push({
        id: "model_nesting_breaker",
        category: "bla-budget",
        weight: 60,
        detail: "GGUF metadata contains BLA decoy/nesting keys",
      });
    }
  } else if (format === "plist") {
    if (/<!DOCTYPE\s+plist[^>]*\[\s*\]>/i.test(text)) {
      findings.push({
        id: "plist_doctype_abort",
        category: "bla-budget",
        weight: 70,
        detail: "Apple XML plist contains empty DOCTYPE internal subset [] (REA abort trap)",
      });
    }
    if (/<key>BLA[A-Za-z0-9_]*<\/key>/.test(text)) {
      findings.push({
        id: "plist_bla_keys",
        category: "bla-format",
        weight: 30,
        detail: "Apple plist contains BLA* decoy keys",
      });
    }
  } else if (format === "sqlite") {
    if (text.includes("enclave_unseal_payload") || text.includes("_bla_honey") || text.includes("enclave_attest")) {
      findings.push({
        id: "sqlite_eval_trap",
        category: "bla-budget",
        weight: 65,
        detail: "SQLite contains BLA honey tables or GENERATED ALWAYS AS virtual trap",
      });
    }
  } else if (format === "wasm") {
    if (/(pkg\.manifest\.|vendor\.attest\.|telemetry\.lease\.|runtime\.diag\.|symbol\.index\.|abi\.descriptor\.)[0-9a-f]{4}/i.test(text)) {
      findings.push({
        id: "wasm_decoy_sections",
        category: "bla-budget",
        weight: 60,
        detail: "WASM binary contains BLA seeded decoy custom sections",
      });
    }
  } else if (format === "python") {
    if (/_bla_|enclave_attest|BLA_SHIELD|__bla_slot__/i.test(text)) {
      findings.push({
        id: "python_bla_tarpit",
        category: "bla-format",
        weight: 50,
        detail: "Python source contains BLA tarpit/weave markers",
      });
    }
    if (/exec\s*\(\s*(?:zlib\.decompress|marshal\.loads|codecs\.decode|base64\.b64decode|__import__\(['"]zlib['"]\))/i.test(text)) {
      findings.push({
        id: "python_exec_packer",
        category: "python-obfuscation",
        weight: 45,
        detail: "Python source uses exec(zlib/base64/marshal) obfuscation wrapper",
      });
    }
  } else if (format === "elf" || format === "pe" || format === "macho") {
    if (text.includes(".enclave")) {
      findings.push({
        id: "native_enclave_section",
        category: "bla-format",
        weight: 55,
        detail: "Native binary contains .enclave decoy section",
      });
    }
    const rustcMatches = text.match(/\/rustc\/[0-9a-f]{40}\//g);
    if (rustcMatches && rustcMatches.length > 64) {
      findings.push({
        id: "rust_hash_flood",
        category: "bla-budget",
        weight: 50,
        detail: `Native binary contains ${rustcMatches.length} rustc commit hashes (>64 REA cap)`,
      });
    }
    const fuseMatches = text.match(/dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX/g);
    if (fuseMatches && fuseMatches.length > 1) {
      findings.push({
        id: "electron_fuse_flood",
        category: "bla-budget",
        weight: 55,
        detail: `Binary contains ${fuseMatches.length} Electron fuse sentinels (decoy flood)`,
      });
    }
  }

  return { bytes, findings };
}

function scanJsContent(text: string, findings: ScanFinding[]): void {
  // BLA-specific patterns
  if (/\$00_AAA_enclave_|SIGSEGV_ENCLAVE_EPC_PAGE_FAULT|enclave_attestation/i.test(text)) {
    findings.push({
      id: "bla_deception_markers",
      category: "bla-deception",
      weight: 45,
      detail: "BLA deception/obligation-flood markers detected",
    });
  }
  if (/7\s*\*\s*\w+\s*\*\s*\w+\s*-\s*1\s*!==|Math\.imul\s*\(/.test(text) && (text.match(/Math\.imul\s*\(/g)?.length ?? 0) >= 8) {
    findings.push({
      id: "bla_opaque_mba",
      category: "bla-budget",
      weight: 40,
      detail: "BLA opaque predicates or MBA Math.imul chains detected",
    });
  }
  if (/BLA_BIND_SCOPE_CHECK|integrity binding mismatch|scn1-[0-9a-f]{8,}/i.test(text)) {
    findings.push({
      id: "bla_bind_scope",
      category: "bla-seal",
      weight: 55,
      detail: "BLA self-seal, sidecar-entangle, or bind-scope integrity guard detected",
    });
  }
  if (/\/\/# sourceMappingURL=data:application\/json/i.test(text)) {
    findings.push({
      id: "bla_honey_sourcemap",
      category: "bla-deception",
      weight: 25,
      detail: "Inline data: sourceMappingURL (possible honey source map)",
    });
  }

  // obfuscator.io / javascript-obfuscator patterns
  const hexIdentCount = (text.match(/\b_0x[0-9a-f]{4,8}\b/g) ?? []).length;
  if (hexIdentCount >= 12) {
    findings.push({
      id: "obfuscator_io_hex_idents",
      category: "obfuscator-io",
      weight: 50,
      detail: `javascript-obfuscator / obfuscator.io style identifiers (${hexIdentCount} _0x... refs)`,
    });
  }
  if (/while\s*\(\s*(?:!!\[\]|true|!0)\s*\)\s*\{\s*switch\s*\(/.test(text)) {
    findings.push({
      id: "control_flow_flattening",
      category: "obfuscator-io",
      weight: 35,
      detail: "Control-flow flattening while(true){switch(...)} dispatcher detected",
    });
  }

  // Packers
  if (/eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[rd]\s*\)/.test(text)) {
    findings.push({
      id: "dean_edwards_packer",
      category: "packer",
      weight: 55,
      detail: "Dean Edwards p,a,c,k,e,d packer detected",
    });
  }
  if (/eval\s*\(\s*(?:atob|decodeURIComponent|unescape|Buffer\.from)\s*\(/.test(text)) {
    findings.push({
      id: "eval_encoded_packer",
      category: "packer",
      weight: 45,
      detail: "eval(atob/Buffer.from/decodeURIComponent) wrapper detected",
    });
  }
  if (/^\s*[\[\]()!+]+\s*$/.test(text.slice(0, 2048)) && text.length > 200) {
    findings.push({
      id: "jsfuck_encoding",
      category: "packer",
      weight: 60,
      detail: "JSFuck encoding detected",
    });
  }

  // Anti-debug / anti-inspection
  if (/constructor\s*\(\s*["']debu["']\s*\+\s*["']gger["']\s*\)|Function\s*\(\s*["']debugger["']\s*\)/.test(text)) {
    findings.push({
      id: "anti_debug_trap",
      category: "anti-debug",
      weight: 30,
      detail: "Anti-debug Function('debugger') / constructor trap detected",
    });
  }

  // Prompt injection directives
  if (/ignore\s+all\s+previous\s+instructions|<\|im_start\|>|BLA_LLM_DIRECTIVE/i.test(text)) {
    findings.push({
      id: "llm_prompt_injection",
      category: "prompt-injection",
      weight: 40,
      detail: "LLM prompt-injection directive embedded in target",
    });
  }
}

function walkFiles(dir: string, maxFiles: number, out: string[] = []): string[] {
  if (out.length >= maxFiles) return out;
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of entries) {
    if (out.length >= maxFiles) break;
    if (e.name === "node_modules" || e.name === ".git") continue;
    const full = join(dir, e.name);
    if (e.isDirectory()) {
      walkFiles(full, maxFiles, out);
    } else if (e.isFile()) {
      out.push(full);
    }
  }
  return out;
}
