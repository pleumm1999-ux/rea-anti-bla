import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { unzipSync, zipSync } from "fflate";
import type { BinaryCleanResult } from "./asar.ts";

/**
 * Apple XML Plist cleaner:
 * - Removes empty DOCTYPE internal subset `[]` that triggers REA's PropertyListDecodeBudget abort
 * - Removes `BLA*` decoy key/value pairs
 */
export function cleanPlistFile(srcPath: string, dstPath: string): BinaryCleanResult {
  const orig = readFileSync(srcPath, "utf8");
  let out = orig;
  let removedItems = 0;
  const notes: string[] = [];

  // 1. Strip empty internal subset [] in <!DOCTYPE plist ... []>
  const doctypeFixed = out.replace(
    /(<!DOCTYPE\s+plist\b[^>]*?)\s*\[\s*\](\s*>)/gi,
    "$1$2"
  );
  if (doctypeFixed !== out) {
    out = doctypeFixed;
    removedItems++;
    notes.push("stripped-plist-empty-doctype-subset");
  }

  // 2. Strip <key>BLA...</key><string|dict|array|data>...</...> decoy entries
  const keyFixed = out.replace(
    /<key>BLA[A-Za-z0-9_.-]*<\/key>\s*<(string|integer|data|true|false)[^>]*>[\s\S]*?<\/\1>|<key>BLA[A-Za-z0-9_.-]*<\/key>\s*<(?:true|false)\s*\/>/gi,
    () => {
      removedItems++;
      return "";
    }
  );
  if (keyFixed !== out) {
    out = keyFixed;
    notes.push("stripped-plist-bla-keys");
  }

  writeFileSync(dstPath, out, "utf8");
  return {
    changed: removedItems > 0,
    removedBytes: Math.max(0, Buffer.byteLength(orig) - Buffer.byteLength(out)),
    removedItems,
    notes,
  };
}

/**
 * Android DEX cleaner:
 * - Strips appended BLA trailer past `file_size` declared in DEX header (offset 32)
 * - Recomputes valid SHA-1 (offset 12..32) and Adler-32 checksum (offset 8..12)
 */
export function cleanDexFile(srcPath: string, dstPath: string): BinaryCleanResult {
  const buf = readFileSync(srcPath);
  if (buf.length < 112 || buf.subarray(0, 4).toString("ascii") !== "dex\n") {
    writeFileSync(dstPath, buf);
    return { changed: false, removedBytes: 0, removedItems: 0, notes: ["not-dex"] };
  }

  const declaredSize = buf.readUInt32LE(32);
  if (declaredSize > 112 && declaredSize < buf.length) {
    const trimmed = Buffer.from(buf.subarray(0, declaredSize));
    // Recompute SHA-1 over bytes [32..]
    const sha1 = createHash("sha1").update(trimmed.subarray(32)).digest();
    sha1.copy(trimmed, 12);
    // Recompute Adler-32 over bytes [12..]
    const adler = adler32(trimmed.subarray(12));
    trimmed.writeUInt32LE(adler >>> 0, 8);
    writeFileSync(dstPath, trimmed);
    return {
      changed: true,
      removedBytes: buf.length - trimmed.length,
      removedItems: 1,
      notes: [`stripped-dex-trailer(${buf.length - trimmed.length}B)`, "recomputed-dex-sha1-adler32"],
    };
  }

  writeFileSync(dstPath, buf);
  return { changed: false, removedBytes: 0, removedItems: 0, notes: [] };
}

function adler32(data: Buffer): number {
  let a = 1;
  let b = 0;
  const MOD = 65521;
  for (let i = 0; i < data.length; i++) {
    a = (a + data[i]) % MOD;
    b = (b + a) % MOD;
  }
  return ((b << 16) | a) >>> 0;
}

/**
 * ZIP / APK cleaner:
 * - Drops BLA decoy archive entries (`assets/enclave/`, `enclave/`, `_bla_`, `attestation/`)
 */
export function cleanZipOrApkFile(srcPath: string, dstPath: string): BinaryCleanResult {
  const buf = readFileSync(srcPath);
  let entries: Record<string, Uint8Array>;
  try {
    entries = unzipSync(new Uint8Array(buf));
  } catch {
    writeFileSync(dstPath, buf);
    return { changed: false, removedBytes: 0, removedItems: 0, notes: ["zip-parse-error"] };
  }

  const kept: Record<string, Uint8Array> = {};
  let removedItems = 0;
  for (const [name, data] of Object.entries(entries)) {
    if (/(?:^|\/)(?:assets\/enclave|enclave|_bla_|bla-decoy|attestation)\b/i.test(name)) {
      removedItems++;
      continue;
    }
    kept[name] = data;
  }

  if (removedItems === 0) {
    writeFileSync(dstPath, buf);
    return { changed: false, removedBytes: 0, removedItems: 0, notes: [] };
  }

  const out = Buffer.from(zipSync(kept, { level: 6 }));
  writeFileSync(dstPath, out);
  return {
    changed: true,
    removedBytes: Math.max(0, buf.length - out.length),
    removedItems,
    notes: [`dropped-archive-decoy-entries(${removedItems})`],
  };
}

/**
 * Unity IL2CPP `global-metadata.dat` cleaner:
 * - Strips appended BLA trailer / enclave metadata past valid section bounds
 */
export function cleanIl2CppMetadata(srcPath: string, dstPath: string): BinaryCleanResult {
  const buf = readFileSync(srcPath);
  if (buf.length < 64 || buf.readUInt32LE(0) !== 0xfab11baf) {
    writeFileSync(dstPath, buf);
    return { changed: false, removedBytes: 0, removedItems: 0, notes: ["not-il2cpp"] };
  }

  const tailStart = Math.max(64, buf.length - 131072);
  const idx = buf.indexOf(Buffer.from("BLA_IL2CPP_DECOY", "ascii"), tailStart);
  if (idx !== -1) {
    const out = buf.subarray(0, idx);
    writeFileSync(dstPath, out);
    return {
      changed: true,
      removedBytes: buf.length - out.length,
      removedItems: 1,
      notes: [`stripped-il2cpp-trailer(${buf.length - out.length}B)`],
    };
  }

  writeFileSync(dstPath, buf);
  return { changed: false, removedBytes: 0, removedItems: 0, notes: [] };
}

/**
 * EVM bytecode cleaner:
 * - Strips trailing BLA JUMPDEST (0x5b) / 0x00 filler runs and decoy CBOR metadata
 */
export function cleanEvmFile(srcPath: string, dstPath: string): BinaryCleanResult {
  const raw = readFileSync(srcPath);
  const asText = raw.toString("utf8").trim();
  const isHex = /^(?:0x)?[0-9a-fA-F]+$/.test(asText) && asText.length >= 16;

  if (isHex) {
    const prefix = asText.startsWith("0x") ? "0x" : "";
    let hex = prefix ? asText.slice(2) : asText;
    const origLen = hex.length;
    // Strip trailing runs of >= 32 JUMPDEST (5b) or STOP (00) filler bytes
    hex = hex.replace(/(?:5b){32,}$/i, "").replace(/(?:00){32,}$/i, "");
    if (hex.length < origLen) {
      writeFileSync(dstPath, prefix + hex, "utf8");
      return {
        changed: true,
        removedBytes: Math.floor((origLen - hex.length) / 2),
        removedItems: 1,
        notes: ["stripped-evm-hex-filler"],
      };
    }
    writeFileSync(dstPath, raw);
    return { changed: false, removedBytes: 0, removedItems: 0, notes: [] };
  }

  // Raw binary EVM
  let end = raw.length;
  let run5b = 0;
  while (end > 0 && raw[end - 1] === 0x5b) {
    end--;
    run5b++;
  }
  if (run5b < 32) end = raw.length;
  let run00 = 0;
  let end00 = end;
  while (end00 > 0 && raw[end00 - 1] === 0x00) {
    end00--;
    run00++;
  }
  if (run00 >= 32) end = end00;

  if (end < raw.length) {
    writeFileSync(dstPath, raw.subarray(0, end));
    return {
      changed: true,
      removedBytes: raw.length - end,
      removedItems: 1,
      notes: [`stripped-evm-raw-filler(${raw.length - end}B)`],
    };
  }

  writeFileSync(dstPath, raw);
  return { changed: false, removedBytes: 0, removedItems: 0, notes: [] };
}

/**
 * SourceMap cleaner:
 * - Replaces BLA honey/bait `.map` files with a valid empty v3 source map
 */
export function cleanSourceMapFile(srcPath: string, dstPath: string): BinaryCleanResult {
  const orig = readFileSync(srcPath, "utf8");
  if (/enclave|attestation|_bla_|honey/i.test(orig)) {
    const emptyMap = JSON.stringify({ version: 3, sources: [], names: [], mappings: "" });
    writeFileSync(dstPath, emptyMap, "utf8");
    return {
      changed: true,
      removedBytes: Math.max(0, orig.length - emptyMap.length),
      removedItems: 1,
      notes: ["replaced-honey-sourcemap"],
    };
  }
  writeFileSync(dstPath, orig, "utf8");
  return { changed: false, removedBytes: 0, removedItems: 0, notes: [] };
}
