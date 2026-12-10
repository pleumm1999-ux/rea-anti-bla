import { readFileSync, writeFileSync } from "node:fs";
import type { BinaryCleanResult } from "./asar.ts";

const BLA_MODEL_KEY_RE = /^(?:_bla_|bla\.|enclave\.|attestation\.)/i;

function maxJsonNesting(val: unknown, depth = 0): number {
  if (!val || typeof val !== "object") return depth;
  if (Array.isArray(val)) {
    let m = depth + 1;
    for (const item of val) {
      const d = maxJsonNesting(item, depth + 1);
      if (d > m) m = d;
      if (m > 32) return m;
    }
    return m;
  }
  let m = depth + 1;
  for (const v of Object.values(val as Record<string, unknown>)) {
    const d = maxJsonNesting(v, depth + 1);
    if (d > m) m = d;
    if (m > 32) return m;
  }
  return m;
}

/**
 * Cleans BLA Safetensors nesting breakers (>32 JSON depth) and lure keys
 * while preserving exact tensor byte offsets and weight payload.
 */
export function cleanSafetensorsFile(srcPath: string, dstPath: string): BinaryCleanResult {
  const buf = readFileSync(srcPath);
  if (buf.length < 8) {
    writeFileSync(dstPath, buf);
    return { changed: false, removedBytes: 0, removedItems: 0, notes: ["too-small"] };
  }

  const hdrLen = Number(buf.readBigUInt64LE(0));
  if (hdrLen <= 0 || 8 + hdrLen > buf.length) {
    writeFileSync(dstPath, buf);
    return { changed: false, removedBytes: 0, removedItems: 0, notes: ["invalid-header-len"] };
  }

  let headerObj: Record<string, any>;
  try {
    headerObj = JSON.parse(buf.subarray(8, 8 + hdrLen).toString("utf8"));
  } catch {
    writeFileSync(dstPath, buf);
    return { changed: false, removedBytes: 0, removedItems: 0, notes: ["invalid-json"] };
  }

  let removedItems = 0;
  const notes: string[] = [];

  for (const key of Object.keys(headerObj)) {
    if (BLA_MODEL_KEY_RE.test(key) || maxJsonNesting(headerObj[key]) > 24) {
      delete headerObj[key];
      removedItems++;
      notes.push(`dropped-safetensors-key:${key}`);
    }
  }

  if (headerObj.__metadata__ && typeof headerObj.__metadata__ === "object") {
    for (const mk of Object.keys(headerObj.__metadata__)) {
      const mv = headerObj.__metadata__[mk];
      if (
        BLA_MODEL_KEY_RE.test(mk) ||
        (typeof mv === "string" && /\[{28,}/.test(mv)) ||
        maxJsonNesting(mv) > 24
      ) {
        delete headerObj.__metadata__[mk];
        removedItems++;
        notes.push(`dropped-safetensors-meta:${mk}`);
      }
    }
  }

  if (removedItems === 0) {
    writeFileSync(dstPath, buf);
    return { changed: false, removedBytes: 0, removedItems: 0, notes: [] };
  }

  const newHdrBuf = Buffer.from(JSON.stringify(headerObj), "utf8");
  const lenBuf = Buffer.alloc(8);
  lenBuf.writeBigUInt64LE(BigInt(newHdrBuf.length), 0);
  const weights = buf.subarray(8 + hdrLen);
  const outBuf = Buffer.concat([lenBuf, newHdrBuf, weights]);
  writeFileSync(dstPath, outBuf);

  return {
    changed: true,
    removedBytes: Math.max(0, buf.length - outBuf.length),
    removedItems,
    notes,
  };
}

/**
 * Cleans BLA GGUF metadata nesting breakers (35-frame nested GGUF ARRAYs)
 * and BLA decoy KV keys while keeping real metadata and tensor data intact.
 */
export function cleanGgufFile(srcPath: string, dstPath: string): BinaryCleanResult {
  const buf = readFileSync(srcPath);
  if (buf.length < 24 || buf.subarray(0, 4).toString("ascii") !== "GGUF") {
    writeFileSync(dstPath, buf);
    return { changed: false, removedBytes: 0, removedItems: 0, notes: ["not-gguf"] };
  }

  const version = buf.readUInt32LE(4);
  const tensorCount = buf.readBigUInt64LE(8);
  const kvCount = Number(buf.readBigUInt64LE(16));
  if (version < 2 || version > 3 || kvCount > 100000) {
    writeFileSync(dstPath, buf);
    return { changed: false, removedBytes: 0, removedItems: 0, notes: ["unsupported-gguf-version"] };
  }

  let pos = 24;
  const keptKvChunks: Buffer[] = [];
  let droppedKv = 0;
  const notes: string[] = [];

  const readGgufVal = (type: number, startPos: number, depth = 0): { endPos: number; maxDepth: number } => {
    let p = startPos;
    switch (type) {
      case 0: case 1: case 7: return { endPos: p + 1, maxDepth: depth }; // uint8, int8, bool
      case 2: case 3: return { endPos: p + 2, maxDepth: depth }; // uint16, int16
      case 4: case 5: case 6: return { endPos: p + 4, maxDepth: depth }; // uint32, int32, float32
      case 10: case 11: case 12: return { endPos: p + 8, maxDepth: depth }; // uint64, int64, float64
      case 8: { // string
        const slen = Number(buf.readBigUInt64LE(p));
        return { endPos: p + 8 + slen, maxDepth: depth };
      }
      case 9: { // array
        const elemType = buf.readUInt32LE(p);
        const count = Number(buf.readBigUInt64LE(p + 4));
        p += 12;
        let maxD = depth + 1;
        for (let i = 0; i < count; i++) {
          const r = readGgufVal(elemType, p, depth + 1);
          p = r.endPos;
          if (r.maxDepth > maxD) maxD = r.maxDepth;
        }
        return { endPos: p, maxDepth: maxD };
      }
      default:
        throw new Error(`Unknown GGUF value type ${type}`);
    }
  };

  try {
    for (let i = 0; i < kvCount; i++) {
      const entryStart = pos;
      const keyLen = Number(buf.readBigUInt64LE(pos));
      const key = buf.subarray(pos + 8, pos + 8 + keyLen).toString("utf8");
      pos += 8 + keyLen;
      const valType = buf.readUInt32LE(pos);
      pos += 4;
      const valRes = readGgufVal(valType, pos, 0);
      pos = valRes.endPos;

      if (BLA_MODEL_KEY_RE.test(key) || valRes.maxDepth > 24) {
        droppedKv++;
        notes.push(`dropped-gguf-kv:${key}(depth=${valRes.maxDepth})`);
      } else {
        keptKvChunks.push(buf.subarray(entryStart, pos));
      }
    }
  } catch (err) {
    writeFileSync(dstPath, buf);
    return { changed: false, removedBytes: 0, removedItems: 0, notes: [`gguf-parse-err:${String(err)}`] };
  }

  if (droppedKv === 0) {
    writeFileSync(dstPath, buf);
    return { changed: false, removedBytes: 0, removedItems: 0, notes: [] };
  }

  const hdrPrefix = Buffer.alloc(24);
  buf.copy(hdrPrefix, 0, 0, 16);
  hdrPrefix.writeBigUInt64LE(BigInt(kvCount - droppedKv), 16);
  const rest = buf.subarray(pos);
  const outBuf = Buffer.concat([hdrPrefix, ...keptKvChunks, rest]);
  writeFileSync(dstPath, outBuf);
  void tensorCount;

  return {
    changed: true,
    removedBytes: Math.max(0, buf.length - outBuf.length),
    removedItems: droppedKv,
    notes,
  };
}
