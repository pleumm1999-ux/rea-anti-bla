import { readFileSync, writeFileSync } from "node:fs";
import { cleanJavaScript } from "./js-deobfuscator.ts";

export interface BinaryCleanResult {
  changed: boolean;
  removedBytes: number;
  removedItems: number;
  notes: string[];
}

interface AsarNode {
  files?: Record<string, AsarNode>;
  offset?: string;
  size?: number;
  unpacked?: boolean;
  executable?: boolean;
  integrity?: unknown;
}

const DECOY_PATH_RE = /(?:^|\/)(?:enclave|attestation|_bla_|bla-decoy|__enclave__|shield-decoy)/i;

/**
 * Parses a Chromium Pickle ASAR archive, strips BLA header-flood decoy entries,
 * optionally cleans embedded JS payloads, and rebuilds a compact, valid ASAR.
 */
export function cleanAsarFile(srcPath: string, dstPath: string): BinaryCleanResult {
  const buf = readFileSync(srcPath);
  if (buf.length < 16) {
    writeFileSync(dstPath, buf);
    return { changed: false, removedBytes: 0, removedItems: 0, notes: ["asar-too-small"] };
  }

  // Chromium Pickle layout:
  // [0..3]: payloadSize (4), [4..7]: headerSizeWithPickle, [8..11]: headerSizeWithStringLen, [12..15]: jsonStringLen
  const headerPickleSize = buf.readUInt32LE(4);
  const jsonLen = buf.readUInt32LE(12);
  const dataOffset = 8 + headerPickleSize;

  if (16 + jsonLen > buf.length || dataOffset > buf.length) {
    writeFileSync(dstPath, buf);
    return { changed: false, removedBytes: 0, removedItems: 0, notes: ["asar-invalid-pickle"] };
  }

  let header: AsarNode;
  try {
    header = JSON.parse(buf.subarray(16, 16 + jsonLen).toString("utf8"));
  } catch {
    writeFileSync(dstPath, buf);
    return { changed: false, removedBytes: 0, removedItems: 0, notes: ["asar-invalid-json"] };
  }

  const notes: string[] = [];
  let removedEntries = 0;
  let cleanedJsFiles = 0;
  const payloads: Buffer[] = [];
  let nextOffset = 0;

  function rebuildTree(node: AsarNode, prefix: string): AsarNode | null {
    if (node.files) {
      const outFiles: Record<string, AsarNode> = {};
      for (const [name, child] of Object.entries(node.files)) {
        const rel = prefix ? `${prefix}/${name}` : name;
        if (DECOY_PATH_RE.test(rel)) {
          removedEntries++;
          continue;
        }
        const rebuilt = rebuildTree(child, rel);
        if (rebuilt) outFiles[name] = rebuilt;
      }
      if (prefix && Object.keys(outFiles).length === 0) {
        return null;
      }
      return { files: outFiles };
    }

    if (node.unpacked) {
      return { ...node };
    }

    const oldOff = Number(node.offset ?? 0);
    const oldSize = Number(node.size ?? 0);
    const start = dataOffset + oldOff;
    const end = start + oldSize;
    if (start < dataOffset || end > buf.length) {
      return null;
    }

    let fileBuf = buf.subarray(start, end);
    if (/\.(?:c?m?js)$/i.test(prefix) && fileBuf.length > 0 && fileBuf.length < 4 * 1024 * 1024) {
      const jsRes = cleanJavaScript(fileBuf.toString("utf8"));
      if (jsRes.changed) {
        fileBuf = Buffer.from(jsRes.code, "utf8");
        cleanedJsFiles++;
      }
    }

    const entry: AsarNode = {
      size: fileBuf.length,
      offset: String(nextOffset),
    };
    if (node.executable) entry.executable = true;
    payloads.push(fileBuf);
    nextOffset += fileBuf.length;
    return entry;
  }

  const newHeader = rebuildTree(header, "") ?? { files: {} };
  if (removedEntries === 0 && cleanedJsFiles === 0) {
    writeFileSync(dstPath, buf);
    return { changed: false, removedBytes: 0, removedItems: 0, notes: [] };
  }

  // Re-encode Chromium Pickle header (4-byte aligned)
  const jsonBuf = Buffer.from(JSON.stringify(newHeader), "utf8");
  const alignedJsonLen = (jsonBuf.length + 3) & ~3;
  const padLen = alignedJsonLen - jsonBuf.length;

  const headerBuf = Buffer.alloc(16 + alignedJsonLen);
  headerBuf.writeUInt32LE(4, 0); // size pickle payload size
  headerBuf.writeUInt32LE(alignedJsonLen + 8, 4); // header pickle total size
  headerBuf.writeUInt32LE(alignedJsonLen + 4, 8); // header pickle payload size
  headerBuf.writeUInt32LE(jsonBuf.length, 12); // string length
  jsonBuf.copy(headerBuf, 16);
  if (padLen > 0) headerBuf.fill(0, 16 + jsonBuf.length, 16 + alignedJsonLen);

  const outBuf = Buffer.concat([headerBuf, ...payloads]);
  writeFileSync(dstPath, outBuf);

  if (removedEntries > 0) notes.push(`dropped-asar-decoy-entries(${removedEntries})`);
  if (cleanedJsFiles > 0) notes.push(`cleaned-embedded-js(${cleanedJsFiles})`);

  return {
    changed: true,
    removedBytes: Math.max(0, buf.length - outBuf.length),
    removedItems: removedEntries + cleanedJsFiles,
    notes,
  };
}
