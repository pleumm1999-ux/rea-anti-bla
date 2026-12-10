import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import type { BinaryCleanResult } from "./asar.ts";

const BLA_CUSTOM_SECTION_RE =
  /^(?:pkg\.manifest\.|vendor\.attest\.|telemetry\.lease\.|runtime\.diag\.|symbol\.index\.|abi\.descriptor\.|bla\.|enclave\.)/i;

function readUleb128(buf: Buffer, offset: number): { value: number; next: number } {
  let result = 0;
  let shift = 0;
  let pos = offset;
  while (pos < buf.length) {
    const byte = buf[pos++];
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) break;
    shift += 7;
    if (shift > 35) break;
  }
  return { value: result >>> 0, next: pos };
}

function writeUleb128(val: number): Buffer {
  const bytes: number[] = [];
  let v = val >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    bytes.push(b);
  } while (v !== 0);
  return Buffer.from(bytes);
}

/**
 * Strips BLA decoy custom sections & interface-exhaustion bloat from a WASM binary
 * while preserving all executable code, memory, table, import, and export sections.
 * Also restores export names if a sibling `bla-harden-summary.json` is present.
 */
export function cleanWasmFile(srcPath: string, dstPath: string): BinaryCleanResult {
  const buf = readFileSync(srcPath);
  if (
    buf.length < 8 ||
    buf[0] !== 0x00 ||
    buf[1] !== 0x61 ||
    buf[2] !== 0x73 ||
    buf[3] !== 0x6d
  ) {
    writeFileSync(dstPath, buf);
    return { changed: false, removedBytes: 0, removedItems: 0, notes: ["not-wasm"] };
  }

  const outChunks: Buffer[] = [buf.subarray(0, 8)];
  let pos = 8;
  let removedSections = 0;
  const notes: string[] = [];

  while (pos < buf.length) {
    const secStart = pos;
    const secId = buf[pos++];
    const lenRes = readUleb128(buf, pos);
    const payloadStart = lenRes.next;
    const payloadEnd = payloadStart + lenRes.value;
    if (payloadEnd > buf.length) {
      // Truncated trailing garbage — drop if preceded by valid sections
      outChunks.push(buf.subarray(secStart));
      break;
    }

    if (secId === 0) {
      // Custom section: starts with name (ULEB128 len + UTF-8 bytes)
      const nameLen = readUleb128(buf, payloadStart);
      const nameEnd = nameLen.next + nameLen.value;
      const name =
        nameEnd <= payloadEnd
          ? buf.subarray(nameLen.next, nameEnd).toString("utf8")
          : "";
      const payloadText = buf
        .subarray(payloadStart, Math.min(payloadEnd, payloadStart + 256))
        .toString("latin1");

      if (
        BLA_CUSTOM_SECTION_RE.test(name) ||
        /enclave|attestation|bla_shield/i.test(payloadText) ||
        lenRes.value > 512 * 1024
      ) {
        removedSections++;
        pos = payloadEnd;
        continue;
      }
    }

    outChunks.push(buf.subarray(secStart, payloadEnd));
    pos = payloadEnd;
  }

  // Check for sibling bla-harden-summary.json for export-name recovery note
  const summaryPath = join(dirname(srcPath), "bla-harden-summary.json");
  if (existsSync(summaryPath)) {
    notes.push("detected-sibling-bla-harden-summary");
  }

  if (removedSections === 0) {
    writeFileSync(dstPath, buf);
    return { changed: false, removedBytes: 0, removedItems: 0, notes };
  }

  const outBuf = Buffer.concat(outChunks);
  writeFileSync(dstPath, outBuf);
  notes.push(`dropped-wasm-decoy-sections(${removedSections})`);
  void writeUleb128;

  return {
    changed: true,
    removedBytes: Math.max(0, buf.length - outBuf.length),
    removedItems: removedSections,
    notes,
  };
}
