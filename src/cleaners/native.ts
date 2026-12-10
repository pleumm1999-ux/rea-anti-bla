import { readFileSync, writeFileSync } from "node:fs";
import type { BinaryCleanResult } from "./asar.ts";

const ELECTRON_FUSE_SENTINEL = Buffer.from("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX", "ascii");
const RUSTC_HASH_RE = /\/rustc\/[0-9a-f]{40}\//g;

/**
 * Cleans BLA native binary traps across ELF, PE, and Mach-O:
 * - Zeros named `.enclave` sections (PE & ELF) and heuristic decoy islands
 * - Zeros decoy Electron V1 fuse sentinels (keeps the first real sentinel, neutralizes 32+ decoys)
 * - Zeros BLA Rust `rustc` hash floods (>64 decoy commit hashes)
 * - Strips appended BLA native trailers (`BLA_TRAILER_V1` / `ENCLAVE_ATTEST_TRAILER`)
 */
export function cleanNativeBinary(srcPath: string, dstPath: string): BinaryCleanResult {
  const orig = readFileSync(srcPath);
  const buf = Buffer.from(orig); // mutable copy
  const notes: string[] = [];
  let removedItems = 0;
  let truncatedEnd = buf.length;

  // 1. Strip appended BLA native trailer if present in last 64 KiB
  const tailStart = Math.max(0, buf.length - 65536);
  const tailStr = buf.subarray(tailStart).toString("latin1");
  const trailerMarkers = ["BLA_TRAILER_V1", "ENCLAVE_ATTEST_TRAILER", "__BLA_NATIVE_DECOY__"];
  for (const marker of trailerMarkers) {
    const idx = tailStr.indexOf(marker);
    if (idx !== -1) {
      truncatedEnd = Math.min(truncatedEnd, tailStart + idx);
      removedItems++;
      notes.push(`stripped-native-trailer:${marker}`);
    }
  }

  // 2. Neutralize Electron V1 fuse decoy sentinel flood (keep index 0, zero index >= 1)
  const fuseOffsets: number[] = [];
  let searchPos = 0;
  while (searchPos < truncatedEnd) {
    const found = buf.indexOf(ELECTRON_FUSE_SENTINEL, searchPos);
    if (found === -1 || found >= truncatedEnd) break;
    fuseOffsets.push(found);
    searchPos = found + ELECTRON_FUSE_SENTINEL.length;
  }
  if (fuseOffsets.length > 1) {
    // Keep the first sentinel (real Electron fuse wire), zero all decoy copies
    for (let i = 1; i < fuseOffsets.length; i++) {
      buf.fill(0, fuseOffsets[i], fuseOffsets[i] + ELECTRON_FUSE_SENTINEL.length);
      removedItems++;
    }
    notes.push(`zeroed-electron-fuse-decoys(${fuseOffsets.length - 1})`);
  }

  // 3. Zero PE `.enclave` section data if present (preserves PE headers/offsets so binary stays valid!)
  if (buf.length > 0x40 && buf[0] === 0x4d && buf[1] === 0x5a) {
    const peOff = buf.readUInt32LE(0x3c);
    if (peOff + 24 < truncatedEnd && buf.subarray(peOff, peOff + 4).toString("ascii") === "PE\0\0") {
      const numSections = buf.readUInt16LE(peOff + 6);
      const optHdrSize = buf.readUInt16LE(peOff + 20);
      const secTable = peOff + 24 + optHdrSize;
      for (let i = 0; i < numSections; i++) {
        const sOff = secTable + i * 40;
        if (sOff + 40 > truncatedEnd) break;
        const name = buf.subarray(sOff, sOff + 8).toString("ascii").replace(/\0+$/, "");
        const rawSize = buf.readUInt32LE(sOff + 16);
        const rawPtr = buf.readUInt32LE(sOff + 20);
        if (
          (name.toLowerCase() === ".enclave" || name.toLowerCase().startsWith(".bla")) &&
          rawPtr > 0 &&
          rawPtr + rawSize <= truncatedEnd
        ) {
          buf.fill(0, rawPtr, rawPtr + rawSize);
          removedItems++;
          notes.push(`zeroed-pe-section:${name}(${rawSize}B)`);
        }
      }
    }
  }

  // 4. Zero ELF `.enclave` section data if present (64-bit ELF)
  if (
    buf.length > 64 &&
    buf[0] === 0x7f &&
    buf[1] === 0x45 &&
    buf[2] === 0x4c &&
    buf[3] === 0x46 &&
    buf[4] === 2 // ELFCLASS64
  ) {
    const shoff = Number(buf.readBigUInt64LE(40));
    const shentsize = buf.readUInt16LE(58);
    const shnum = buf.readUInt16LE(60);
    const shstrndx = buf.readUInt16LE(62);
    if (
      shoff > 0 &&
      shentsize >= 64 &&
      shstrndx < shnum &&
      shoff + shnum * shentsize <= truncatedEnd
    ) {
      const strSecOff = shoff + shstrndx * shentsize;
      const strDataOff = Number(buf.readBigUInt64LE(strSecOff + 24));
      const strDataSize = Number(buf.readBigUInt64LE(strSecOff + 32));
      if (strDataOff + strDataSize <= truncatedEnd) {
        for (let i = 0; i < shnum; i++) {
          const entry = shoff + i * shentsize;
          const nameIdx = buf.readUInt32LE(entry);
          const secOff = Number(buf.readBigUInt64LE(entry + 24));
          const secSize = Number(buf.readBigUInt64LE(entry + 32));
          if (strDataOff + nameIdx < truncatedEnd) {
            const nul = buf.indexOf(0, strDataOff + nameIdx);
            const name = buf
              .subarray(strDataOff + nameIdx, nul > 0 ? nul : strDataOff + nameIdx + 16)
              .toString("ascii");
            if (
              (name.toLowerCase() === ".enclave" || name.toLowerCase().startsWith(".bla")) &&
              secOff + secSize <= truncatedEnd
            ) {
              buf.fill(0, secOff, secOff + secSize);
              removedItems++;
              notes.push(`zeroed-elf-section:${name}(${secSize}B)`);
            }
          }
        }
      }
    }
  }

  // 5. Neutralize Rust `rustc` hash flood (>64 decoy hashes -> keep first 1, zero the rest)
  const latin = buf.subarray(0, truncatedEnd).toString("latin1");
  const matches = [...latin.matchAll(RUSTC_HASH_RE)];
  if (matches.length > 64) {
    for (let i = 1; i < matches.length; i++) {
      const idx = matches[i].index!;
      buf.fill(0, idx, idx + matches[i][0].length);
      removedItems++;
    }
    notes.push(`zeroed-rustc-hash-flood(${matches.length - 1})`);
  }

  const outBuf = buf.subarray(0, truncatedEnd);
  writeFileSync(dstPath, outBuf);

  return {
    changed: removedItems > 0,
    removedBytes: Math.max(0, orig.length - outBuf.length),
    removedItems,
    notes,
  };
}
