import {
  copyFileSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, relative } from "node:path";
import { detectFormat } from "../scanner.ts";
import type { CleanAction, CleanReport } from "../types.ts";
import { cleanJavaScript, cleanHtmlScripts } from "./js-deobfuscator.ts";
import { cleanAsarFile } from "./asar.ts";
import { cleanWasmFile } from "./wasm.ts";
import { cleanSqliteFile } from "./sqlite.ts";
import { cleanSafetensorsFile, cleanGgufFile } from "./model.ts";
import { cleanPythonFile } from "./python.ts";
import { cleanNativeBinary } from "./native.ts";
import {
  cleanPlistFile,
  cleanDexFile,
  cleanZipOrApkFile,
  cleanIl2CppMetadata,
  cleanEvmFile,
  cleanSourceMapFile,
} from "./formats.ts";

/**
 * Cleans a single file or entire directory tree into `outputPath` (never mutates `sourcePath`).
 */
export function cleanTarget(sourcePath: string, outputPath: string): CleanReport {
  const t0 = performance.now();
  const format = detectFormat(sourcePath);
  const actions: CleanAction[] = [];
  const warnings: string[] = [];
  let originalBytes = 0;
  let cleanedBytes = 0;

  if (format === "directory") {
    mkdirSync(outputPath, { recursive: true });
    walkAndCleanDir(sourcePath, sourcePath, outputPath, actions, warnings, (o, c) => {
      originalBytes += o;
      cleanedBytes += c;
    });
  } else {
    mkdirSync(dirname(outputPath), { recursive: true });
    const res = cleanSingleFile(sourcePath, outputPath);
    originalBytes = res.origBytes;
    cleanedBytes = res.newBytes;
    if (res.action) actions.push(res.action);
  }

  return {
    source: sourcePath,
    output: outputPath,
    changed: actions.length > 0,
    originalBytes,
    cleanedBytes,
    savedBytes: Math.max(0, originalBytes - cleanedBytes),
    actions,
    warnings,
    elapsedMs: Math.round(performance.now() - t0),
  };
}

function walkAndCleanDir(
  rootDir: string,
  curDir: string,
  outRoot: string,
  actions: CleanAction[],
  warnings: string[],
  tally: (orig: number, clean: number) => void
): void {
  const entries = readdirSync(curDir, { withFileTypes: true });
  for (const e of entries) {
    if (e.name === ".git") continue;
    const src = join(curDir, e.name);
    const rel = relative(rootDir, src);
    const dst = join(outRoot, rel);

    if (e.isDirectory()) {
      // Skip BLA decoy directories entirely
      if (/^(?:enclave|_bla_|bla-decoy|attestation)$/i.test(e.name)) {
        const dirSize = computeDirBytes(src);
        tally(dirSize, 0);
        actions.push({
          file: rel,
          cleaner: "dir-decoy-drop",
          removedBytes: dirSize,
          removedItems: 1,
          notes: [`dropped-decoy-dir:${rel}`],
        });
        continue;
      }
      mkdirSync(dst, { recursive: true });
      walkAndCleanDir(rootDir, src, outRoot, actions, warnings, tally);
    } else if (e.isFile()) {
      const fmt = detectFormat(src);
      if (fmt === "config") {
        // Drop BLA config / manifest / bind-scope.json in the clean copy
        const sz = statSync(src).size;
        tally(sz, 0);
        actions.push({
          file: rel,
          cleaner: "bla-config-drop",
          removedBytes: sz,
          removedItems: 1,
          notes: [`dropped-bla-config:${e.name}`],
        });
        continue;
      }
      const res = cleanSingleFile(src, dst);
      tally(res.origBytes, res.newBytes);
      if (res.action) {
        actions.push({ ...res.action, file: rel });
      }
    }
  }
}

function computeDirBytes(dir: string): number {
  let total = 0;
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) total += computeDirBytes(p);
    else if (e.isFile()) total += statSync(p).size;
  }
  return total;
}

function cleanSingleFile(
  src: string,
  dst: string
): { origBytes: number; newBytes: number; action: CleanAction | null } {
  const origBytes = statSync(src).size;
  const fmt = detectFormat(src);

  if (fmt === "js") {
    const raw = readFileSync(src, "utf8");
    const res = cleanJavaScript(raw);
    writeFileSync(dst, res.code, "utf8");
    const newBytes = statSync(dst).size;
    return {
      origBytes,
      newBytes,
      action: res.changed
        ? {
            file: src,
            cleaner: "js-deobfuscator",
            removedBytes: Math.max(0, origBytes - newBytes),
            removedItems: res.removedItems,
            notes: res.notes,
          }
        : null,
    };
  }

  if (fmt === "html") {
    const raw = readFileSync(src, "utf8");
    const res = cleanHtmlScripts(raw);
    writeFileSync(dst, res.code, "utf8");
    const newBytes = statSync(dst).size;
    return {
      origBytes,
      newBytes,
      action: res.changed
        ? {
            file: src,
            cleaner: "html-script-deobfuscator",
            removedBytes: Math.max(0, origBytes - newBytes),
            removedItems: res.removedItems,
            notes: res.notes,
          }
        : null,
    };
  }

  const binCleaners: Record<string, () => ReturnType<typeof cleanAsarFile>> = {
    asar: () => cleanAsarFile(src, dst),
    wasm: () => cleanWasmFile(src, dst),
    sqlite: () => cleanSqliteFile(src, dst),
    safetensors: () => cleanSafetensorsFile(src, dst),
    gguf: () => cleanGgufFile(src, dst),
    python: () => cleanPythonFile("py", src, dst),
    pyc: () => cleanPythonFile("pyc", src, dst),
    elf: () => cleanNativeBinary(src, dst),
    pe: () => cleanNativeBinary(src, dst),
    macho: () => cleanNativeBinary(src, dst),
    plist: () => cleanPlistFile(src, dst),
    dex: () => cleanDexFile(src, dst),
    apk: () => cleanZipOrApkFile(src, dst),
    zip: () => cleanZipOrApkFile(src, dst),
    il2cpp: () => cleanIl2CppMetadata(src, dst),
    evm: () => cleanEvmFile(src, dst),
    sourcemap: () => cleanSourceMapFile(src, dst),
  };

  if (fmt in binCleaners) {
    const res = binCleaners[fmt]();
    const newBytes = statSync(dst).size;
    return {
      origBytes,
      newBytes,
      action: res.changed
        ? {
            file: src,
            cleaner: `${fmt}-cleaner`,
            removedBytes: res.removedBytes,
            removedItems: res.removedItems,
            notes: res.notes,
          }
        : null,
    };
  }

  copyFileSync(src, dst);
  return { origBytes, newBytes: origBytes, action: null };
}
