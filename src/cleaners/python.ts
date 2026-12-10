import { statSync, copyFileSync } from "node:fs";
import { resolve } from "node:path";
import type { BinaryCleanResult } from "./asar.ts";

const PY_HELPER = resolve(import.meta.dir, "pycclean.py");

export function cleanPythonFile(
  mode: "py" | "pyc",
  srcPath: string,
  dstPath: string
): BinaryCleanResult {
  const origSize = statSync(srcPath).size;
  const proc = Bun.spawnSync(["python", PY_HELPER, mode, srcPath, dstPath], {
    stdout: "pipe",
    stderr: "pipe",
  });

  if (proc.exitCode !== 0) {
    copyFileSync(srcPath, dstPath);
    return {
      changed: false,
      removedBytes: 0,
      removedItems: 0,
      notes: [`python-helper-failed:${proc.stderr.toString().slice(0, 100)}`],
    };
  }

  const out = proc.stdout.toString().trim();
  const m = out.match(/^CLEANED:(\d+):(.*)$/);
  const removedItems = m ? Number(m[1]) : 0;
  const noteStr = m ? m[2] : "";
  const newSize = statSync(dstPath).size;

  return {
    changed: removedItems > 0,
    removedBytes: Math.max(0, origSize - newSize),
    removedItems,
    notes: noteStr && noteStr !== "unchanged" ? noteStr.split(",") : [],
  };
}
