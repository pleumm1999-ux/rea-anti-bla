import { existsSync, mkdtempSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { scanTarget, detectFormat } from "./scanner.ts";
import { cleanTarget } from "./cleaners/index.ts";
import { verifyBehavioralEquivalence } from "./sandbox.ts";
import type { CleanReport, DecisionReport, LimitInfo, ScanReport } from "./types.ts";

// Cache clean copies per session by targetPath + mtimeMs + size so repeated REA calls reuse them
const cleanCache = new Map<string, { cleanPath: string; report: CleanReport; verified: boolean; verifyDetail: string }>();
const createdTempDirs: string[] = [];

export function getCreatedTempDirs(): string[] {
  return createdTempDirs;
}

export function getCacheStats(): { entries: number; tempDirs: number } {
  return { entries: cleanCache.size, tempDirs: createdTempDirs.length };
}

function cacheKey(targetPath: string): string | null {
  try {
    const st = statSync(targetPath);
    return `${targetPath}|${st.size}|${Math.floor(st.mtimeMs)}`;
  } catch {
    return null;
  }
}

/**
 * Cleans `targetPath` into an isolated temp directory and runs Key 2 verification
 * (behavioral equivalence for single executable JS/Python files, structural check for binary/archive formats).
 */
export async function cleanAndVerify(
  targetPath: string,
  verifyExec = true
): Promise<{
  cleanPath: string;
  cleanReport: CleanReport;
  verified: boolean;
  verifyMode: "sandbox-exec" | "structural" | "skipped";
  verifyDetail: string;
}> {
  const key = cacheKey(targetPath);
  if (key && cleanCache.has(key)) {
    const hit = cleanCache.get(key)!;
    if (existsSync(hit.cleanPath)) {
      return {
        cleanPath: hit.cleanPath,
        cleanReport: hit.report,
        verified: hit.verified,
        verifyMode: "structural",
        verifyDetail: `cache-hit (${hit.verifyDetail})`,
      };
    }
  }

  const workDir = mkdtempSync(join(tmpdir(), "rea-clean-"));
  createdTempDirs.push(workDir);
  const fmt = detectFormat(targetPath);
  const outPath = fmt === "directory" ? join(workDir, "app") : join(workDir, basename(targetPath));

  const cleanReport = cleanTarget(targetPath, outPath);

  if (!cleanReport.changed) {
    return {
      cleanPath: outPath,
      cleanReport,
      verified: false,
      verifyMode: "skipped",
      verifyDetail: "Cleaner made no changes to target",
    };
  }

  // Key 2 verification
  if (verifyExec && (fmt === "js" || fmt === "python")) {
    const runtime = fmt === "js" ? "node" : "python";
    const eq = await verifyBehavioralEquivalence(runtime, targetPath, outPath);
    if (key) {
      cleanCache.set(key, {
        cleanPath: outPath,
        report: cleanReport,
        verified: eq.passed,
        verifyDetail: eq.detail,
      });
    }
    return {
      cleanPath: outPath,
      cleanReport,
      verified: eq.passed,
      verifyMode: "sandbox-exec",
      verifyDetail: eq.detail,
    };
  }

  // Structural verification for directories, ASAR, WASM, SQLite, Models, Native, Plist, DEX/APK
  const outExists = existsSync(outPath);
  const detail = outExists
    ? `Structural clean complete (${cleanReport.originalBytes}B -> ${cleanReport.cleanedBytes}B, ${cleanReport.actions.length} action(s))`
    : "Clean output missing";

  if (key && outExists) {
    cleanCache.set(key, {
      cleanPath: outPath,
      report: cleanReport,
      verified: true,
      verifyDetail: detail,
    });
  }

  return {
    cleanPath: outPath,
    cleanReport,
    verified: outExists,
    verifyMode: "structural",
    verifyDetail: detail,
  };
}

export async function decideAfterReaLimit(
  targetPath: string,
  limitInfo: LimitInfo,
  preScan?: ScanReport
): Promise<DecisionReport> {
  const t0 = performance.now();
  if (!limitInfo.hit) {
    return {
      verdict: "clear",
      target: targetPath,
      limitInfo,
      scan: preScan,
      elapsedMs: Math.round(performance.now() - t0),
    };
  }

  const scan = preScan ?? scanTarget(targetPath);
  const res = await cleanAndVerify(targetPath, true);

  if (!res.cleanReport.changed) {
    return {
      verdict: "limited-real",
      target: targetPath,
      limitInfo,
      scan,
      clean: res.cleanReport,
      verification: {
        mode: res.verifyMode,
        passed: false,
        detail: res.verifyDetail,
      },
      elapsedMs: Math.round(performance.now() - t0),
    };
  }

  const verdict = res.verified ? "hardened" : "sealed";
  return {
    verdict,
    target: targetPath,
    cleanCopyPath: res.cleanPath,
    limitInfo,
    scan,
    clean: res.cleanReport,
    verification: {
      mode: res.verifyMode,
      passed: res.verified,
      detail: res.verifyDetail,
    },
    elapsedMs: Math.round(performance.now() - t0),
  };
}
