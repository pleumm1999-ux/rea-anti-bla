import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

export interface RunCapture {
  ok: boolean;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  events: Array<{ kind: string; detail: string }>;
  timedOut: boolean;
}

const PRELOAD_PATH = resolve(import.meta.dir, "sandbox-preload.cjs");

/**
 * Executes a JS or Python file in an isolated temp directory with stripped env,
 * network-blocking preload (for JS), and strict timeout.
 */
export async function runInSandbox(
  runtime: "node" | "python",
  entryPath: string,
  timeoutMs = 5000
): Promise<RunCapture> {
  const workDir = mkdtempSync(join(tmpdir(), "rea-sbx-"));
  const eventLog = join(workDir, "events.json");

  const safeEnv: Record<string, string> = {
    PATH: process.env.PATH ?? "",
    SYSTEMROOT: process.env.SYSTEMROOT ?? "C:\\Windows",
    TEMP: workDir,
    TMP: workDir,
    SANDBOX_TMP: workDir,
    SANDBOX_EVENT_LOG: eventLog,
    PYTHONDONTWRITEBYTECODE: "1",
  };

  const cmd =
    runtime === "node"
      ? ["node", "--require", PRELOAD_PATH, entryPath]
      : ["python", "-I", entryPath];

  let timedOut = false;
  try {
    const proc = Bun.spawn(cmd, {
      cwd: workDir,
      env: safeEnv,
      stdout: "pipe",
      stderr: "pipe",
    });

    const timer = setTimeout(() => {
      timedOut = true;
      try {
        proc.kill();
      } catch {
        // ignore
      }
    }, timeoutMs);

    const [stdout, stderr, exitCode] = await Promise.all([
      new Response(proc.stdout).text(),
      new Response(proc.stderr).text(),
      proc.exited,
    ]);
    clearTimeout(timer);

    let events: Array<{ kind: string; detail: string }> = [];
    if (existsSync(eventLog)) {
      try {
        events = JSON.parse(readFileSync(eventLog, "utf8"));
      } catch {
        // ignore
      }
    }

    return {
      ok: !timedOut && exitCode === 0,
      exitCode,
      stdout: stdout.trim(),
      stderr: stderr.trim(),
      events,
      timedOut,
    };
  } catch (err) {
    return {
      ok: false,
      exitCode: -1,
      stdout: "",
      stderr: String(err),
      events: [],
      timedOut,
    };
  } finally {
    try {
      rmSync(workDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  }
}

export async function verifyBehavioralEquivalence(
  runtime: "node" | "python",
  originalEntry: string,
  cleanedEntry: string
): Promise<{ passed: boolean; detail: string }> {
  const [orig, clean] = await Promise.all([
    runInSandbox(runtime, originalEntry),
    runInSandbox(runtime, cleanedEntry),
  ]);

  if (orig.timedOut || clean.timedOut) {
    return {
      passed: false,
      detail: `Sandbox timeout (orig=${orig.timedOut}, clean=${clean.timedOut})`,
    };
  }

  const sameExit = orig.exitCode === clean.exitCode;
  const sameStdout = orig.stdout === clean.stdout;
  const sameEvents = JSON.stringify(orig.events) === JSON.stringify(clean.events);

  if (sameExit && sameStdout && sameEvents) {
    return {
      passed: true,
      detail: `Behavioral equivalence verified (exit=${clean.exitCode}, stdout=${clean.stdout.length}B, events=${clean.events.length})`,
    };
  }

  return {
    passed: false,
    detail: `Behavior mismatch: exit(${orig.exitCode} vs ${clean.exitCode}), stdoutEqual=${sameStdout}, eventsEqual=${sameEvents}`,
  };
}
