import { existsSync, rmSync } from "node:fs";
import { createInterface } from "node:readline";
import { scanTarget } from "./scanner.ts";
import { detectReaLimit } from "./rea-record.ts";
import { fenceMcpResponse } from "./fence.ts";
import { cleanAndVerify, decideAfterReaLimit, getCacheStats, getCreatedTempDirs } from "./decide.ts";

/**
 * Stdio JSON-RPC MCP Proxy for REA (`rea-agents`) with full-spectrum
 * Anti-BLA, Anti-Obfuscation, Multi-Format Cleaning, and Prompt-Injection Fencing.
 *
 * Usage:
 *   bun run src/mcp-proxy.ts -- node C:\...\rea.mjs mcp
 */

const sepIdx = process.argv.indexOf("--");
const childCmd =
  sepIdx !== -1 && sepIdx + 1 < process.argv.length
    ? process.argv.slice(sepIdx + 1)
    : process.env.REA_BIN
      ? [process.env.REA_BIN, "mcp"]
      : ["rea", "mcp"];

// REA tools whose path argument can be intercepted & cleaned when BLA/obfuscation is detected
const INTERCEPTED_TOOLS = new Set([
  "analyze_javascript_application",
  "open_binary",
  "inspect_artifact",
  "inspect_wasm_artifact",
  "inspect_sqlite_database",
  "inspect_model_artifact",
  "inspect_python_pyc",
  "inspect_electron_fuses",
  "inspect_il2cpp_metadata",
  "inspect_rust_binary",
  "inspect_go_binary",
  "inspect_android_package",
  "inspect_plist",
  "inspect_managed_artifact",
  "inspect_erlang_beam",
  "inspect_evm_interface",
  "inspect_pcap_capture",
  "inspect_packet_capture",
]);

const PATH_ARG_KEYS = [
  "path",
  "target_path",
  "binary_path",
  "file_path",
  "database_path",
  "package_path",
  "app_path",
];

const EXTRA_TOOLS = [
  {
    name: "rea_anti_bla_scan",
    description:
      "Fast local static scan (0 LLM tokens) for BLA 3.10.0 traps, obfuscator.io, packers (Dean Edwards/eval-atob/JSFuck), anti-debug traps, Python exec-packers, and embedded LLM prompt-injection directives.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Absolute path to file or directory to scan" },
      },
      required: ["path"],
    },
  },
  {
    name: "rea_anti_bla_clean",
    description:
      "Clean a BLA-hardened or obfuscated artifact/directory into an isolated temp copy (never mutates original) and verify equivalence. Returns the clean copy path ready for any REA tool.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Absolute path to file or directory to clean" },
        verify_exec: {
          type: "boolean",
          description: "Run isolated sandbox behavioral verification for JS/Python (default: true)",
        },
      },
      required: ["path"],
    },
  },
  {
    name: "rea_anti_bla_status",
    description:
      "Report status of the rea-anti-bla MCP proxy, intercepted REA tools, active clean-copy cache, and bypass toggle.",
    inputSchema: { type: "object", properties: {} },
  },
];

const child = Bun.spawn(childCmd, {
  stdin: "pipe",
  stdout: "pipe",
  stderr: "inherit",
  env: process.env,
});

function cleanup(): void {
  for (const dir of getCreatedTempDirs()) {
    try {
      rmSync(dir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  }
}

process.on("exit", cleanup);
process.on("SIGINT", () => {
  cleanup();
  try { child.kill(); } catch {}
  process.exit(0);
});
process.on("SIGTERM", () => {
  cleanup();
  try { child.kill(); } catch {}
  process.exit(0);
});

// Pending requests to child REA server
let internalIdCounter = 900_000_000;
const pendingChild = new Map<string | number, (msg: Record<string, unknown>) => void>();

function sendToClient(msg: Record<string, unknown>): void {
  process.stdout.write(JSON.stringify(msg) + "\n");
}

function sendToChild(msg: Record<string, unknown>): void {
  child.stdin.write(JSON.stringify(msg) + "\n");
}

function callChild(msg: Record<string, unknown>): Promise<Record<string, unknown>> {
  return new Promise((resolve) => {
    const id = msg.id !== undefined ? (msg.id as string | number) : ++internalIdCounter;
    const req = { ...msg, id };
    pendingChild.set(id, resolve);
    sendToChild(req);
  });
}

// Read child stdout (responses & notifications from real REA)
(async () => {
  const reader = child.stdout.getReader();
  const decoder = new TextDecoder();
  let buf = "";
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buf += decoder.decode(value, { stream: true });
    let nl: number;
    while ((nl = buf.indexOf("\n")) !== -1) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (!line) continue;
      let msg: Record<string, unknown>;
      try {
        msg = JSON.parse(line);
      } catch {
        continue;
      }
      if (msg.id !== undefined && pendingChild.has(msg.id as string | number)) {
        const resolver = pendingChild.get(msg.id as string | number)!;
        pendingChild.delete(msg.id as string | number);
        resolver(msg);
      } else {
        // Server-initiated notification
        sendToClient(msg);
      }
    }
  }
  process.exit(0);
})();

function extractPathArg(args: Record<string, unknown> | undefined): { key: string; value: string } | null {
  if (!args) return null;
  for (const key of PATH_ARG_KEYS) {
    const v = args[key];
    if (typeof v === "string" && v.length > 0 && existsSync(v)) {
      return { key, value: v };
    }
  }
  return null;
}

function extractResponseText(resp: Record<string, unknown>): string {
  const result = resp.result as Record<string, unknown> | undefined;
  if (result && Array.isArray(result.content)) {
    const firstText = result.content.find(
      (c: any) => c && c.type === "text" && typeof c.text === "string"
    ) as { text: string } | undefined;
    if (firstText) return firstText.text;
  }
  if (resp.error) return JSON.stringify(resp.error);
  return "";
}

function appendProxyNote(resp: Record<string, unknown>, note: string): Record<string, unknown> {
  const result = resp.result as Record<string, unknown> | undefined;
  if (result && Array.isArray(result.content)) {
    return {
      ...resp,
      result: {
        ...result,
        content: [...result.content, { type: "text", text: note }],
      },
    };
  }
  return resp;
}

async function handleClientMessage(msg: Record<string, unknown>): Promise<void> {
  // Notifications (no id) go straight through
  if (msg.id === undefined) {
    sendToChild(msg);
    return;
  }

  const method = msg.method as string | undefined;

  // 1. Augment tools/list with our 3 native anti-BLA tools
  if (method === "tools/list") {
    const resp = await callChild(msg);
    const result = resp.result as Record<string, unknown> | undefined;
    if (result && Array.isArray(result.tools)) {
      sendToClient({
        ...resp,
        result: { ...result, tools: [...result.tools, ...EXTRA_TOOLS] },
      });
    } else {
      sendToClient(resp);
    }
    return;
  }

  // 2. Handle tools/call
  if (method === "tools/call") {
    const params = (msg.params ?? {}) as { name?: string; arguments?: Record<string, unknown> };
    const toolName = params.name ?? "";
    const args = params.arguments ?? {};

    // Native proxy tools
    if (toolName === "rea_anti_bla_status") {
      const disabled = process.env.REA_ANTI_BLA === "off" || process.env.RECLARITY === "off";
      sendToClient({
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          content: [
            {
              type: "text",
              text: JSON.stringify(
                {
                  active: !disabled,
                  version: "1.0.0",
                  interceptedTools: [...INTERCEPTED_TOOLS],
                  cache: getCacheStats(),
                  childCommand: childCmd.join(" "),
                },
                null,
                2
              ),
            },
          ],
        },
      });
      return;
    }

    if (toolName === "rea_anti_bla_scan") {
      const target = String(args.path ?? "");
      const report = scanTarget(target);
      sendToClient({
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          content: [{ type: "text", text: JSON.stringify(report, null, 2) }],
        },
      });
      return;
    }

    if (toolName === "rea_anti_bla_clean") {
      const target = String(args.path ?? "");
      const verifyExec = args.verify_exec !== false;
      const res = await cleanAndVerify(target, verifyExec);
      sendToClient({
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          content: [
            {
              type: "text",
              text: JSON.stringify(
                {
                  cleanCopyPath: res.cleanPath,
                  changed: res.cleanReport.changed,
                  originalBytes: res.cleanReport.originalBytes,
                  cleanedBytes: res.cleanReport.cleanedBytes,
                  savedBytes: res.cleanReport.savedBytes,
                  verified: res.verified,
                  verifyMode: res.verifyMode,
                  verifyDetail: res.verifyDetail,
                  actions: res.cleanReport.actions,
                },
                null,
                2
              ),
            },
          ],
        },
      });
      return;
    }

    // Intercepted REA tools
    const disabled = process.env.REA_ANTI_BLA === "off" || process.env.RECLARITY === "off";
    const pathArg = !disabled && INTERCEPTED_TOOLS.has(toolName) ? extractPathArg(args) : null;

    if (!pathArg) {
      const resp = await callChild(msg);
      const fenced = fenceMcpResponse(resp);
      sendToClient(fenced.response);
      return;
    }

    // Fast-path pre-scan for unmistakable BLA bombs / hard-abort traps
    const preScan = scanTarget(pathArg.value);
    if (preScan.fastPathRecommended) {
      const cleaned = await cleanAndVerify(pathArg.value, true);
      if (cleaned.cleanReport.changed) {
        const rewrittenReq = {
          ...msg,
          id: ++internalIdCounter,
          params: {
            ...params,
            arguments: { ...args, [pathArg.key]: cleaned.cleanPath },
          },
        };
        const resp = await callChild(rewrittenReq);
        const fenced = fenceMcpResponse({ ...resp, id: msg.id });
        const note = `[rea-anti-bla] verdict=fast-cleaned score=${preScan.score} saved=${cleaned.cleanReport.savedBytes}B verify=${cleaned.verifyMode}:${cleaned.verified}${fenced.strippedCount > 0 ? ` fenced=${fenced.strippedCount}` : ""}`;
        process.stderr.write(note + "\n");
        sendToClient(appendProxyNote(fenced.response, note));
        return;
      }
    }

    // Standard 2-Key Flow: run REA once on original
    const firstResp = await callChild({ ...msg, id: ++internalIdCounter });
    const firstText = extractResponseText(firstResp);
    const limitInfo = detectReaLimit(firstText);

    if (!limitInfo.hit) {
      const fenced = fenceMcpResponse({ ...firstResp, id: msg.id });
      sendToClient(fenced.response);
      return;
    }

    // Key 1 triggered -> run Key 2 clean + verify
    const decision = await decideAfterReaLimit(pathArg.value, limitInfo, preScan);
    if ((decision.verdict === "hardened" || decision.verdict === "sealed") && decision.cleanCopyPath) {
      const secondReq = {
        ...msg,
        id: ++internalIdCounter,
        params: {
          ...params,
          arguments: { ...args, [pathArg.key]: decision.cleanCopyPath },
        },
      };
      const secondResp = await callChild(secondReq);
      const fenced = fenceMcpResponse({ ...secondResp, id: msg.id });
      const note = `[rea-anti-bla] verdict=${decision.verdict} limit=${limitInfo.kind} saved=${decision.clean?.savedBytes ?? 0}B verify=${decision.verification?.mode}:${decision.verification?.passed}${fenced.strippedCount > 0 ? ` fenced=${fenced.strippedCount}` : ""}`;
      process.stderr.write(note + "\n");
      sendToClient(appendProxyNote(fenced.response, note));
      return;
    }

    // limited-real: return original REA response with 1-line note
    const fenced = fenceMcpResponse({ ...firstResp, id: msg.id });
    const note = `[rea-anti-bla] verdict=limited-real limit=${limitInfo.kind}${limitInfo.suggestedSetting ? ` setting=${limitInfo.suggestedSetting}` : ""}`;
    process.stderr.write(note + "\n");
    sendToClient(appendProxyNote(fenced.response, note));
    return;
  }

  // All other JSON-RPC methods pass directly through
  const resp = await callChild(msg);
  sendToClient(resp);
}

// Read client stdin line-by-line
const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let msg: Record<string, unknown>;
  try {
    msg = JSON.parse(trimmed);
  } catch {
    return;
  }
  handleClientMessage(msg).catch((err) => {
    if (msg.id !== undefined) {
      sendToClient({
        jsonrpc: "2.0",
        id: msg.id,
        error: { code: -32603, message: `rea-anti-bla proxy error: ${String(err)}` },
      });
    }
  });
});
