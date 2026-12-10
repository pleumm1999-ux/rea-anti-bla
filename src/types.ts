export type TargetFormat =
  | "js"
  | "html"
  | "sourcemap"
  | "asar"
  | "wasm"
  | "sqlite"
  | "safetensors"
  | "gguf"
  | "python"
  | "pyc"
  | "elf"
  | "pe"
  | "macho"
  | "plist"
  | "dex"
  | "apk"
  | "zip"
  | "il2cpp"
  | "evm"
  | "beam"
  | "pcap"
  | "config"
  | "directory"
  | "unknown";

export interface ScanFinding {
  id: string;
  category:
    | "bla-budget"
    | "bla-deception"
    | "bla-seal"
    | "bla-format"
    | "obfuscator-io"
    | "packer"
    | "anti-debug"
    | "python-obfuscation"
    | "prompt-injection";
  weight: number;
  detail: string;
  file?: string;
}

export interface ScanReport {
  target: string;
  format: TargetFormat;
  score: number; // 0..100
  level: "clean" | "suspect" | "hardened";
  fastPathRecommended: boolean;
  findings: ScanFinding[];
  bytes: number;
  elapsedMs: number;
}

export interface CleanAction {
  file: string;
  cleaner: string;
  removedBytes: number;
  removedItems: number;
  notes: string[];
}

export interface CleanReport {
  source: string;
  output: string;
  changed: boolean;
  originalBytes: number;
  cleanedBytes: number;
  savedBytes: number;
  actions: CleanAction[];
  warnings: string[];
  elapsedMs: number;
}

export interface LimitInfo {
  hit: boolean;
  kind:
    | "none"
    | "semantic-budget"
    | "asar-header"
    | "wasm-budget"
    | "model-nesting"
    | "plist-doctype"
    | "sqlite-trap"
    | "transport-or-capacity"
    | "partial-or-truncated"
    | "parse-abort";
  reason: string;
  suggestedSetting?: string;
}

export type VerdictKind =
  | "clear"
  | "limited-real"
  | "hardened"
  | "sealed"
  | "fast-cleaned";

export interface DecisionReport {
  verdict: VerdictKind;
  target: string;
  cleanCopyPath?: string;
  limitInfo: LimitInfo;
  scan?: ScanReport;
  clean?: CleanReport;
  verification?: {
    mode: "sandbox-exec" | "structural" | "skipped";
    passed: boolean;
    detail: string;
  };
  elapsedMs: number;
}
