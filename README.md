# rea-anti-bla

Full-spectrum **Anti-BLA (v3.10.0)** & **Anti-Obfuscation** MCP Proxy, Multi-Format Cleaner, and Prompt-Injection Fence for [REA (Reverse Engineer Anything)](https://github.com/morluto/rea), built with Bun/TypeScript for Windows and POSIX.

## What it does

- **0 LLM Token Cleaning:** All scanning, AST deobfuscation, binary stripping, and sandbox equivalence checks run locally on CPU.
- **Zero Overhead on Clean Targets (`clear`):** Clean files pass straight through to REA in one shot (`~16 ms` pre-scan, `+0` tokens).
- **18 Intercepted REA MCP Tools:** Automatically protects `analyze_javascript_application`, `open_binary`, `inspect_artifact`, `inspect_wasm_artifact`, `inspect_sqlite_database`, `inspect_model_artifact`, `inspect_python_pyc`, `inspect_electron_fuses`, `inspect_il2cpp_metadata`, `inspect_rust_binary`, `inspect_go_binary`, `inspect_android_package`, `inspect_plist`, `inspect_managed_artifact`, `inspect_erlang_beam`, `inspect_evm_interface`, `inspect_pcap_capture`, and `inspect_packet_capture`.
- **3 Extra MCP Tools:** Exposes `rea_anti_bla_scan`, `rea_anti_bla_clean`, and `rea_anti_bla_status` alongside REA's native tools.
- **Prompt-Injection Fence:** Scrubs BLA `--llm-directives`, chat role markers (`<|im_start|>`), instruction overrides, and terminal bidi/ANSI escapes from every MCP text response.

## Supported Defenses & Formats

| Category | Techniques / Formats Handled |
| :--- | :--- |
| **BLA 3.10.0 JS** | Runtime parity-seed discovery & VM eval, odd-square mod-8 (`Math.imul(odd^even, odd^even) & 7`), `7x^2 - 1 !== y^2`, MBA `Math.imul`, ternary chunk collapse, shadow-heap churn (`memory-diff-shield`), unused `_frameSeed` & unreachable top-level pruning, `self-seal` / `BLA_BIND_SCOPE_CHECK`, inline honey sourcemaps, HTML `<script>` |
| **Other JS Obfuscators** | `obfuscator.io` / `javascript-obfuscator` string-array + hex decoders, control-flow flattening (`while(true){switch(...)}`), Dean Edwards `p,a,c,k,e,d`, `eval(atob / Buffer.from)`, computed member simplification (`obj["prop"]` → `obj.prop`), anti-debug (`debugger;`, `Function("debugger")()`, `setInterval` traps) |
| **Archives & Containers** | Electron `.asar` (20 MB+ header flood stripper + embedded JS cleaning), `.zip` / `.apk` decoy entry pruning |
| **Binary & Data Formats** | `.wasm` decoy custom sections, `.sqlite` honey tables & `GENERATED ALWAYS AS VIRTUAL` traps + `VACUUM`/`integrity_check`, `.safetensors` & `.gguf` >32 nesting breakers, `.py` / `.pyc` BLA AST tarpits + multi-layer `exec(zlib/bz2/lzma/gzip + base64/b85)` & `rot_13`, ELF/PE/Mach-O `.enclave` + Electron V1 fuse sentinel flood + Rust `rustc` hash flood, Apple XML `.plist` empty `<!DOCTYPE ... []>`, Android `.dex` trailer + SHA-1/Adler-32 recompute, Unity IL2CPP `global-metadata.dat`, EVM filler, honey `.map` |

## Measured Benchmarks (BLA 3.10.0 + Non-BLA)

### 1. Real `bla-agents@3.10.0 --intensity balanced` (JS App)
| Metric | Plain REA | REA + `rea-anti-bla` | Delta |
| :--- | :---: | :---: | :--- |
| `index.js` size (orig `407 B`) | `93,255 B` | **`601 B`** | **-99.36%** |
| Local clean time | `0 ms` | **`176 ms`** (0 LLM tokens) | < 0.2 s |
| REA wall time | `14,479 ms` | **`4,603 ms`** | **3.1× faster** |
| REA full JSON output | `17.17 MB` | **`123.9 KB`** | **138.6× smaller (-99.28%)** |
| REA limit hit | `true` | **`false`** | Complete |
| Decoy hits (`enclave`/`attestation`/`_bla_`) | `16,697` | **`0`** | **100% stripped** |
| Runtime equivalence | `ok` | **`ok`** | Identical output |

### 2. Real `bla-agents@3.10.0 --intensity bankrupt` (Multi-Format)
| Target | Original | After BLA `bankrupt` | After `rea-anti-bla` | Clean Time |
| :--- | :---: | :---: | :---: | :---: |
| `core.wasm` | `8 B` | `3.87 MB` | **`8 B`** (`-100%`) | `12 ms` |
| `store.sqlite` | `8,192 B` | `45,056 B` | **`8,192 B`** (`-100%`, `integrity_check: ok`) | `50 ms` |
| `app.asar` | `100 B` | `24.11 MB` | **`147 KB`** (`-99.4%`) | `341 ms` |

### 3. Non-BLA Obfuscated JS (`eval(atob)` + `obfuscator.io` + CFF + Anti-Debug)
| Metric | Plain REA | REA + `rea-anti-bla` |
| :--- | :---: | :---: |
| Secret endpoint recovered | `false` | **`true`** |
| Auth header recovered | `false` | **`true`** |
| Total wall time | `3,976 ms` | **`3,980 ms`** (`+4 ms`) |

## Quick Start

### Prerequisites
- [Bun](https://bun.sh) (`>= 1.1`)
- [REA](https://github.com/morluto/rea) (`npm install -g rea-agents`)
- Python 3 (optional, for `.py` / `.pyc` cleaning)

### Install
```bash
git clone https://github.com/pleumm1999-ux/rea-anti-bla.git
cd rea-anti-bla
bun install
bun test
```

### Wire into MCP Config (`mcp_config.json`)
Wrap your existing `rea` MCP server entry with `src/mcp-proxy.ts`:

```json
{
  "mcpServers": {
    "rea": {
      "command": "bun",
      "args": [
        "run",
        "/absolute/path/to/rea-anti-bla/src/mcp-proxy.ts",
        "--",
        "rea",
        "mcp"
      ]
    }
  }
}
```

Set `REA_ANTI_BLA=off` (or `RECLARITY=off`) to bypass the proxy and pass straight through to plain REA.

### Standalone CLI
```bash
bun run src/cli.ts scan <path>
bun run src/cli.ts clean <src> <dst>
bun run src/cli.ts verify <path>
```

## License

[MIT](LICENSE)
