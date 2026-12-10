import * as acorn from "acorn";
import { generate } from "astring";
import vm from "node:vm";

export interface JsCleanResult {
  code: string;
  changed: boolean;
  removedItems: number;
  notes: string[];
}

type AstNode = Record<string, any>;

/**
 * Full-spectrum JavaScript deobfuscator & anti-BLA cleaner:
 * - Unpacks Dean Edwards p,a,c,k,e,d and eval(atob/Buffer.from) wrappers
 * - Decodes obfuscator.io / javascript-obfuscator string arrays & hex lookups
 * - Unrolls control-flow flattening (while(true){switch(seq[idx++])})
 * - Folds BLA opaque predicates, Math.imul MBA chains, ternary chunk strings
 * - Strips BLA keepalive arrays, self-seal / bind-scope guards, decoy enclaves, honey sourcemaps
 * - Neutralizes anti-debug traps (debugger;, Function("debugger")(), constructor("debu"+"gger"))
 */
export function cleanJavaScript(source: string): JsCleanResult {
  const notes: string[] = [];
  let removedItems = 0;
  let code = source;

  // 1. Strip inline honey source maps
  const mapBefore = code.length;
  code = code.replace(/\/\/[#@]\s*sourceMappingURL=data:application\/json[^\r\n]*/g, "");
  if (code.length < mapBefore) {
    removedItems++;
    notes.push("stripped-inline-honey-sourcemap");
  }

  // 2. Unpack Dean Edwards p,a,c,k,e,d (up to 4 layers)
  for (let i = 0; i < 4; i++) {
    const unpacked = tryUnpackDeanEdwards(code);
    if (!unpacked) break;
    code = unpacked;
    removedItems++;
    notes.push("unpacked-dean-edwards");
  }

  // 3. Unpack eval(atob(...)) / eval(Buffer.from(..., 'base64').toString())
  for (let i = 0; i < 4; i++) {
    const unwrapped = tryUnwrapEvalEncoded(code);
    if (!unwrapped) break;
    code = unwrapped;
    removedItems++;
    notes.push("unwrapped-eval-encoded");
  }

  // 4. Parse AST with Acorn (try script then module)
  let ast: AstNode | null = parseJs(code);
  if (!ast) {
    return {
      code,
      changed: code !== source,
      removedItems,
      notes: code !== source ? notes : ["ast-parse-skipped"],
    };
  }

  // 5. Decode obfuscator.io / BLA string-array lookup tables safely in isolated VM
  const decodedStrings = tryResolveStringArrayDecoders(ast);
  if (decodedStrings.count > 0) {
    removedItems += decodedStrings.count;
    notes.push(`resolved-string-array-calls(${decodedStrings.count})`);
  }

  // 5b. Discover and evaluate BLA runtime parity seed(s) (e.g. `(seed & 1) === 0`)
  const seedRes = tryResolveBlaRuntimeSeeds(ast);
  if (seedRes.count > 0) {
    removedItems += seedRes.count;
    notes.push(`resolved-bla-seeds(${seedRes.names.join(",")}:${seedRes.count})`);
  }

  // 5c. Discover BLA shadow-heap churn functions (memory-diff-shield) and proven-odd frameSeed vars
  const churnFns = findBlaShadowHeapChurnFunctions(ast);
  const oddVars = findProvenOddVariables(ast);
  if (churnFns.size > 0) {
    notes.push(`detected-shadow-heap-churn(${[...churnFns].join(",")})`);
  }

  // 6. Multi-pass AST folding, opaque predicate elimination, dead-code pruning & anti-debug neutralization
  for (let pass = 0; pass < 6; pass++) {
    for (const v of findProvenOddVariables(ast)) oddVars.add(v);
    const stats = { folds: 0, pruned: 0, antiDebug: 0, seals: 0, cff: 0, props: 0 };
    ast = transformNode(ast, stats, churnFns, oddVars);
    const totalPass =
      stats.folds + stats.pruned + stats.antiDebug + stats.seals + stats.cff + stats.props;
    if (stats.folds > 0) notes.push(`pass${pass + 1}:folded(${stats.folds})`);
    if (stats.pruned > 0) notes.push(`pass${pass + 1}:pruned(${stats.pruned})`);
    if (stats.seals > 0) notes.push(`pass${pass + 1}:neutralized-seals(${stats.seals})`);
    if (stats.antiDebug > 0) notes.push(`pass${pass + 1}:neutralized-antidebug(${stats.antiDebug})`);
    if (stats.cff > 0) notes.push(`pass${pass + 1}:unrolled-cff(${stats.cff})`);
    removedItems += totalPass;
    if (totalPass === 0) break;
  }

  // 6b. Prune unused local _frameSeed declarations inside functions
  const unusedSeeds = pruneUnusedFrameSeeds(ast, oddVars);
  if (unusedSeeds > 0) {
    removedItems += unusedSeeds;
    notes.push(`pruned-unused-frame-seeds(${unusedSeeds})`);
  }

  // 6c. Top-level reachability pruning (drops unreferenced BLA decoy functions, corpus tables, & stateRingBuffer)
  if (seedRes.count > 0 || churnFns.size > 0) {
    const reachPruned = pruneUnreachableTopLevel(ast, new Set([...seedRes.names, ...churnFns]));
    if (reachPruned > 0) {
      removedItems += reachPruned;
      notes.push(`pruned-unreachable-top-level(${reachPruned})`);
    }
  }

  // 7. Re-generate clean JS
  let regenerated: string;
  try {
    regenerated = generate(ast as any);
  } catch {
    return { code, changed: code !== source, removedItems, notes };
  }

  // Keep regenerated output only if we actually simplified or removed items
  const finalCode = removedItems > 0 ? regenerated : code;
  return {
    code: finalCode,
    changed: finalCode !== source,
    removedItems,
    notes: [...new Set(notes)],
  };
}

export function cleanHtmlScripts(html: string): JsCleanResult {
  let removedItems = 0;
  const notes: string[] = [];
  const out = html.replace(
    /(<script\b[^>]*>)([\s\S]*?)(<\/script>)/gi,
    (full, open, body, close) => {
      if (!body.trim()) return full;
      const res = cleanJavaScript(body);
      if (res.changed) {
        removedItems += res.removedItems;
        notes.push(...res.notes);
        return `${open}\n${res.code}\n${close}`;
      }
      return full;
    }
  );
  return {
    code: out,
    changed: out !== html,
    removedItems,
    notes: [...new Set(notes)],
  };
}

function parseJs(code: string): AstNode | null {
  for (const sourceType of ["script", "module"] as const) {
    try {
      return acorn.parse(code, {
        ecmaVersion: "latest",
        sourceType,
        allowReturnOutsideFunction: true,
        allowHashBang: true,
      }) as unknown as AstNode;
    } catch {
      // try next
    }
  }
  return null;
}

/**
 * Pure static unpacker for Dean Edwards p,a,c,k,e,d packer.
 */
function tryUnpackDeanEdwards(code: string): string | null {
  const m = code.match(
    /eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[rd]\s*\)\s*\{[\s\S]*?\}\s*\(\s*(['"])([\s\S]*?)\1\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(['"])([\s\S]*?)\5\.split\(\s*['"]\|['"]\s*\)/
  );
  if (!m) return null;
  const payload = m[2].replace(/\\'/g, "'").replace(/\\"/g, '"').replace(/\\\\/g, "\\");
  const radix = Number(m[3]);
  let count = Number(m[4]);
  const symtab = m[6].split("|");
  if (!radix || radix < 2 || radix > 62) return null;

  const encode = (c: number): string => {
    const prefix = c < radix ? "" : encode(Math.floor(c / radix));
    const rem = c % radix;
    return prefix + (rem > 35 ? String.fromCharCode(rem + 29) : rem.toString(36));
  };

  const dict = new Map<string, string>();
  while (count--) {
    const key = encode(count);
    dict.set(key, symtab[count] || key);
  }
  return payload.replace(/\b\w+\b/g, (w) => dict.get(w) ?? w);
}

/**
 * Unwraps eval(atob("...")), Function(atob("..."))(), eval(Buffer.from("...", "base64").toString())
 */
function tryUnwrapEvalEncoded(code: string): string | null {
  const trimmed = code.trim();
  const mAtob = trimmed.match(
    /^(?:eval|Function)\s*\(\s*atob\s*\(\s*(['"])([A-Za-z0-9+/=\s]+)\1\s*\)\s*\)\s*(?:\(\s*\))?\s*;?$/
  );
  if (mAtob) {
    try {
      return Buffer.from(mAtob[2].replace(/\s+/g, ""), "base64").toString("utf8");
    } catch {
      return null;
    }
  }
  const mBuf = trimmed.match(
    /^(?:eval|Function)\s*\(\s*Buffer\.from\s*\(\s*(['"])([A-Za-z0-9+/=\s]+)\1\s*,\s*['"]base64['"]\s*\)\.toString\s*\(\s*(?:['"]utf-?8['"])?\s*\)\s*\)\s*(?:\(\s*\))?\s*;?$/
  );
  if (mBuf) {
    try {
      return Buffer.from(mBuf[2].replace(/\s+/g, ""), "base64").toString("utf8");
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Detects obfuscator.io / BLA string-array + rotation IIFE + decoder function at top level,
 * evaluates ONLY the pure string-decoder setup in a tightly bounded VM (100ms, no I/O),
 * and replaces all constant calls like `_0x4a2f(0x12)` with literal strings.
 */
function tryResolveStringArrayDecoders(ast: AstNode): { count: number } {
  if (ast.type !== "Program" || !Array.isArray(ast.body)) return { count: 0 };

  const setupNodes: AstNode[] = [];
  const decoderNames = new Set<string>();

  for (const stmt of ast.body.slice(0, 12)) {
    // Pattern 1: const/var _0x... = ["str1", "str2", ...] (size >= 4)
    if (stmt.type === "VariableDeclaration") {
      const hasStringArray = stmt.declarations?.some(
        (d: AstNode) =>
          d.init?.type === "ArrayExpression" &&
          d.init.elements?.length >= 2 &&
          d.init.elements.every((e: AstNode) => e?.type === "Literal" && typeof e.value === "string")
      );
      if (hasStringArray) {
        setupNodes.push(stmt);
        continue;
      }
      // Pattern 2: var _0xdec = function(a, b) { ... }
      const fnDecl = stmt.declarations?.find(
        (d: AstNode) =>
          d.id?.type === "Identifier" &&
          /^(_0x[0-9a-f]+|_bla_dec|_sdec)/i.test(d.id.name) &&
          (d.init?.type === "FunctionExpression" || d.init?.type === "ArrowFunctionExpression")
      );
      if (fnDecl) {
        setupNodes.push(stmt);
        decoderNames.add(fnDecl.id.name);
        continue;
      }
    }

    // Pattern 3: function _0x...() { const a = [...]; ... } or function _0xdec(a, b) { ... }
    if (stmt.type === "FunctionDeclaration" && stmt.id?.name) {
      if (/^(_0x[0-9a-f]+|_bla_dec|_sdec)/i.test(stmt.id.name)) {
        setupNodes.push(stmt);
        if ((stmt.params?.length ?? 0) >= 1 && (stmt.params?.length ?? 0) <= 2) {
          decoderNames.add(stmt.id.name);
        }
        continue;
      }
    }

    // Pattern 4: Rotation IIFE (function(_0x1, _0x2){ ... }(_0xarr, 0x123))
    if (
      stmt.type === "ExpressionStatement" &&
      stmt.expression?.type === "CallExpression" &&
      stmt.expression.callee?.type === "FunctionExpression" &&
      setupNodes.length > 0
    ) {
      setupNodes.push(stmt);
    }
  }

  if (setupNodes.length === 0 || decoderNames.size === 0) return { count: 0 };

  // Build isolated VM context with zero host capabilities
  const setupCode = setupNodes.map((n) => generate(n as any)).join("\n");
  const sandbox = vm.createContext({
    atob: (s: string) => Buffer.from(s, "base64").toString("binary"),
    decodeURIComponent,
    parseInt,
    String,
    Array,
    Math,
    Number,
  });

  try {
    vm.runInContext(setupCode, sandbox, { timeout: 100 });
  } catch {
    return { count: 0 };
  }

  let replaced = 0;
  const walkReplace = (node: any): any => {
    if (!node || typeof node !== "object") return node;
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) node[i] = walkReplace(node[i]);
      return node;
    }

    if (
      node.type === "CallExpression" &&
      node.callee?.type === "Identifier" &&
      decoderNames.has(node.callee.name) &&
      node.arguments?.length >= 1 &&
      node.arguments.every(
        (a: AstNode) =>
          a.type === "Literal" && (typeof a.value === "number" || typeof a.value === "string")
      )
    ) {
      try {
        const fn = (sandbox as Record<string, unknown>)[node.callee.name];
        if (typeof fn === "function") {
          const args = node.arguments.map((a: AstNode) => a.value);
          const val = vm.runInContext(
            `${node.callee.name}(${args.map((x: unknown) => JSON.stringify(x)).join(",")})`,
            sandbox,
            { timeout: 25 }
          );
          if (typeof val === "string") {
            replaced++;
            return { type: "Literal", value: val, raw: JSON.stringify(val) };
          }
        }
      } catch {
        // leave call untouched
      }
    }

    for (const key of Object.keys(node)) {
      if (key === "type" || key === "start" || key === "end") continue;
      node[key] = walkReplace(node[key]);
    }
    return node;
  };

  walkReplace(ast);
  return { count: replaced };
}

interface PassStats {
  folds: number;
  pruned: number;
  antiDebug: number;
  seals: number;
  cff: number;
  props: number;
}

const VALID_IDENT = /^[A-Za-z_$][A-Za-z0-9_$]*$/;

function transformNode(
  node: any,
  stats: PassStats,
  churnFns: Set<string> = new Set(),
  oddVars: Set<string> = new Set()
): any {
  if (!node || typeof node !== "object") return node;

  // Transform children first (bottom-up folding)
  for (const key of Object.keys(node)) {
    if (key === "type" || key === "start" || key === "end" || key === "raw") continue;
    const val = node[key];
    if (Array.isArray(val)) {
      const nextArr: any[] = [];
      for (let i = 0; i < val.length; i++) {
        // Check for control-flow flattening pair: var seq = "1|0|2".split("|"), idx = 0; while(true){switch(...)}
        if (key === "body" && i + 1 < val.length) {
          const unrolled = tryUnrollCffPair(val[i], val[i + 1]);
          if (unrolled) {
            stats.cff++;
            for (const s of unrolled) nextArr.push(transformNode(s, stats, churnFns, oddVars));
            i++; // consume both statements
            continue;
          }
        }
        const transformed = transformNode(val[i], stats, churnFns, oddVars);
        if (transformed === null) continue;
        if (Array.isArray(transformed)) {
          nextArr.push(...transformed);
        } else {
          nextArr.push(transformed);
        }
      }
      node[key] = nextArr;
    } else if (val && typeof val === "object") {
      node[key] = transformNode(val, stats, churnFns, oddVars);
    }
  }

  // 1. Anti-debug: remove `debugger;` statements
  if (node.type === "DebuggerStatement") {
    stats.antiDebug++;
    return null;
  }

  // 1b. Prune dead statements after an unconditional ReturnStatement / ThrowStatement in a BlockStatement
  if (node.type === "BlockStatement" && Array.isArray(node.body)) {
    const termIdx = node.body.findIndex(
      (s: AstNode) => s?.type === "ReturnStatement" || s?.type === "ThrowStatement"
    );
    if (termIdx !== -1 && termIdx < node.body.length - 1) {
      stats.pruned += node.body.length - 1 - termIdx;
      node.body = node.body.slice(0, termIdx + 1);
    }
  }

  // 1c. Prune keepalive variable declarations: `var _bootTraceQueue... = void ...;`
  if (
    node.type === "VariableDeclaration" &&
    Array.isArray(node.declarations) &&
    node.declarations.length === 1 &&
    node.declarations[0].init?.type === "UnaryExpression" &&
    node.declarations[0].init.operator === "void"
  ) {
    stats.pruned++;
    return null;
  }

  // 2. Statement-level pruning: BLA keepalive `void [...]`, decoy enclaves, self-seal & bind-scope checks, anti-debug traps
  if (node.type === "ExpressionStatement") {
    const expr = node.expression;
    // void [...] keepalive array
    if (expr?.type === "UnaryExpression" && expr.operator === "void" && expr.argument?.type === "ArrayExpression") {
      stats.pruned++;
      return null;
    }
    // Anti-debug Function("debugger")() or constructor("debugger")()
    if (isAntiDebugCall(expr)) {
      stats.antiDebug++;
      return null;
    }
    // Discarded BLA shadow-heap churn call: `typeof churnFn === "function" && churnFn(123);`
    if (isDiscardedChurnCall(expr, churnFns)) {
      stats.pruned++;
      return null;
    }
    // BLA self-seal / bind-scope / sidecar-entangle check call
    if (isBlaSealOrDecoyStatement(node)) {
      stats.seals++;
      return null;
    }
  }

  if (
    (node.type === "FunctionDeclaration" || node.type === "VariableDeclaration") &&
    isBlaDecoyDeclaration(node)
  ) {
    stats.pruned++;
    return null;
  }

  // 3. Simplify computed member access: obj["prop"] -> obj.prop
  if (
    node.type === "MemberExpression" &&
    node.computed === true &&
    node.property?.type === "Literal" &&
    typeof node.property.value === "string" &&
    VALID_IDENT.test(node.property.value)
  ) {
    stats.props++;
    return {
      ...node,
      computed: false,
      property: { type: "Identifier", name: node.property.value },
    };
  }

  // 4. Fold UnaryExpression (![], !![], !0, !1, -5, ~0, +[])
  if (node.type === "UnaryExpression") {
    const folded = evalConstantUnary(node);
    if (folded.ok) {
      stats.folds++;
      return makeLiteral(folded.value);
    }
  }

  // 5. Fold BinaryExpression & BLA opaque predicates
  if (node.type === "BinaryExpression") {
    const opaque = evalOpaquePredicate(node, oddVars);
    if (opaque.ok) {
      stats.folds++;
      return makeLiteral(opaque.value);
    }
    const folded = evalConstantBinary(node);
    if (folded.ok) {
      stats.folds++;
      return makeLiteral(folded.value);
    }
  }

  // 6. Fold LogicalExpression (left & right identity folding)
  if (node.type === "LogicalExpression") {
    const leftConst = getConstantValue(node.left);
    if (leftConst.ok) {
      if (node.operator === "&&") {
        stats.folds++;
        return leftConst.value ? node.right : node.left;
      }
      if (node.operator === "||") {
        stats.folds++;
        return leftConst.value ? node.left : node.right;
      }
    }
    const rightConst = getConstantValue(node.right);
    if (rightConst.ok) {
      if (node.operator === "||" && rightConst.value === false) {
        stats.folds++;
        return node.left;
      }
      if (node.operator === "&&" && rightConst.value === true) {
        stats.folds++;
        return node.left;
      }
    }
  }

  // 7. Fold Math.imul(a, b) and pure Math.* calls on constants (BLA MBA nests)
  if (
    node.type === "CallExpression" &&
    node.callee?.type === "MemberExpression" &&
    node.callee.object?.type === "Identifier" &&
    node.callee.object.name === "Math" &&
    node.callee.property?.type === "Identifier"
  ) {
    const method = node.callee.property.name;
    const pureMath = new Set(["imul", "abs", "floor", "ceil", "round", "trunc", "clz32", "min", "max"]);
    if (pureMath.has(method) && Array.isArray(node.arguments)) {
      const vals = node.arguments.map(getConstantValue);
      if (vals.every((v: { ok: boolean }) => v.ok)) {
        const res = (Math as any)[method](...vals.map((v: { value: any }) => v.value));
        if (typeof res === "number" && Number.isFinite(res)) {
          stats.folds++;
          return makeLiteral(res);
        }
      }
    }
  }

  // 8. Fold ConditionalExpression (const ? a : b) — collapses BLA >=9-chunk ternary strings!
  if (node.type === "ConditionalExpression") {
    const testVal = getConstantValue(node.test);
    if (testVal.ok) {
      stats.folds++;
      return testVal.value ? node.consequent : node.alternate;
    }
  }

  // 9. Prune dead IfStatement branches
  if (node.type === "IfStatement") {
    const testVal = getConstantValue(node.test);
    if (testVal.ok) {
      stats.pruned++;
      if (testVal.value) {
        return node.consequent.type === "BlockStatement" ? node.consequent.body : node.consequent;
      }
      if (!node.alternate) return null;
      return node.alternate.type === "BlockStatement" ? node.alternate.body : node.alternate;
    }
  }

  return node;
}

function getConstantValue(node: AstNode | null | undefined): { ok: boolean; value?: any } {
  if (!node) return { ok: false };
  if (node.type === "Literal") return { ok: true, value: node.value };
  if (node.type === "Identifier" && node.name === "undefined") return { ok: true, value: undefined };
  if (node.type === "UnaryExpression" && node.operator === "-" && node.argument?.type === "Literal" && typeof node.argument.value === "number") {
    return { ok: true, value: -node.argument.value };
  }
  return { ok: false };
}

function makeLiteral(value: any): AstNode {
  if (typeof value === "number" && value < 0) {
    return {
      type: "UnaryExpression",
      operator: "-",
      prefix: true,
      argument: { type: "Literal", value: -value, raw: String(-value) },
    };
  }
  return { type: "Literal", value, raw: JSON.stringify(value) };
}

function evalConstantUnary(node: AstNode): { ok: boolean; value?: any } {
  // Handle JSFuck-style ![] -> false, +[] -> 0
  if (node.argument?.type === "ArrayExpression" && node.argument.elements?.length === 0) {
    if (node.operator === "!") return { ok: true, value: false };
    if (node.operator === "+") return { ok: true, value: 0 };
  }
  const inner = getConstantValue(node.argument);
  if (!inner.ok) return { ok: false };
  switch (node.operator) {
    case "!": return { ok: true, value: !inner.value };
    case "~": return { ok: true, value: ~inner.value };
    case "+": return { ok: true, value: +inner.value };
    case "-": return typeof inner.value === "number" ? { ok: true, value: -inner.value } : { ok: false };
    case "typeof": return { ok: true, value: typeof inner.value };
    case "void": return { ok: true, value: undefined };
    default: return { ok: false };
  }
}

function evalConstantBinary(node: AstNode): { ok: boolean; value?: any } {
  const l = getConstantValue(node.left);
  const r = getConstantValue(node.right);
  if (!l.ok || !r.ok) return { ok: false };
  const a = l.value;
  const b = r.value;
  switch (node.operator) {
    case "+": return { ok: true, value: a + b };
    case "-": return { ok: true, value: a - b };
    case "*": return { ok: true, value: a * b };
    case "/": return b !== 0 ? { ok: true, value: a / b } : { ok: false };
    case "%": return b !== 0 ? { ok: true, value: a % b } : { ok: false };
    case "<<": return { ok: true, value: a << b };
    case ">>": return { ok: true, value: a >> b };
    case ">>>": return { ok: true, value: a >>> b };
    case "&": return { ok: true, value: a & b };
    case "|": return { ok: true, value: a | b };
    case "^": return { ok: true, value: a ^ b };
    case "===": return { ok: true, value: a === b };
    case "!==": return { ok: true, value: a !== b };
    case "==": return { ok: true, value: a == b };
    case "!=": return { ok: true, value: a != b };
    case "<": return { ok: true, value: a < b };
    case "<=": return { ok: true, value: a <= b };
    case ">": return { ok: true, value: a > b };
    case ">=": return { ok: true, value: a >= b };
    default: return { ok: false };
  }
}

/**
 * Recognizes BLA's O(1) number-theoretic opaque predicates:
 * - 7 * x * x - 1 !== y * y  (always true over integers, since -1 is non-residue mod 7)
 * - 7 * x * x - 1 === y * y  (always false)
 * - (x * (x + 1)) % 2 === 0  (always true for integers)
 * - (Math.imul(oddVar ^ evenConst, oddVar ^ evenConst) & 7) === 1 (always true: odd^2 ≡ 1 mod 8)
 * - (Math.imul(oddVar ^ evenConst, oddVar ^ evenConst) & 7) === 0 (always false)
 */
function evalOpaquePredicate(
  node: AstNode,
  oddVars: Set<string> = new Set()
): { ok: boolean; value?: boolean } {
  if (node.operator !== "===" && node.operator !== "!==" && node.operator !== "==" && node.operator !== "!=") {
    return { ok: false };
  }
  // Fast AST pre-filter to avoid O(N^2) generate() on large expressions
  const l = node.left;
  const r = node.right;
  const isOddSqCandidate =
    oddVars.size > 0 &&
    l?.type === "BinaryExpression" &&
    l.operator === "&" &&
    l.right?.type === "Literal" &&
    l.right.value === 7 &&
    l.left?.type === "CallExpression" &&
    r?.type === "Literal";
  const isMod2Candidate =
    l?.type === "BinaryExpression" &&
    l.operator === "%" &&
    l.right?.type === "Literal" &&
    l.right.value === 2 &&
    r?.type === "Literal" &&
    r.value === 0;
  const isQuadResCandidate =
    (l?.type === "BinaryExpression" && l.operator === "-" && l.right?.type === "Literal" && l.right.value === 1) ||
    (r?.type === "BinaryExpression" && r.operator === "-" && r.right?.type === "Literal" && r.right.value === 1);

  if (!isOddSqCandidate && !isMod2Candidate && !isQuadResCandidate) {
    return { ok: false };
  }

  let txt: string;
  try {
    txt = generate(node as any).replace(/\s+/g, "");
  } catch {
    return { ok: false };
  }
  // Odd-square mod 8: (Math.imul(v^c, v^c)&7) === 0|1  or  (Math.imul(v, v)&7) === 0|1
  const mOddSq = txt.match(
    /^\(?Math\.imul\(([A-Za-z_$]\w*)(?:\^(\d+))?,([A-Za-z_$]\w*)(?:\^(\d+))?\)&7\)?(===?|!==?)(\d+)$/
  );
  if (mOddSq && mOddSq[1] === mOddSq[3] && mOddSq[2] === mOddSq[4] && oddVars.has(mOddSq[1])) {
    const xorConst = mOddSq[2] ? Number(mOddSq[2]) : 0;
    const rhs = Number(mOddSq[6]);
    const isEq = mOddSq[5].startsWith("=");
    // If xorConst is even, oddVar ^ xorConst is odd -> square & 7 === 1
    if ((xorConst & 1) === 0) {
      const actual = 1;
      return { ok: true, value: isEq ? actual === rhs : actual !== rhs };
    }
    // If xorConst is odd, oddVar ^ xorConst is even -> square & 7 is 0 or 4 (never 1, 2, 3, 5, 6, 7)
    if (rhs !== 0 && rhs !== 4) {
      return { ok: true, value: !isEq };
    }
  }
  // 7*x*x-1 !== y*y  or  (7*x*x-1)%7 === ...
  if (/^7\*(\w+)\*\1-1!==?(\w+)\*\2$/.test(txt) || /^(\w+)\*\1!==?7\*(\w+)\*\2-1$/.test(txt)) {
    return { ok: true, value: true };
  }
  if (/^7\*(\w+)\*\1-1===?(\w+)\*\2$/.test(txt) || /^(\w+)\*\1===?7\*(\w+)\*\2-1$/.test(txt)) {
    return { ok: true, value: false };
  }
  if (/^\(?(\w+)\*\(\1\+1\)\)?%2===?0$/.test(txt)) {
    return { ok: true, value: true };
  }
  if (/^\(?(\w+)\*\(\1\+1\)\)?%2!==?0$/.test(txt)) {
    return { ok: true, value: false };
  }
  return { ok: false };
}

function isDiscardedChurnCall(expr: AstNode | null | undefined, churnFns: Set<string>): boolean {
  if (!expr || churnFns.size === 0) return false;
  // Pattern 1: typeof churnFn === "function" && churnFn(constNum)
  if (
    expr.type === "LogicalExpression" &&
    expr.operator === "&&" &&
    expr.right?.type === "CallExpression" &&
    expr.right.callee?.type === "Identifier" &&
    churnFns.has(expr.right.callee.name)
  ) {
    return true;
  }
  // Pattern 2: direct discarded call churnFn(constNum)
  if (
    expr.type === "CallExpression" &&
    expr.callee?.type === "Identifier" &&
    churnFns.has(expr.callee.name)
  ) {
    return true;
  }
  return false;
}

/**
 * Identifies BLA shadow-heap churn functions (`shields/runtime/memory-diff-shield.js`)
 * that only mutate a `stateRingBuffer*` object (`rollingMask` + `splitShareA` + `diffEnvelope`).
 */
function findBlaShadowHeapChurnFunctions(ast: AstNode): Set<string> {
  const fns = new Set<string>();
  if (ast.type !== "Program" || !Array.isArray(ast.body)) return fns;
  for (const stmt of ast.body) {
    if (stmt.type === "FunctionDeclaration" && stmt.id?.name) {
      let txt: string;
      try {
        txt = generate(stmt as any);
      } catch {
        continue;
      }
      if (
        txt.includes("rollingMask") &&
        txt.includes("splitShareA") &&
        txt.includes("diffEnvelope")
      ) {
        fns.add(stmt.id.name);
      }
    }
  }
  return fns;
}

/**
 * Finds local `const <v> = (<oddInt> ^ (... << k)) >>> 0` variables whose LSB is
 * mathematically guaranteed to be 1 (always odd).
 */
function findProvenOddVariables(ast: AstNode): Set<string> {
  const oddVars = new Set<string>();
  const walk = (node: any): void => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      for (const n of node) walk(n);
      return;
    }
    if (
      node.type === "VariableDeclarator" &&
      node.id?.type === "Identifier" &&
      node.init?.type === "BinaryExpression" &&
      node.init.operator === ">>>" &&
      node.init.right?.type === "Literal" &&
      node.init.right.value === 0
    ) {
      let txt: string;
      try {
        txt = generate(node.init as any).replace(/\s+/g, "");
      } catch {
        txt = "";
      }
      // Matches (<oddConst> ^ (... << 8 ... : 0)) >>> 0  (LSB of oddConst is 1, shifted expr has LSB 0)
      const m = txt.match(/^\(?(\d+)\^[\s\S]*<<\d+[\s\S]*\)?>>>0$/);
      if (m && (Number(m[1]) & 1) === 1) {
        oddVars.add(node.id.name);
      }
    }
    for (const k of Object.keys(node)) {
      if (k === "type" || k === "start" || k === "end") continue;
      walk(node[k]);
    }
  };
  walk(ast);
  return oddVars;
}

/**
 * Removes unused local `const _frameSeed... = ...;` declarations inside function bodies
 * after all opaque predicates referencing them have been folded away.
 */
function pruneUnusedFrameSeeds(ast: AstNode, oddVars: Set<string>): number {
  if (oddVars.size === 0) return 0;
  let removed = 0;

  const countRefs = (node: any, targetName: string): number => {
    if (!node || typeof node !== "object") return 0;
    if (Array.isArray(node)) return node.reduce((s, n) => s + countRefs(n, targetName), 0);
    let c = node.type === "Identifier" && node.name === targetName ? 1 : 0;
    for (const k of Object.keys(node)) {
      if (k === "type" || k === "start" || k === "end") continue;
      c += countRefs(node[k], targetName);
    }
    return c;
  };

  const walkBlocks = (node: any): void => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      for (const n of node) walkBlocks(n);
      return;
    }
    if (node.type === "BlockStatement" && Array.isArray(node.body)) {
      node.body = node.body.filter((stmt: AstNode) => {
        if (
          stmt.type === "VariableDeclaration" &&
          stmt.declarations?.length === 1 &&
          stmt.declarations[0].id?.type === "Identifier" &&
          oddVars.has(stmt.declarations[0].id.name)
        ) {
          const name = stmt.declarations[0].id.name;
          // Count references in the entire block: 1 means ONLY the declaration itself!
          if (countRefs(node, name) === 1) {
            removed++;
            return false;
          }
        }
        return true;
      });
    }
    for (const k of Object.keys(node)) {
      if (k === "type" || k === "start" || k === "end") continue;
      walkBlocks(node[k]);
    }
  };

  walkBlocks(ast);
  return removed;
}

function isAntiDebugCall(expr: AstNode | null | undefined): boolean {
  if (!expr || expr.type !== "CallExpression") return false;
  // Fast pre-check: only inspect CallExpressions targeting Function, setInterval, or .constructor(...)
  const callee = expr.callee;
  const couldBeTrap =
    (callee?.type === "CallExpression" &&
      (callee.callee?.name === "Function" ||
        (callee.callee?.type === "MemberExpression" && callee.callee.property?.name === "constructor"))) ||
    (callee?.type === "Identifier" && callee.name === "setInterval");
  if (!couldBeTrap) return false;
  let txt: string;
  try {
    txt = generate(expr as any);
  } catch {
    return false;
  }
  return (
    /Function\s*\(\s*["']debugger["']\s*\)/.test(txt) ||
    /\.constructor\s*\(\s*["']debugger["']\s*\)/.test(txt) ||
    /setInterval\s*\([^)]*debugger[^)]*\)/.test(txt)
  );
}

function isBlaSealOrDecoyStatement(node: AstNode): boolean {
  // Fast AST pre-check: only inspect CallExpression statements with small argument lists
  const expr = node.expression;
  if (!expr || expr.type !== "CallExpression") return false;
  const calleeName =
    expr.callee?.type === "Identifier"
      ? expr.callee.name
      : expr.callee?.type === "MemberExpression" && expr.callee.property?.type === "Identifier"
        ? expr.callee.property.name
        : "";
  if (
    calleeName === "BLA_BIND_SCOPE_CHECK" ||
    /^\$00_AAA_enclave_/.test(calleeName)
  ) {
    return true;
  }
  // Check if any direct literal argument contains a known seal/enclave marker
  for (const arg of expr.arguments ?? []) {
    if (arg?.type === "Literal" && typeof arg.value === "string") {
      if (
        arg.value.includes("integrity binding mismatch") ||
        arg.value.includes("SIGSEGV_ENCLAVE_EPC_PAGE_FAULT") ||
        /scn1-[0-9a-f]{8,}/.test(arg.value)
      ) {
        return true;
      }
    }
  }
  return false;
}

function isBlaDecoyDeclaration(node: AstNode): boolean {
  if (node.type === "FunctionDeclaration" && node.id?.name) {
    if (/^(\$00_AAA_enclave_|_bla_|__bla_|enclave_attest)/i.test(node.id.name)) {
      return true;
    }
  }
  if (node.type === "VariableDeclaration" && Array.isArray(node.declarations)) {
    const allDecoy = node.declarations.every(
      (d: AstNode) =>
        d.id?.type === "Identifier" &&
        /^(\$00_AAA_enclave_|_bla_|__bla_|enclave_attest|BLA_BIND_SCOPE)/i.test(d.id.name)
    );
    if (allDecoy && node.declarations.length > 0) return true;
  }
  return false;
}

/**
 * Unrolls classic obfuscator.io control-flow flattening:
 *   var _seq = "2|0|1".split("|"), _idx = 0;
 *   while (true) { switch (_seq[_idx++]) { case "0": ...; continue; ... } break; }
 */
function tryUnrollCffPair(decl: AstNode, loop: AstNode): AstNode[] | null {
  if (decl.type !== "VariableDeclaration" || loop.type !== "WhileStatement") return null;
  const testVal = getConstantValue(loop.test);
  if (!testVal.ok || !testVal.value) return null;

  let seqName: string | null = null;
  let order: string[] | null = null;
  for (const d of decl.declarations ?? []) {
    if (
      d.id?.type === "Identifier" &&
      d.init?.type === "CallExpression" &&
      d.init.callee?.type === "MemberExpression" &&
      d.init.callee.property?.name === "split" &&
      d.init.callee.object?.type === "Literal" &&
      typeof d.init.callee.object.value === "string" &&
      d.init.arguments?.[0]?.type === "Literal" &&
      d.init.arguments[0].value === "|"
    ) {
      seqName = d.id.name;
      order = d.init.callee.object.value.split("|");
    }
  }
  if (!seqName || !order || order.length === 0) return null;

  const bodyStmts = loop.body?.type === "BlockStatement" ? loop.body.body : [loop.body];
  const sw = bodyStmts.find((s: AstNode) => s?.type === "SwitchStatement");
  if (!sw) return null;

  const caseMap = new Map<string, AstNode[]>();
  for (const c of sw.cases ?? []) {
    if (c.test?.type === "Literal") {
      const stmts = (c.consequent ?? []).filter(
        (s: AstNode) => s.type !== "ContinueStatement" && s.type !== "BreakStatement"
      );
      caseMap.set(String(c.test.value), stmts);
    }
  }

  const out: AstNode[] = [];
  for (const key of order) {
    const stmts = caseMap.get(key);
    if (!stmts) return null;
    out.push(...stmts);
  }
  return out;
}

/**
 * Discovers BLA runtime parity-seed variables (e.g. `var runtimeSeed... = ...`)
 * that are tested in `(seed & 1) === 0` / `(seed & 1) !== 0` >= 3 times,
 * evaluates the pure top-level preamble up to the seed declaration in a 100ms
 * zero-I/O VM, and substitutes the constant numeric seed value across the AST.
 */
function tryResolveBlaRuntimeSeeds(ast: AstNode): { count: number; names: string[] } {
  if (ast.type !== "Program" || !Array.isArray(ast.body)) return { count: 0, names: [] };

  // Count how many times each identifier is used in `(ident & 1)`
  const parityUses = new Map<string, number>();
  const scanParity = (node: any): void => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      for (const n of node) scanParity(n);
      return;
    }
    if (
      node.type === "BinaryExpression" &&
      node.operator === "&" &&
      node.left?.type === "Identifier" &&
      node.right?.type === "Literal" &&
      node.right.value === 1
    ) {
      parityUses.set(node.left.name, (parityUses.get(node.left.name) ?? 0) + 1);
    }
    for (const k of Object.keys(node)) {
      if (k === "type" || k === "start" || k === "end") continue;
      scanParity(node[k]);
    }
  };
  scanParity(ast);

  const candidateSeeds = [...parityUses.entries()]
    .filter(([, cnt]) => cnt >= 3)
    .map(([name]) => name);

  if (candidateSeeds.length === 0) return { count: 0, names: [] };

  // Find the top-level declaration index of each candidate seed (must appear in preamble)
  let maxDeclIdx = -1;
  const declaredSeeds = new Set<string>();
  for (let i = 0; i < Math.min(ast.body.length, 25); i++) {
    const stmt = ast.body[i];
    if (stmt.type === "VariableDeclaration") {
      for (const d of stmt.declarations ?? []) {
        if (d.id?.type === "Identifier" && candidateSeeds.includes(d.id.name)) {
          declaredSeeds.add(d.id.name);
          if (i > maxDeclIdx) maxDeclIdx = i;
        }
      }
    }
  }
  if (declaredSeeds.size === 0 || maxDeclIdx < 0) return { count: 0, names: [] };

  // Evaluate ONLY the pure preamble statements [0..maxDeclIdx] plus hoisted FunctionDeclarations
  // transitively referenced by those preamble statements (prevents executing decoy/tarpit loops)
  const basePreamble = ast.body
    .slice(0, maxDeclIdx + 1)
    .filter((s: AstNode) => s.type === "VariableDeclaration" || s.type === "FunctionDeclaration");
  const allTailFns = ast.body
    .slice(maxDeclIdx + 1)
    .filter((s: AstNode) => s.type === "FunctionDeclaration" && s.id?.name);
  const includedFns = new Set<AstNode>();
  let frontierCode = basePreamble.map((n: AstNode) => generate(n as any)).join("\n");
  for (let hop = 0; hop < 3; hop++) {
    let addedCode = "";
    for (const fn of allTailFns) {
      if (!includedFns.has(fn) && frontierCode.includes(fn.id.name)) {
        includedFns.add(fn);
        addedCode += "\n" + generate(fn as any);
      }
    }
    if (!addedCode) break;
    frontierCode += addedCode;
    if (frontierCode.length > 48 * 1024) break;
  }
  const baseCode = basePreamble.map((n: AstNode) => generate(n as any)).join("\n");
  const preambleCode = [
    ...[...includedFns].map((n: AstNode) => generate(n as any)),
    baseCode,
  ].join("\n");
  // Safety cap: never VM-eval giant preambles (> 48 KiB)
  if (preambleCode.length > 48 * 1024) return { count: 0, names: [] };

  const sandbox = vm.createContext({
    Uint32Array,
    Int32Array,
    Uint8Array,
    Array,
    Object,
    Math,
    Number,
    String,
    Boolean,
    parseInt,
    isNaN,
    isFinite,
  });

  try {
    vm.runInContext(preambleCode, sandbox, { timeout: 100 });
  } catch {
    return { count: 0, names: [] };
  }

  const resolved = new Map<string, number>();
  for (const name of declaredSeeds) {
    const v = (sandbox as Record<string, unknown>)[name];
    if (typeof v === "number" && Number.isFinite(v)) {
      resolved.set(name, v);
    }
  }
  if (resolved.size === 0) return { count: 0, names: [] };

  // Substitute references to resolved seed variables with their constant literal values
  let substituted = 0;
  const subst = (node: any, parent?: any, parentKey?: string): any => {
    if (!node || typeof node !== "object") return node;
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) node[i] = subst(node[i], node, String(i));
      return node;
    }

    // Do not replace declaration identifiers, property keys, or assignment targets
    if (node.type === "Identifier" && resolved.has(node.name)) {
      const isDeclId = parent?.type === "VariableDeclarator" && parentKey === "id";
      const isParam = parent?.type === "FunctionDeclaration" || parent?.type === "FunctionExpression";
      const isPropKey = parent?.type === "Property" && parentKey === "key" && !parent.computed;
      const isMemberProp = parent?.type === "MemberExpression" && parentKey === "property" && !parent.computed;
      const isAssignLhs = parent?.type === "AssignmentExpression" && parentKey === "left";
      if (!isDeclId && !isParam && !isPropKey && !isMemberProp && !isAssignLhs) {
        substituted++;
        return makeLiteral(resolved.get(node.name)!);
      }
    }

    for (const k of Object.keys(node)) {
      if (k === "type" || k === "start" || k === "end") continue;
      node[k] = subst(node[k], node, k);
    }
    return node;
  };

  subst(ast);
  return { count: substituted, names: [...resolved.keys()] };
}

/**
 * Top-level reachability pruner: keeps all side-effecting statements (ExpressionStatements,
 * exports, imports, etc.) and transitively keeps every top-level declaration they reference.
 * Drops unreferenced BLA decoy functions, corpus arrays, and dead state ring buffers.
 */
function pruneUnreachableTopLevel(ast: AstNode, seedNames: Set<string>): number {
  if (ast.type !== "Program" || !Array.isArray(ast.body)) return 0;

  const declMap = new Map<string, AstNode[]>();
  const roots: AstNode[] = [];

  for (const stmt of ast.body) {
    if (stmt.type === "FunctionDeclaration" && stmt.id?.name) {
      const arr = declMap.get(stmt.id.name) ?? [];
      arr.push(stmt);
      declMap.set(stmt.id.name, arr);
      continue;
    }
    if (stmt.type === "VariableDeclaration" && Array.isArray(stmt.declarations)) {
      const names = stmt.declarations
        .map((d: AstNode) => (d.id?.type === "Identifier" ? d.id.name : null))
        .filter(Boolean) as string[];
      // Treat pure-looking declarations (or known seed/BLA preamble vars) as prunable unless referenced
      const isPureOrBla = stmt.declarations.every((d: AstNode) => {
        if (!d.init) return true;
        if (d.id?.type === "Identifier" && seedNames.has(d.id.name)) return true;
        const t = d.init.type;
        if (
          t === "Literal" ||
          t === "ArrayExpression" ||
          t === "ObjectExpression" ||
          t === "FunctionExpression" ||
          t === "ArrowFunctionExpression" ||
          t === "BinaryExpression" ||
          t === "UnaryExpression" ||
          t === "NewExpression"
        ) {
          return true;
        }
        // Object.freeze(...) or pure BLA helper calls like _deriveContainmentCorpusDigest_0901(0) or IIFE _initRuntimeContextCursor...
        if (t === "CallExpression") {
          const txt = generate(d.init as any);
          if (
            txt.startsWith("Object.freeze(") ||
            txt.includes("_deriveContainmentCorpusDigest") ||
            txt.includes("_initRuntimeContextCursor") ||
            txt.includes("computeNestedShard") ||
            txt.includes("enclave") ||
            txt.includes("attestation")
          ) {
            return true;
          }
        }
        return false;
      });

      if (names.length > 0 && isPureOrBla) {
        for (const n of names) {
          const arr = declMap.get(n) ?? [];
          arr.push(stmt);
          declMap.set(n, arr);
        }
        continue;
      }
    }
    roots.push(stmt);
  }

  // If there are no roots (e.g. a library file with only declarations), don't prune everything
  if (roots.length === 0) return 0;

  const liveStmts = new Set<AstNode>(roots);
  const queue: AstNode[] = [...roots];
  const visitedNames = new Set<string>();

  const collectIds = (node: any, out: Set<string>): void => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      for (const n of node) collectIds(n, out);
      return;
    }
    if (node.type === "Identifier" && node.name) {
      out.add(node.name);
    }
    for (const k of Object.keys(node)) {
      if (k === "type" || k === "start" || k === "end") continue;
      collectIds(node[k], out);
    }
  };

  while (queue.length > 0) {
    const cur = queue.shift()!;
    const ids = new Set<string>();
    collectIds(cur, ids);
    for (const id of ids) {
      if (visitedNames.has(id)) continue;
      visitedNames.add(id);
      const decls = declMap.get(id);
      if (decls) {
        for (const d of decls) {
          if (!liveStmts.has(d)) {
            liveStmts.add(d);
            queue.push(d);
          }
        }
      }
    }
  }

  const before = ast.body.length;
  ast.body = ast.body.filter((s: AstNode) => liveStmts.has(s));
  return before - ast.body.length;
}
