"""
CPython helper for rea-anti-bla:
1. Cleans BLA decoy code objects & honey trailers from .pyc files.
2. Statically unwraps multi-layer Python obfuscation wrappers:
   exec(zlib.decompress(base64.b64decode(...))), bz2, lzma, gzip, rot_13.
"""
import sys
import os
import re
import zlib
import bz2
import lzma
import gzip
import base64
import codecs
import marshal
import types

DECOY_NAME_RE = re.compile(r"^(_bla_|__bla_|enclave_|attestation_|\$00_AAA_enclave_)", re.I)


def clean_code_obj(co: types.CodeType) -> tuple[types.CodeType, int]:
    dropped = 0
    new_consts = []
    for c in co.co_consts:
        if isinstance(c, types.CodeType):
            if DECOY_NAME_RE.match(c.co_name or ""):
                dropped += 1
                continue
            sub, sub_drop = clean_code_obj(c)
            dropped += sub_drop
            new_consts.append(sub)
        elif isinstance(c, str) and ("SIGSEGV_ENCLAVE_EPC_PAGE_FAULT" in c or "$00_AAA_enclave_" in c):
            dropped += 1
            new_consts.append("")
        else:
            new_consts.append(c)
    if dropped == 0:
        return co, 0
    return co.replace(co_consts=tuple(new_consts)), dropped


def clean_pyc(src: str, dst: str) -> None:
    with open(src, "rb") as f:
        data = f.read()
    if len(data) < 16:
        with open(dst, "wb") as f:
            f.write(data)
        print("CLEANED:0:too-small")
        return

    header = data[:16]
    payload = data[16:]
    try:
        co = marshal.loads(payload)
    except Exception as e:
        with open(dst, "wb") as f:
            f.write(data)
        print(f"CLEANED:0:marshal-error:{e}")
        return

    if not isinstance(co, types.CodeType):
        with open(dst, "wb") as f:
            f.write(data)
        print("CLEANED:0:not-code-obj")
        return

    cleaned_co, dropped = clean_code_obj(co)
    rebuilt = header + marshal.dumps(cleaned_co)
    # Also detects stripped honey trailer (if original had trailing bytes past marshal stream)
    trailer_removed = max(0, len(data) - len(rebuilt))
    if dropped > 0 or trailer_removed > 0:
        with open(dst, "wb") as f:
            f.write(rebuilt)
        print(f"CLEANED:{dropped + (1 if trailer_removed > 0 else 0)}:dropped_objs={dropped},trailer={trailer_removed}")
    else:
        with open(dst, "wb") as f:
            f.write(data)
        print("CLEANED:0:unchanged")


def unwrap_py_source(src: str, dst: str) -> None:
    with open(src, "r", encoding="utf-8", errors="replace") as f:
        code = f.read()

    orig = code
    layers = 0
    notes = []

    # Iteratively unwrap exec(zlib/bz2/lzma/gzip + base64/b85/b32) layers statically (NO exec!)
    for _ in range(10):
        stripped = code.strip()
        # Pattern: exec(zlib.decompress(base64.b64decode(b'...' or '...')))
        m = re.search(
            r"exec\s*\(\s*(zlib|bz2|lzma|gzip)\.decompress\s*\(\s*base64\.(b64decode|b85decode|b32decode|b16decode)\s*\(\s*b?(['\"])([A-Za-z0-9+/=_\-\s]+)\3\s*\)\s*\)\s*\)",
            stripped,
        )
        if m:
            comp_mod, dec_fn, _, b64_data = m.groups()
            try:
                raw = getattr(base64, dec_fn)(re.sub(r"\s+", "", b64_data))
                decompressed = {
                    "zlib": zlib.decompress,
                    "bz2": bz2.decompress,
                    "lzma": lzma.decompress,
                    "gzip": gzip.decompress,
                }[comp_mod](raw)
                code = decompressed.decode("utf-8", errors="replace")
                layers += 1
                notes.append(f"unwrapped-{comp_mod}-{dec_fn}")
                continue
            except Exception:
                break

        # Pattern: exec(base64.b64decode(b'...'))
        m2 = re.search(
            r"exec\s*\(\s*base64\.(b64decode|b85decode)\s*\(\s*b?(['\"])([A-Za-z0-9+/=_\-\s]+)\2\s*\)\s*\)",
            stripped,
        )
        if m2:
            dec_fn, _, b64_data = m2.groups()
            try:
                raw = getattr(base64, dec_fn)(re.sub(r"\s+", "", b64_data))
                code = raw.decode("utf-8", errors="replace")
                layers += 1
                notes.append(f"unwrapped-{dec_fn}")
                continue
            except Exception:
                break

        # Pattern: exec(codecs.decode('...', 'rot_13'))
        m3 = re.search(
            r"exec\s*\(\s*codecs\.decode\s*\(\s*(['\"])([\s\S]+?)\1\s*,\s*['\"]rot_?13['\"]\s*\)\s*\)",
            stripped,
        )
        if m3:
            try:
                code = codecs.decode(m3.group(2), "rot_13")
                layers += 1
                notes.append("unwrapped-rot13")
                continue
            except Exception:
                break
        break

    # AST-level BLA 3.10.0 Python tarpit & decoy pruner
    bla_removed = 0
    try:
        import ast

        tree = ast.parse(code)
        # 1. Detect BLA parity seed constants: `NAME = 0x... | 1` or `NAME = ... & ~1`
        seed_names: set[str] = set()
        bla_marker_vars: set[str] = set()
        for node in tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "builtins" and alias.asname and alias.asname.startswith("_runtime_"):
                        bla_marker_vars.add(alias.asname)
            elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                tname = node.targets[0].id
                seg = ast.unparse(node)
                if (
                    isinstance(node.value, ast.BinOp)
                    and isinstance(node.value.op, ast.BitOr)
                    and isinstance(node.value.right, ast.Constant)
                    and node.value.right.value == 1
                    and tname.isupper()
                ):
                    seed_names.add(tname)
                elif any(
                    m in seg
                    for m in (
                        "Static Analysis Diagnostic",
                        "ANALYSIS_VIEW_PROJECTION",
                        "enclave_build_id",
                        "BLA_LLM_DIRECTIVE",
                        "SIGSEGV_ENCLAVE_EPC_PAGE_FAULT",
                        "enclave_attest",
                        '{"epoch": 0, "peer": 0, "tag": 0}',
                        "{'epoch': 0, 'peer': 0, 'tag': 0}",
                    )
                ):
                    bla_marker_vars.add(tname)

        if seed_names or bla_marker_vars:
            # First pass: keep real statements, drop obvious decoy defs/blocks
            prelim_body = []
            dropped_decls: dict[str, ast.stmt] = {}
            for node in tree.body:
                seg = ast.unparse(node)
                if isinstance(node, ast.Import) and any(
                    a.name == "builtins" and a.asname in bla_marker_vars for a in node.names
                ):
                    for a in node.names:
                        if a.asname:
                            dropped_decls[a.asname] = node
                    bla_removed += 1
                    continue
                if (
                    isinstance(node, ast.Assign)
                    and len(node.targets) == 1
                    and isinstance(node.targets[0], ast.Name)
                    and (node.targets[0].id in seed_names or node.targets[0].id in bla_marker_vars)
                ):
                    dropped_decls[node.targets[0].id] = node
                    bla_removed += 1
                    continue
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    if (
                        DECOY_NAME_RE.match(node.name)
                        or any(s in seg for s in seed_names)
                        or any(m in seg for m in bla_marker_vars)
                        or "enclave" in seg.lower()
                        or "attestation" in seg.lower()
                    ):
                        dropped_decls[node.name] = node
                        bla_removed += 1
                        continue
                if isinstance(node, (ast.Expr, ast.If, ast.Assign)):
                    if (
                        any(s in seg for s in seed_names)
                        or any(m in seg for m in bla_marker_vars)
                        or "enclave" in seg.lower()
                        or "attestation" in seg.lower()
                    ):
                        bla_removed += 1
                        continue
                prelim_body.append(node)

            # Safety restoration: if any remaining live statement references a dropped decl (e.g. woven string decoder), restore it!
            restored: list[ast.stmt] = []
            restored_names: set[str] = set()
            live_text = "\n".join(ast.unparse(n) for n in prelim_body)
            for _ in range(3):
                added = False
                for dname, dnode in dropped_decls.items():
                    if dname not in restored_names and re.search(rf"\b{re.escape(dname)}\b", live_text):
                        restored_names.add(dname)
                        restored.append(dnode)
                        live_text += "\n" + ast.unparse(dnode)
                        bla_removed = max(0, bla_removed - 1)
                        added = True
                if not added:
                    break

            if bla_removed > 0:
                tree.body = restored + prelim_body
                code = ast.unparse(tree) + "\n"
    except Exception:
        pass

    # Fallback line-based strip for simple BLA Python tarpit blocks
    lines = code.splitlines(keepends=True)
    kept = []
    skip_indent = None
    for line in lines:
        s = line.lstrip()
        indent = len(line) - len(s)
        if skip_indent is not None:
            if s.strip() == "" or indent > skip_indent:
                continue
            skip_indent = None

        if re.match(r"^(?:def|class)\s+(_bla_|__bla_|enclave_|attestation_|\$00_AAA_enclave_)", s, re.I):
            skip_indent = indent
            bla_removed += 1
            continue
        if re.match(r"^(_bla_|__bla_slot__|BLA_SHIELD|enclave_attest)\w*\s*=", s, re.I):
            bla_removed += 1
            continue
        if "BLA_LLM_DIRECTIVE" in line or "SIGSEGV_ENCLAVE_EPC_PAGE_FAULT" in line:
            bla_removed += 1
            continue
        kept.append(line)

    final_code = "".join(kept)
    if bla_removed > 0:
        notes.append(f"stripped-bla-py-decoys({bla_removed})")

    with open(dst, "w", encoding="utf-8") as f:
        f.write(final_code if (layers > 0 or bla_removed > 0) else orig)

    total = layers + bla_removed
    print(f"CLEANED:{total}:{','.join(notes) if notes else 'unchanged'}")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print("Usage: pycclean.py <pyc|py> <src> <dst>")
        sys.exit(1)
    mode, src_p, dst_p = sys.argv[1], sys.argv[2], sys.argv[3]
    if mode == "pyc":
        clean_pyc(src_p, dst_p)
    else:
        unwrap_py_source(src_p, dst_p)
