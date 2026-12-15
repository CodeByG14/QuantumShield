"""AST and Tree-sitter source-code discovery with local data-flow resolution.

Supports Python (via stdlib ``ast`` + ``tokenize``) and Java, JavaScript/JSX,
and TypeScript/TSX (via Tree-sitter) with intra-file constant/variable
propagation, import-alias tracking, and key-usage role inference.
"""

from __future__ import annotations

import ast
import io
import re
import tokenize
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

import tree_sitter_java
import tree_sitter_javascript
import tree_sitter_typescript
from tree_sitter import Language as TSLLanguage, Node, Parser

from quantumshield.common.models import (
    Confidence,
    CryptoRole,
    DetectionMethod,
    Evidence,
    EvidenceType,
)
from quantumshield.discovery.curves import normalize_curve
from quantumshield.discovery.rules import Language


@dataclass
class AstHit:
    rule_id: str
    algorithm: str
    variant: str | None
    key_size: int | None
    curve: str | None
    role: CryptoRole
    evidence: Evidence
    from_call_rule: bool = True


_HASH_VARIANTS = {
    "md5": ("MD5", "MD5"),
    "sha1": ("SHA-1", "SHA-1"),
    "sha224": ("SHA-224", "SHA-224"),
    "sha256": ("SHA-256", "SHA-256"),
    "sha384": ("SHA-384", "SHA-384"),
    "sha512": ("SHA-512", "SHA-512"),
    "sha3256": ("SHA-3", "SHA3-256"),
    "sha3384": ("SHA-3", "SHA3-384"),
    "sha3512": ("SHA-3", "SHA3-512"),
}

_JWT_ALGS: dict[str, tuple[str, str, CryptoRole]] = {
    "RS256": ("RSA", "RS256", CryptoRole.SIGNATURE),
    "RS384": ("RSA", "RS384", CryptoRole.SIGNATURE),
    "RS512": ("RSA", "RS512", CryptoRole.SIGNATURE),
    "PS256": ("RSA", "PS256", CryptoRole.SIGNATURE),
    "PS384": ("RSA", "PS384", CryptoRole.SIGNATURE),
    "PS512": ("RSA", "PS512", CryptoRole.SIGNATURE),
    "ES256": ("ECDSA", "ES256", CryptoRole.SIGNATURE),
    "ES384": ("ECDSA", "ES384", CryptoRole.SIGNATURE),
    "ES512": ("ECDSA", "ES512", CryptoRole.SIGNATURE),
    "ES256K": ("ECDSA", "ES256K", CryptoRole.SIGNATURE),
    "EDDSA": ("EdDSA", "EdDSA", CryptoRole.SIGNATURE),
    "HS256": ("SHA-256", "HS256", CryptoRole.MAC),
    "HS384": ("SHA-384", "HS384", CryptoRole.MAC),
    "HS512": ("SHA-512", "HS512", CryptoRole.MAC),
}

_CURVE_NAME_RE = re.compile(
    r"(secp(?:192|224|256|384|521)[rk]1|prime(?:192|224|256)v1|P-(?:192|224|256|384|521)|nistp(?:256|384|521)|Ed25519|Ed448|X25519|X448)",
    re.IGNORECASE,
)

_DYNAMIC_NAME_RE = re.compile(r"(ALGORITHM|CIPHER|HASH|CRYPTO)", re.IGNORECASE)


def _norm_token(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.casefold())


def _hash_from_name(raw: str) -> tuple[str, str] | None:
    return _HASH_VARIANTS.get(_norm_token(raw))


def _make_evidence(
    *,
    rel_path: str,
    line_start: int,
    line_end: int,
    evidence_type: EvidenceType,
    rule_id: str,
    excerpt: str,
    confidence: Confidence,
    source_context: str,
    detection_method: DetectionMethod = DetectionMethod.AST,
    extra_metadata: dict[str, str] | None = None,
) -> Evidence:
    metadata = {"source_context": source_context}
    if extra_metadata:
        metadata.update(extra_metadata)
    return Evidence(
        file_path=rel_path,
        line_start=line_start,
        line_end=max(line_start, line_end),
        evidence_type=evidence_type,
        detection_method=detection_method,
        rule_id=rule_id,
        excerpt=excerpt,
        confidence=confidence,
        metadata=metadata,
    )


def _dynamic_hit(
    *,
    rel_path: str,
    line_start: int,
    line_end: int,
    rule_id: str,
    excerpt: str,
    source_context: str,
    detection_method: DetectionMethod = DetectionMethod.AST,
) -> AstHit:
    return AstHit(
        rule_id=rule_id,
        algorithm="unknown",
        variant=None,
        key_size=None,
        curve=None,
        role=CryptoRole.UNDETERMINED,
        from_call_rule=False,
        evidence=_make_evidence(
            rel_path=rel_path,
            line_start=line_start,
            line_end=line_end,
            evidence_type=EvidenceType.DYNAMIC_SELECTION,
            rule_id=rule_id,
            excerpt=excerpt,
            confidence=Confidence.MEDIUM,
            source_context=source_context,
            detection_method=detection_method,
            extra_metadata={
                "heuristic": "true",
                "selection_source": "variable-or-configuration",
            },
        ),
    )


def _resolve_aes_size(raw: str) -> int | None:
    match = re.search(r"AES[-_]?(128|192|256)(?!\d)", raw, re.IGNORECASE)
    return int(match.group(1)) if match else None


def _parse_cipher_string(raw: str) -> tuple[str, str | None, int | None, CryptoRole] | None:
    upper = raw.upper()
    if upper.startswith("RSA"):
        return ("RSA", None, None, CryptoRole.KEY_ESTABLISHMENT)
    if upper.startswith("AES"):
        size = _resolve_aes_size(raw)
        return ("AES", f"AES-{size}" if size else None, size, CryptoRole.SYMMETRIC_ENCRYPTION)
    if upper.startswith("CHACHA20"):
        return ("ChaCha20", "ChaCha20-Poly1305" if "POLY1305" in upper else "ChaCha20", None, CryptoRole.SYMMETRIC_ENCRYPTION)
    if upper.startswith(("DESEDE", "3DES", "TRIPLE-DES")):
        return ("3DES", "3DES", 168, CryptoRole.SYMMETRIC_ENCRYPTION)
    if upper == "DES" or upper.startswith("DES/"):
        return ("DES", "DES", 56, CryptoRole.SYMMETRIC_ENCRYPTION)
    if upper.startswith(("RC4", "ARCFOUR")):
        return ("RC4", "RC4", None, CryptoRole.SYMMETRIC_ENCRYPTION)
    return None


# ---------------------------------------------------------------------------
# Python AST + tokenize analyzer
# ---------------------------------------------------------------------------


def _python_ast_comment_spans(text: str, tree: ast.Module | None) -> list[list[tuple[int, int]]]:
    lines = text.split("\n")
    spans: list[list[tuple[int, int]]] = [[] for _ in lines]
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type == tokenize.COMMENT:
                row = token.start[0] - 1
                if 0 <= row < len(spans):
                    spans[row].append((token.start[1], token.end[1]))
    except (tokenize.TokenError, IndentationError):
        pass

    if tree is not None:
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                if (
                    node.body
                    and isinstance(node.body[0], ast.Expr)
                    and isinstance(node.body[0].value, ast.Constant)
                    and isinstance(node.body[0].value.value, str)
                ):
                    doc = node.body[0].value
                    start_row = doc.lineno - 1
                    end_row = (doc.end_lineno or doc.lineno) - 1
                    for row in range(max(0, start_row), min(len(spans), end_row + 1)):
                        col_s = doc.col_offset if row == start_row else 0
                        col_e = doc.end_col_offset if (row == end_row and doc.end_col_offset is not None) else len(lines[row])
                        spans[row].append((col_s, col_e))
    return spans


def _py_const(node: ast.AST | None, env: dict[str, Any]) -> Any:
    if node is None:
        return None
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        return env.get(node.id)
    if isinstance(node, ast.Attribute):
        base = _py_attr_chain(node)
        if base in env:
            return env[base]
        return base
    if isinstance(node, ast.Call):
        chain = _py_attr_chain(node.func)
        if chain and any(chain.endswith(suffix) for suffix in (".SECP256R1", ".SECP384R1", ".SECP521R1", ".SECP256K1", "SECP256R1", "SECP384R1", "SECP521R1", "SECP256K1")):
            return chain.rsplit(".", 1)[-1]
        return None
    if isinstance(node, (ast.List, ast.Tuple)):
        return [_py_const(item, env) for item in node.elts]
    if isinstance(node, ast.Dict):
        out: dict[str, Any] = {}
        for k, v in zip(node.keys, node.values):
            kv = _py_const(k, env)
            if isinstance(kv, str):
                out[kv] = _py_const(v, env)
        return out
    return None


def _py_attr_chain(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _py_attr_chain(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return None


def _py_resolve_chain(chain: str | None, aliases: dict[str, str]) -> str | None:
    if not chain:
        return None
    parts = chain.split(".")
    head = aliases.get(parts[0], parts[0])
    return ".".join([head, *parts[1:]]) if len(parts) > 1 else head


def _py_keyword_arg(call: ast.Call, name: str, pos: int | None = None) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    if pos is not None and pos < len(call.args):
        return call.args[pos]
    return None


def _scan_python_ast(
    text: str,
    rel_path: str,
    source_context: str,
) -> tuple[list[AstHit], list[list[tuple[int, int]]], bool]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return [], [], False

    comment_spans = _python_ast_comment_spans(text, tree)
    hits: list[AstHit] = []
    aliases: dict[str, str] = {}
    env: dict[str, Any] = {}
    key_var_hits: dict[str, AstHit] = {}

    def snippet(node: ast.AST) -> str:
        seg = ast.get_source_segment(text, node)
        return seg if seg is not None else ""

    def line_range(node: ast.AST) -> tuple[int, int]:
        start = getattr(node, "lineno", 1)
        end = getattr(node, "end_lineno", start) or start
        return start, end

    def add_call_hit(
        node: ast.AST,
        *,
        rule_id: str,
        algorithm: str,
        variant: str | None = None,
        key_size: int | None = None,
        curve: str | None = None,
        role: CryptoRole = CryptoRole.UNDETERMINED,
        resolved: bool = True,
        target_var: str | None = None,
        scope_vars: dict[str, AstHit] | None = None,
    ) -> AstHit:
        ls, le = line_range(node)
        hit = AstHit(
            rule_id=rule_id,
            algorithm=algorithm,
            variant=variant,
            key_size=key_size,
            curve=curve,
            role=role,
            evidence=_make_evidence(
                rel_path=rel_path,
                line_start=ls,
                line_end=le,
                evidence_type=EvidenceType.API_CALL,
                rule_id=rule_id,
                excerpt=snippet(node),
                confidence=Confidence.HIGH if resolved else Confidence.MEDIUM,
                source_context=source_context,
            ),
        )
        hits.append(hit)
        if target_var and scope_vars is not None:
            scope_vars[target_var] = hit
        return hit

    def visit_stmts(stmts: list[ast.stmt], scope_env: dict[str, Any], scope_vars: dict[str, AstHit]) -> None:
        for stmt in stmts:
            visit_node(stmt, scope_env, scope_vars)

    def handle_call(call: ast.Call, scope_env: dict[str, Any], scope_vars: dict[str, AstHit], target_var: str | None = None) -> None:
        raw_chain = _py_attr_chain(call.func)
        resolved_chain = _py_resolve_chain(raw_chain, aliases) or ""
        parts = resolved_chain.split(".")
        method = parts[-1] if parts else ""
        qualifier = ".".join(parts[:-1])
        ls, le = line_range(call)

        # Key-usage role inference on tracked key variables
        if len(parts) == 2 and parts[0] in scope_vars:
            key_hit = scope_vars[parts[0]]
            if method in {"sign", "verify"} and key_hit.role == CryptoRole.UNDETERMINED:
                key_hit.role = CryptoRole.SIGNATURE
            elif method in {"encrypt", "decrypt", "exchange"} and key_hit.role == CryptoRole.UNDETERMINED:
                key_hit.role = CryptoRole.KEY_ESTABLISHMENT

        # Dynamic env/config algorithm selectors
        if resolved_chain in {"os.getenv", "os.environ.get", "environ.get"}:
            arg = _py_const(call.args[0], scope_env) if call.args else None
            if isinstance(arg, str) and _DYNAMIC_NAME_RE.search(arg):
                hits.append(_dynamic_hit(
                    rel_path=rel_path, line_start=ls, line_end=le,
                    rule_id="dynamic-env-algorithm", excerpt=snippet(call),
                    source_context=source_context,
                ))
            return
        if method == "get" and qualifier.lower() in {"config", "settings", "configuration"}:
            arg = _py_const(call.args[0], scope_env) if call.args else None
            if isinstance(arg, str) and re.search(r"algorithm|cipher|hash", arg, re.IGNORECASE):
                hits.append(_dynamic_hit(
                    rel_path=rel_path, line_start=ls, line_end=le,
                    rule_id="dynamic-config-algorithm", excerpt=snippet(call),
                    source_context=source_context,
                ))
            return

        # RSA key generation
        if resolved_chain.endswith("rsa.generate_private_key") or resolved_chain.endswith("RSA.generate"):
            is_pycryptodome = resolved_chain.endswith("RSA.generate")
            size_node = _py_keyword_arg(call, "bits" if is_pycryptodome else "key_size", 0 if is_pycryptodome else 1)
            size_val = _py_const(size_node, scope_env)
            size = int(size_val) if isinstance(size_val, int) and not isinstance(size_val, bool) else None
            add_call_hit(
                call,
                rule_id="PY-RSA-002" if is_pycryptodome else "PY-RSA-001",
                algorithm="RSA",
                variant=f"RSA-{size}" if size else None,
                key_size=size,
                role=CryptoRole.UNDETERMINED,
                resolved=size is not None,
                target_var=target_var,
                scope_vars=scope_vars,
            )
            return

        # EC key generation
        if resolved_chain.endswith("ec.generate_private_key"):
            curve_node = _py_keyword_arg(call, "curve", 0)
            curve_val = _py_const(curve_node, scope_env)
            curve: str | None = None
            if isinstance(curve_val, str):
                match = _CURVE_NAME_RE.search(curve_val)
                if match:
                    curve = normalize_curve(match.group(1))
            add_call_hit(
                call,
                rule_id="PY-EC-001",
                algorithm="EC",
                curve=curve,
                role=CryptoRole.UNDETERMINED,
                resolved=curve is not None,
                target_var=target_var,
                scope_vars=scope_vars,
            )
            return

        if resolved_chain.endswith("ec.ECDSA") or resolved_chain.endswith("SigningKey.generate"):
            if "nacl" in resolved_chain:
                add_call_hit(call, rule_id="PY-ED25519-001", algorithm="Ed25519", variant="Ed25519", role=CryptoRole.SIGNATURE, target_var=target_var, scope_vars=scope_vars)
            else:
                add_call_hit(call, rule_id="PY-ECDSA-001" if resolved_chain.endswith("ECDSA") else "PY-ECDSA-002", algorithm="ECDSA", variant="ECDSA", role=CryptoRole.SIGNATURE, target_var=target_var, scope_vars=scope_vars)
            return

        if resolved_chain.endswith("ec.ECDH"):
            add_call_hit(call, rule_id="PY-ECDH-001", algorithm="ECDH", variant="ECDH", role=CryptoRole.KEY_ESTABLISHMENT)
            return

        if resolved_chain.endswith("dh.generate_parameters"):
            size_val = _py_const(_py_keyword_arg(call, "key_size", 1), scope_env)
            size = int(size_val) if isinstance(size_val, int) and not isinstance(size_val, bool) else None
            add_call_hit(call, rule_id="PY-DH-001", algorithm="DH", variant=f"DH-{size}" if size else None, key_size=size, role=CryptoRole.KEY_ESTABLISHMENT, resolved=size is not None, target_var=target_var, scope_vars=scope_vars)
            return

        if resolved_chain.endswith("X25519PrivateKey.generate") or (resolved_chain.endswith("PrivateKey.generate") and "nacl" in resolved_chain):
            add_call_hit(call, rule_id="PY-X25519-001", algorithm="X25519", variant="X25519", role=CryptoRole.KEY_ESTABLISHMENT, target_var=target_var, scope_vars=scope_vars)
            return

        if resolved_chain.endswith("X448PrivateKey.generate"):
            add_call_hit(call, rule_id="PY-X448-001", algorithm="X448", variant="X448", role=CryptoRole.KEY_ESTABLISHMENT, target_var=target_var, scope_vars=scope_vars)
            return

        if resolved_chain.endswith("Ed25519PrivateKey.generate"):
            add_call_hit(call, rule_id="PY-ED25519-001", algorithm="Ed25519", variant="Ed25519", role=CryptoRole.SIGNATURE, target_var=target_var, scope_vars=scope_vars)
            return

        if resolved_chain.endswith("Ed448PrivateKey.generate"):
            add_call_hit(call, rule_id="PY-ED448-001", algorithm="Ed448", variant="Ed448", role=CryptoRole.SIGNATURE, target_var=target_var, scope_vars=scope_vars)
            return

        # AES
        if resolved_chain.endswith(("AES.new", "algorithms.AES")) or method in {"AESGCM", "AESCCM", "AESOCB3", "AESSIV"}:
            key_node = _py_keyword_arg(call, "key", 0)
            key_val = _py_const(key_node, scope_env)
            size: int | None = None
            if isinstance(key_val, (bytes, bytearray)) and len(key_val) in {16, 24, 32}:
                size = len(key_val) * 8
            elif isinstance(key_val, str) and key_val.encode("utf-8", "ignore"):
                raw_len = len(key_val.encode("utf-8"))
                if raw_len in {16, 24, 32}:
                    size = raw_len * 8
            add_call_hit(
                call,
                rule_id="PY-AES-001" if method == "new" else "PY-AES-002",
                algorithm="AES",
                variant=f"AES-{size}" if size else None,
                key_size=size,
                role=CryptoRole.SYMMETRIC_ENCRYPTION,
                resolved=size is not None,
            )
            return

        # Hashlib / PyCryptodome hashes
        if resolved_chain in {"hashlib.md5", "MD5.new", "Crypto.Hash.MD5.new"} or resolved_chain.endswith("MD5.new"):
            add_call_hit(call, rule_id="PY-MD5-001", algorithm="MD5", variant="MD5", role=CryptoRole.HASH)
            return
        if resolved_chain in {"hashlib.sha1", "SHA1.new", "Crypto.Hash.SHA1.new"} or resolved_chain.endswith("SHA1.new"):
            add_call_hit(call, rule_id="PY-SHA1-001", algorithm="SHA-1", variant="SHA-1", role=CryptoRole.HASH)
            return
        if resolved_chain in {"hashlib.sha256", "SHA256.new", "Crypto.Hash.SHA256.new"} or resolved_chain.endswith("SHA256.new"):
            add_call_hit(call, rule_id="PY-SHA256-001", algorithm="SHA-256", variant="SHA-256", role=CryptoRole.HASH)
            return
        if resolved_chain in {"hashlib.sha384", "hashlib.sha512", "hashlib.sha3_256", "hashlib.sha3_512"}:
            info = _hash_from_name(method)
            if info:
                alg, var = info
                add_call_hit(call, rule_id=f"PY-{alg.upper()}-001", algorithm=alg, variant=var, role=CryptoRole.HASH)
            return

        if resolved_chain == "hashlib.new":
            name_val = _py_const(_py_keyword_arg(call, "name", 0), scope_env)
            if isinstance(name_val, str):
                info = _hash_from_name(name_val)
                if info:
                    alg, var = info
                    add_call_hit(call, rule_id="PY-HASHLIB-NEW-001", algorithm=alg, variant=var, role=CryptoRole.HASH)
                    return
            hits.append(_dynamic_hit(
                rel_path=rel_path, line_start=ls, line_end=le,
                rule_id="dynamic-python-hashlib-new", excerpt=snippet(call),
                source_context=source_context,
            ))
            return

        # HMAC
        if resolved_chain == "hmac.new":
            digest_arg = _py_keyword_arg(call, "digestmod", 2)
            digest_val = _py_const(digest_arg, scope_env)
            if isinstance(digest_val, str):
                info = _hash_from_name(digest_val.rsplit(".", 1)[-1])
                if info:
                    alg, var = info
                    add_call_hit(call, rule_id="PY-HMAC-001", algorithm=alg, variant=var, role=CryptoRole.MAC)
            return

        # KDFs
        if resolved_chain in {"hashlib.pbkdf2_hmac"} or method in {"PBKDF2HMAC", "PBKDF2"}:
            add_call_hit(call, rule_id="PY-KDF-PBKDF2-001", algorithm="PBKDF2", variant="PBKDF2", role=CryptoRole.KEY_DERIVATION)
            return
        if resolved_chain == "hashlib.scrypt" or method == "Scrypt":
            add_call_hit(call, rule_id="PY-KDF-SCRYPT-001", algorithm="scrypt", variant="scrypt", role=CryptoRole.KEY_DERIVATION)
            return
        if method == "HKDF":
            add_call_hit(call, rule_id="PY-KDF-HKDF-001", algorithm="HKDF", variant="HKDF", role=CryptoRole.KEY_DERIVATION)
            return

        # PyJWT
        if resolved_chain in {"jwt.encode", "jwt.decode"}:
            alg_val = _py_const(_py_keyword_arg(call, "algorithm" if method == "encode" else "algorithms"), scope_env)
            alg_list = alg_val if isinstance(alg_val, list) else [alg_val]
            for item in alg_list:
                if isinstance(item, str) and item.upper() in _JWT_ALGS:
                    alg, var, role = _JWT_ALGS[item.upper()]
                    add_call_hit(call, rule_id=f"PY-JWT-{var}", algorithm=alg, variant=var, role=role)
            return

    def visit_expr(expr: ast.AST, scope_env: dict[str, Any], scope_vars: dict[str, AstHit], target_var: str | None = None) -> None:
        if isinstance(expr, ast.Call):
            visit_expr(expr.func, scope_env, scope_vars)
            for arg in expr.args:
                visit_expr(arg, scope_env, scope_vars)
            for kw in expr.keywords:
                visit_expr(kw.value, scope_env, scope_vars)
            handle_call(expr, scope_env, scope_vars, target_var=target_var)
            return
        if isinstance(expr, ast.Subscript):
            base_name = _py_attr_chain(expr.value)
            key_val = _py_const(expr.slice, scope_env)
            if base_name and base_name.lower() in {"config", "settings", "configuration"} and isinstance(key_val, str) and re.search(r"algorithm|cipher|hash", key_val, re.IGNORECASE):
                ls, le = line_range(expr)
                hits.append(_dynamic_hit(
                    rel_path=rel_path, line_start=ls, line_end=le,
                    rule_id="dynamic-config-algorithm", excerpt=snippet(expr),
                    source_context=source_context,
                ))
        for child in ast.iter_child_nodes(expr):
            if isinstance(child, ast.expr):
                visit_expr(child, scope_env, scope_vars)

    def visit_node(node: ast.AST, scope_env: dict[str, Any], scope_vars: dict[str, AstHit]) -> None:
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name.split(".")[0]] = alias.name
            return
        if isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                aliases[alias.asname or alias.name] = f"{mod}.{alias.name}" if mod else alias.name
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            local_env = dict(scope_env)
            local_vars = dict(scope_vars)
            visit_stmts(node.body, local_env, local_vars)
            return
        if isinstance(node, ast.Assign):
            target_name = node.targets[0].id if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) else None
            if target_name:
                val = _py_const(node.value, scope_env)
                if val is not None:
                    scope_env[target_name] = val
                else:
                    scope_env.pop(target_name, None)
            visit_expr(node.value, scope_env, scope_vars, target_var=target_name)
            return
        if isinstance(node, ast.AnnAssign) and node.value is not None:
            target_name = node.target.id if isinstance(node.target, ast.Name) else None
            if target_name:
                val = _py_const(node.value, scope_env)
                if val is not None:
                    scope_env[target_name] = val
                else:
                    scope_env.pop(target_name, None)
            visit_expr(node.value, scope_env, scope_vars, target_var=target_name)
            return
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                visit_expr(child, scope_env, scope_vars)
            elif isinstance(child, (ast.stmt, ast.excepthandler)):
                visit_node(child, scope_env, scope_vars)

    visit_stmts(tree.body, env, key_var_hits)
    return hits, comment_spans, True


# ---------------------------------------------------------------------------
# Tree-sitter shared helpers (Java, JavaScript/JSX, TypeScript/TSX)
# ---------------------------------------------------------------------------


@lru_cache(maxsize=4)
def _ts_parser(language: Language) -> Parser:
    factory = {
        Language.JAVA: tree_sitter_java.language,
        Language.JAVASCRIPT: tree_sitter_javascript.language,
        Language.JSX: tree_sitter_javascript.language,
        Language.TYPESCRIPT: tree_sitter_typescript.language_typescript,
        Language.TSX: tree_sitter_typescript.language_tsx,
    }[language]
    return Parser(TSLLanguage(factory()))


def _node_text(node: Node, source: bytes) -> str:
    return source[node.start_byte:node.end_byte].decode("utf-8", "replace")


def _extract_ts_comments_and_strings(
    root: Node,
    source: bytes,
) -> tuple[list[list[tuple[int, int]]], list[list[tuple[int, int]]]]:
    lines_bytes = source.split(b"\n")
    comments: list[list[tuple[int, int]]] = [[] for _ in lines_bytes]
    strings: list[list[tuple[int, int]]] = [[] for _ in lines_bytes]

    def byte_col_to_char(row: int, byte_col: int) -> int:
        if 0 <= row < len(lines_bytes):
            return len(lines_bytes[row][:byte_col].decode("utf-8", "replace"))
        return byte_col

    def record_span(target: list[list[tuple[int, int]]], node: Node) -> None:
        sr, sc = node.start_point
        er, ec = node.end_point
        for row in range(max(0, sr), min(len(target), er + 1)):
            c0 = byte_col_to_char(row, sc) if row == sr else 0
            c1 = byte_col_to_char(row, ec) if row == er else len(lines_bytes[row].decode("utf-8", "replace"))
            target[row].append((c0, c1))

    stack = [root]
    while stack:
        node = stack.pop()
        ntype = node.type
        if ntype in {"line_comment", "block_comment", "comment"}:
            record_span(comments, node)
            continue
        if ntype in {"string", "string_literal", "template_string"}:
            record_span(strings, node)
        stack.extend(reversed(node.children))

    return comments, strings


# ---------------------------------------------------------------------------
# Java Tree-sitter analyzer
# ---------------------------------------------------------------------------


def _java_eval(node: Node | None, source: bytes, env: dict[str, Any]) -> Any:
    if node is None:
        return None
    t = node.type
    if t == "parenthesized_expression":
        for child in node.named_children:
            return _java_eval(child, source, env)
    if t == "string_literal":
        fragments = [c for c in node.named_children if c.type in {"string_fragment", "escape_sequence"}]
        if fragments:
            return "".join(_node_text(c, source) for c in fragments)
        raw = _node_text(node, source)
        return raw[1:-1] if len(raw) >= 2 else raw
    if t == "decimal_integer_literal":
        try:
            return int(_node_text(node, source).replace("_", ""))
        except ValueError:
            return None
    if t == "identifier":
        return env.get(_node_text(node, source))
    if t == "object_creation_expression":
        type_node = node.child_by_field_name("type")
        args = _java_args(node, source)
        type_name = _node_text(type_node, source) if type_node else ""
        if type_name.endswith("ECGenParameterSpec") and args:
            curve = _java_eval(args[0], source, env)
            if isinstance(curve, str):
                return {"spec_type": "EC", "curve": normalize_curve(curve)}
        if type_name.endswith("RSAKeyGenParameterSpec") and args:
            bits = _java_eval(args[0], source, env)
            if isinstance(bits, int):
                return {"spec_type": "RSA", "key_size": bits}
    if t == "binary_expression":
        left = _java_eval(node.child_by_field_name("left"), source, env)
        right = _java_eval(node.child_by_field_name("right"), source, env)
        if isinstance(left, str) and isinstance(right, str):
            return left + right
    return None


def _java_args(node: Node, source: bytes) -> list[Node]:
    args_node = node.child_by_field_name("arguments")
    if args_node is None:
        return []
    return list(args_node.named_children)


def _analyze_java_tree(
    root: Node,
    source: bytes,
    rel_path: str,
    source_context: str,
) -> list[AstHit]:
    hits: list[AstHit] = []
    env: dict[str, Any] = {}
    tracked_generators: dict[str, AstHit] = {}
    linked_spec_lines: set[int] = set()

    def line_range(node: Node) -> tuple[int, int]:
        return node.start_point[0] + 1, node.end_point[0] + 1

    def add_hit(
        node: Node,
        *,
        rule_id: str,
        algorithm: str,
        variant: str | None = None,
        key_size: int | None = None,
        curve: str | None = None,
        role: CryptoRole = CryptoRole.UNDETERMINED,
        resolved: bool = True,
        evidence_type: EvidenceType = EvidenceType.API_CALL,
        target_var: str | None = None,
        scope_gens: dict[str, AstHit] | None = None,
    ) -> AstHit:
        ls, le = line_range(node)
        conf = (
            Confidence.LOW
            if evidence_type == EvidenceType.CURVE_PARAMETER
            else Confidence.HIGH
            if resolved
            else Confidence.MEDIUM
        )
        hit = AstHit(
            rule_id=rule_id,
            algorithm=algorithm,
            variant=variant,
            key_size=key_size,
            curve=curve,
            role=role,
            from_call_rule=evidence_type == EvidenceType.API_CALL,
            evidence=_make_evidence(
                rel_path=rel_path,
                line_start=ls,
                line_end=le,
                evidence_type=evidence_type,
                rule_id=rule_id,
                excerpt=_node_text(node, source),
                confidence=conf,
                source_context=source_context,
            ),
        )
        hits.append(hit)
        if target_var and scope_gens is not None:
            scope_gens[target_var] = hit
        return hit

    def handle_get_instance(
        node: Node,
        cls_name: str,
        alg_raw: str | None,
        target_var: str | None,
        arg_is_variable: bool,
        scope_gens: dict[str, AstHit],
    ) -> None:
        ls, le = line_range(node)
        if alg_raw is None:
            if arg_is_variable:
                hits.append(_dynamic_hit(
                    rel_path=rel_path, line_start=ls, line_end=le,
                    rule_id="dynamic-java-getinstance", excerpt=_node_text(node, source),
                    source_context=source_context,
                ))
            return

        upper = alg_raw.upper()
        if cls_name == "KeyPairGenerator":
            if upper == "RSA":
                add_hit(node, rule_id="JV-RSA-001", algorithm="RSA", resolved=False, target_var=target_var, scope_gens=scope_gens)
            elif upper == "EC":
                add_hit(node, rule_id="JV-EC-001", algorithm="EC", resolved=False, target_var=target_var, scope_gens=scope_gens)
            elif upper in {"DH", "DIFFIEHELLMAN"}:
                add_hit(node, rule_id="JV-DH-001", algorithm="DH", role=CryptoRole.KEY_ESTABLISHMENT, resolved=False, target_var=target_var, scope_gens=scope_gens)
            elif upper == "DSA":
                add_hit(node, rule_id="JV-DSA-001", algorithm="DSA", role=CryptoRole.SIGNATURE, resolved=False, target_var=target_var, scope_gens=scope_gens)
            elif upper in {"ED25519", "ED448"}:
                alg = "Ed25519" if upper == "ED25519" else "Ed448"
                add_hit(node, rule_id=f"JV-{upper}-001", algorithm=alg, variant=alg, role=CryptoRole.SIGNATURE, resolved=True, target_var=target_var, scope_gens=scope_gens)
            elif upper in {"X25519", "X448"}:
                alg = "X25519" if upper == "X25519" else "X448"
                add_hit(node, rule_id=f"JV-{upper}-001", algorithm=alg, variant=alg, role=CryptoRole.KEY_ESTABLISHMENT, resolved=True, target_var=target_var, scope_gens=scope_gens)
            return

        if cls_name == "KeyGenerator":
            if upper == "AES":
                add_hit(node, rule_id="JV-AES-002", algorithm="AES", role=CryptoRole.SYMMETRIC_ENCRYPTION, resolved=False, target_var=target_var, scope_gens=scope_gens)
            return

        if cls_name == "Cipher":
            parsed = _parse_cipher_string(alg_raw)
            if parsed:
                alg, variant, size, role = parsed
                rule_id = "JV-RSA-002" if alg == "RSA" else "JV-AES-001" if alg == "AES" else f"JV-{alg.upper()}-001"
                add_hit(node, rule_id=rule_id, algorithm=alg, variant=variant, key_size=size, role=role, resolved=size is not None and alg != "RSA")
            return

        if cls_name == "Signature":
            if "WITHRSA" in upper or upper == "RSA":
                add_hit(node, rule_id="JV-RSA-003", algorithm="RSA", role=CryptoRole.SIGNATURE, resolved=False)
            elif "WITHECDSA" in upper or upper == "ECDSA":
                add_hit(node, rule_id="JV-ECDSA-001", algorithm="ECDSA", variant="ECDSA", role=CryptoRole.SIGNATURE, resolved=True)
            elif "ED25519" in upper or "ED448" in upper:
                alg = "Ed25519" if "ED25519" in upper else "Ed448"
                add_hit(node, rule_id=f"JV-{alg.upper()}-001", algorithm=alg, variant=alg, role=CryptoRole.SIGNATURE, resolved=True)
            elif "WITHDSA" in upper or upper == "DSA":
                add_hit(node, rule_id="JV-DSA-002", algorithm="DSA", role=CryptoRole.SIGNATURE, resolved=False)
            return

        if cls_name == "MessageDigest":
            info = _hash_from_name(alg_raw)
            if info:
                alg, var = info
                rule_id = "JV-MD5-001" if alg == "MD5" else "JV-SHA1-001" if alg == "SHA-1" else "JV-SHA256-001" if alg == "SHA-256" else f"JV-{alg.upper()}-001"
                add_hit(node, rule_id=rule_id, algorithm=alg, variant=var, role=CryptoRole.HASH, resolved=True)
            return

        if cls_name == "KeyAgreement":
            if upper == "ECDH":
                add_hit(node, rule_id="JV-ECDH-001", algorithm="ECDH", variant="ECDH", role=CryptoRole.KEY_ESTABLISHMENT, resolved=True)
            elif upper in {"DH", "DIFFIEHELLMAN"}:
                add_hit(node, rule_id="JV-DH-001", algorithm="DH", role=CryptoRole.KEY_ESTABLISHMENT, resolved=False)
            elif upper in {"X25519", "X448"}:
                alg = "X25519" if upper == "X25519" else "X448"
                add_hit(node, rule_id=f"JV-{upper}-001", algorithm=alg, variant=alg, role=CryptoRole.KEY_ESTABLISHMENT, resolved=True)
            return

        if cls_name == "Mac":
            if upper.startswith("HMAC"):
                info = _hash_from_name(upper[4:])
                if info:
                    alg, var = info
                    add_hit(node, rule_id="JV-MAC-001", algorithm=alg, variant=var, role=CryptoRole.MAC, resolved=True)
            return

        if cls_name == "SecretKeyFactory" and "PBKDF2" in upper:
            add_hit(node, rule_id="JV-KDF-001", algorithm="PBKDF2", variant="PBKDF2", role=CryptoRole.KEY_DERIVATION, resolved=True)
            return

        if cls_name == "SSLContext" and re.match(r"^(?:TLS|SSL)", upper):
            add_hit(node, rule_id="JV-TLS-001", algorithm="TLS", variant=alg_raw, role=CryptoRole.UNDETERMINED, resolved=True)

    def handle_invocation(node: Node, scope_env: dict[str, Any], scope_gens: dict[str, AstHit], target_var: str | None = None) -> None:
        obj_node = node.child_by_field_name("object")
        name_node = node.child_by_field_name("name")
        if name_node is None:
            return
        method = _node_text(name_node, source)
        obj_name = _node_text(obj_node, source) if obj_node else ""
        args = _java_args(node, source)

        if method == "getInstance" and obj_name in {
            "KeyPairGenerator", "KeyGenerator", "Cipher", "Signature",
            "MessageDigest", "KeyAgreement", "Mac", "SecretKeyFactory", "SSLContext",
        } and args:
            alg_val = _java_eval(args[0], source, scope_env)
            alg_str = alg_val if isinstance(alg_val, str) else None
            handle_get_instance(node, obj_name, alg_str, target_var, arg_is_variable=(alg_str is None), scope_gens=scope_gens)
            return

        # Link kpg.initialize(2048) / kpg.initialize(spec) / kg.init(256)
        if method in {"initialize", "init"} and obj_name in scope_gens and args:
            gen_hit = scope_gens[obj_name]
            param = _java_eval(args[0], source, scope_env)
            if isinstance(param, int) and not isinstance(param, bool) and gen_hit.algorithm in {"RSA", "DH", "DSA", "AES"}:
                gen_hit.key_size = param
                gen_hit.variant = f"{gen_hit.algorithm}-{param}"
                gen_hit.evidence.confidence = Confidence.HIGH
            elif isinstance(param, dict):
                if param.get("spec_type") == "EC" and gen_hit.algorithm == "EC":
                    gen_hit.curve = param["curve"]
                    gen_hit.evidence.confidence = Confidence.HIGH
                    linked_spec_lines.add(args[0].start_point[0] + 1)
                elif param.get("spec_type") == "RSA" and gen_hit.algorithm == "RSA":
                    bits = param["key_size"]
                    gen_hit.key_size = bits
                    gen_hit.variant = f"RSA-{bits}"
                    gen_hit.evidence.confidence = Confidence.HIGH
            return

    def walk(node: Node, scope_env: dict[str, Any], scope_gens: dict[str, AstHit]) -> None:
        t = node.type
        if t in {"class_declaration", "method_declaration", "constructor_declaration"}:
            local_env = dict(scope_env)
            local_gens = dict(scope_gens)
            for child in node.children:
                walk(child, local_env, local_gens)
            return

        if t == "variable_declarator":
            name_node = node.child_by_field_name("name")
            value_node = node.child_by_field_name("value")
            var_name = _node_text(name_node, source) if name_node else None
            if value_node is not None:
                if value_node.type == "method_invocation":
                    handle_invocation(value_node, scope_env, scope_gens, target_var=var_name)
                elif value_node.type == "object_creation_expression":
                    val = _java_eval(value_node, source, scope_env)
                    if var_name and val is not None:
                        scope_env[var_name] = val
                    type_node = value_node.child_by_field_name("type")
                    if type_node and _node_text(type_node, source).endswith("ECGenParameterSpec") and isinstance(val, dict):
                        add_hit(value_node, rule_id="JV-EC-002", algorithm="EC", curve=val["curve"], evidence_type=EvidenceType.CURVE_PARAMETER, resolved=False)
                else:
                    val = _java_eval(value_node, source, scope_env)
                    if var_name:
                        if val is not None:
                            scope_env[var_name] = val
                        else:
                            scope_env.pop(var_name, None)
                    walk(value_node, scope_env, scope_gens)
            return

        if t == "assignment_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            var_name = _node_text(left, source) if left and left.type == "identifier" else None
            if right is not None:
                if right.type == "method_invocation":
                    handle_invocation(right, scope_env, scope_gens, target_var=var_name)
                else:
                    val = _java_eval(right, source, scope_env)
                    if var_name:
                        if val is not None:
                            scope_env[var_name] = val
                        else:
                            scope_env.pop(var_name, None)
                    walk(right, scope_env, scope_gens)
            return

        if t == "method_invocation":
            for child in node.children:
                walk(child, scope_env, scope_gens)
            handle_invocation(node, scope_env, scope_gens)
            return

        if t == "object_creation_expression":
            type_node = node.child_by_field_name("type")
            if type_node and _node_text(type_node, source).endswith("ECGenParameterSpec"):
                line = node.start_point[0] + 1
                val = _java_eval(node, source, scope_env)
                if isinstance(val, dict) and line not in linked_spec_lines:
                    add_hit(node, rule_id="JV-EC-002", algorithm="EC", curve=val["curve"], evidence_type=EvidenceType.CURVE_PARAMETER, resolved=False)
            return

        for child in node.children:
            walk(child, scope_env, scope_gens)

    walk(root, env, tracked_generators)
    return hits


# ---------------------------------------------------------------------------
# JavaScript / TypeScript Tree-sitter analyzer
# ---------------------------------------------------------------------------


def _js_unwrap(node: Node | None) -> Node | None:
    while node is not None and node.type in {
        "parenthesized_expression",
        "as_expression",
        "satisfies_expression",
        "type_assertion",
        "non_null_expression",
    }:
        children = [c for c in node.named_children if c.type != "type_annotation"]
        node = children[0] if children else None
    return node


def _js_eval(node: Node | None, source: bytes, env: dict[str, Any]) -> Any:
    node = _js_unwrap(node)
    if node is None:
        return None
    t = node.type
    if t == "string":
        fragments = [c for c in node.named_children if c.type in {"string_fragment", "escape_sequence"}]
        if fragments:
            return "".join(_node_text(c, source) for c in fragments)
        raw = _node_text(node, source)
        return raw[1:-1] if len(raw) >= 2 else raw
    if t == "template_string":
        if not any(c.type == "template_substitution" for c in node.named_children):
            raw = _node_text(node, source)
            return raw[1:-1] if len(raw) >= 2 else raw
        return None
    if t == "number":
        raw = _node_text(node, source)
        try:
            return int(raw) if raw.isdigit() else float(raw)
        except ValueError:
            return None
    if t == "identifier":
        return env.get(_node_text(node, source))
    if t == "object":
        result: dict[str, Any] = {}
        for pair in node.named_children:
            if pair.type == "pair":
                key_node = pair.child_by_field_name("key")
                val_node = pair.child_by_field_name("value")
                if key_node is None:
                    continue
                if key_node.type == "string":
                    key = _js_eval(key_node, source, env)
                else:
                    key = _node_text(key_node, source)
                if isinstance(key, str):
                    result[key] = _js_eval(val_node, source, env)
            elif pair.type == "shorthand_property_identifier":
                name = _node_text(pair, source)
                if name in env:
                    result[name] = env[name]
        return result
    return None


def _js_call_chain(fn_node: Node | None, source: bytes, aliases: dict[str, str]) -> str | None:
    fn_node = _js_unwrap(fn_node)
    if fn_node is None:
        return None
    if fn_node.type == "identifier":
        name = _node_text(fn_node, source)
        return aliases.get(name, name)
    if fn_node.type == "member_expression":
        obj = _js_call_chain(fn_node.child_by_field_name("object"), source, aliases)
        prop = fn_node.child_by_field_name("property")
        prop_name = _node_text(prop, source) if prop else None
        if obj and prop_name:
            return f"{obj}.{prop_name}"
        return prop_name
    return None


def _analyze_js_tree(
    root: Node,
    source: bytes,
    language: Language,
    rel_path: str,
    source_context: str,
) -> list[AstHit]:
    prefix = "TS" if language in {Language.TYPESCRIPT, Language.TSX} else "JS"
    hits: list[AstHit] = []
    aliases: dict[str, str] = {}
    env: dict[str, Any] = {}

    def line_range(node: Node) -> tuple[int, int]:
        return node.start_point[0] + 1, node.end_point[0] + 1

    def add_hit(
        node: Node,
        *,
        rule_id: str,
        algorithm: str,
        variant: str | None = None,
        key_size: int | None = None,
        curve: str | None = None,
        role: CryptoRole = CryptoRole.UNDETERMINED,
        resolved: bool = True,
    ) -> None:
        ls, le = line_range(node)
        hits.append(AstHit(
            rule_id=rule_id,
            algorithm=algorithm,
            variant=variant,
            key_size=key_size,
            curve=curve,
            role=role,
            evidence=_make_evidence(
                rel_path=rel_path,
                line_start=ls,
                line_end=le,
                evidence_type=EvidenceType.API_CALL,
                rule_id=rule_id,
                excerpt=_node_text(node, source),
                confidence=Confidence.HIGH if resolved else Confidence.MEDIUM,
                source_context=source_context,
            ),
        ))

    def record_import(stmt: Node) -> None:
        src_node = stmt.child_by_field_name("source")
        mod = _js_eval(src_node, source, env)
        if not isinstance(mod, str):
            return
        mod = mod.removeprefix("node:")
        if mod not in {"crypto", "jsonwebtoken", "jose", "crypto-js"}:
            return
        clause = next((c for c in stmt.named_children if c.type == "import_clause"), None)
        if not clause:
            return
        for child in clause.named_children:
            if child.type == "identifier":
                aliases[_node_text(child, source)] = mod
            elif child.type == "namespace_import":
                ident = next((n for n in child.named_children if n.type == "identifier"), None)
                if ident:
                    aliases[_node_text(ident, source)] = mod
            elif child.type == "named_imports":
                for spec in child.named_children:
                    if spec.type == "import_specifier":
                        name_n = spec.child_by_field_name("name")
                        alias_n = spec.child_by_field_name("alias")
                        orig = _node_text(name_n, source) if name_n else None
                        local = _node_text(alias_n or name_n, source) if (alias_n or name_n) else None
                        if orig and local:
                            aliases[local] = f"{mod}.{orig}"

    def record_require(name_node: Node | None, value_node: Node | None) -> None:
        if value_node is None or value_node.type != "call_expression":
            return
        fn = value_node.child_by_field_name("function")
        if fn is None or _node_text(fn, source) != "require":
            return
        args_n = value_node.child_by_field_name("arguments")
        if not args_n or not args_n.named_children:
            return
        mod = _js_eval(args_n.named_children[0], source, env)
        if not isinstance(mod, str):
            return
        mod = mod.removeprefix("node:")
        if mod not in {"crypto", "jsonwebtoken", "jose", "crypto-js"} or name_node is None:
            return
        if name_node.type == "identifier":
            aliases[_node_text(name_node, source)] = mod
        elif name_node.type == "object_pattern":
            for item in name_node.named_children:
                if item.type == "shorthand_property_identifier_pattern":
                    ident = _node_text(item, source)
                    aliases[ident] = f"{mod}.{ident}"
                elif item.type == "pair_pattern":
                    k = item.child_by_field_name("key")
                    v = item.child_by_field_name("value")
                    if k and v:
                        aliases[_node_text(v, source)] = f"{mod}.{_node_text(k, source)}"

    def handle_call(node: Node, scope_env: dict[str, Any]) -> None:
        fn_node = node.child_by_field_name("function")
        chain = _js_call_chain(fn_node, source, aliases)
        if not chain:
            return
        args_node = node.child_by_field_name("arguments")
        args = list(args_node.named_children) if args_node else []
        ls, le = line_range(node)

        # jose: new SignJWT(...).setProtectedHeader({ alg: 'RS256' })
        if (chain == "setProtectedHeader" or chain.endswith(".setProtectedHeader")) and args:
            hdr = _js_eval(args[0], source, scope_env)
            alg_str = hdr.get("alg") if isinstance(hdr, dict) else None
            if isinstance(alg_str, str) and alg_str.upper() in _JWT_ALGS:
                alg, var, role = _JWT_ALGS[alg_str.upper()]
                add_hit(node, rule_id=f"{prefix}-JOSE-{var}", algorithm=alg, variant=var, role=role)
            return

        # WebCrypto subtle.*
        if ".subtle." in chain or chain.startswith("subtle."):
            op = chain.rsplit(".", 1)[-1]
            if not args:
                return
            algo_node = args[2] if op == "importKey" and len(args) > 2 else args[0]
            arg0 = _js_eval(algo_node, source, scope_env)
            algo_name = arg0 if isinstance(arg0, str) else arg0.get("name") if isinstance(arg0, dict) else None
            if not isinstance(algo_name, str):
                unwrapped = _js_unwrap(algo_node)
                if op in {"importKey", "generateKey", "deriveKey", "deriveBits"} and unwrapped is not None and unwrapped.type in {"identifier", "member_expression"}:
                    hits.append(_dynamic_hit(
                        rel_path=rel_path, line_start=ls, line_end=le,
                        rule_id="dynamic-js-crypto-parameters", excerpt=_node_text(node, source),
                        source_context=source_context,
                    ))
                return
            upper = algo_name.upper()
            if op == "digest":
                info = _hash_from_name(algo_name)
                if info:
                    alg, var = info
                    rid = f"{prefix}-WEBCRYPTO-001" if alg == "SHA-256" else f"{prefix}-WEBCRYPTO-SHA1-001" if alg == "SHA-1" else f"{prefix}-WEBCRYPTO-{alg}"
                    add_hit(node, rule_id=rid, algorithm=alg, variant=var, role=CryptoRole.HASH)
                return
            if op in {"encrypt", "decrypt"} and upper.startswith("AES-"):
                bits = arg0.get("length") if isinstance(arg0, dict) and isinstance(arg0.get("length"), int) else None
                add_hit(node, rule_id=f"{prefix}-WEBCRYPTO-ENC-001", algorithm="AES", variant=f"AES-{bits}" if bits else None, key_size=bits, role=CryptoRole.SYMMETRIC_ENCRYPTION, resolved=True)
                return
            if op in {"sign", "verify"}:
                if upper in {"RSASSA-PKCS1-V1_5", "RSA-PSS"}:
                    add_hit(node, rule_id=f"{prefix}-WEBCRYPTO-SIGN-001", algorithm="RSA", role=CryptoRole.SIGNATURE)
                elif upper == "ECDSA":
                    curve = normalize_curve(arg0["namedCurve"]) if isinstance(arg0, dict) and isinstance(arg0.get("namedCurve"), str) else None
                    add_hit(node, rule_id=f"{prefix}-WEBCRYPTO-ECDSA-001", algorithm="ECDSA", curve=curve, role=CryptoRole.SIGNATURE)
                elif upper == "HMAC":
                    hname = arg0.get("hash") if isinstance(arg0, dict) else None
                    if isinstance(hname, str) and (info := _hash_from_name(hname)):
                        add_hit(node, rule_id=f"{prefix}-WEBCRYPTO-HMAC-001", algorithm=info[0], variant=info[1], role=CryptoRole.MAC)
                return
            if op in {"deriveBits", "deriveKey"} and upper == "ECDH":
                add_hit(node, rule_id=f"{prefix}-WEBCRYPTO-ECDH-001", algorithm="ECDH", role=CryptoRole.KEY_ESTABLISHMENT)
                return
            if op == "importKey":
                if upper.startswith("AES-"):
                    bits = arg0.get("length") if isinstance(arg0, dict) and isinstance(arg0.get("length"), int) else None
                    add_hit(node, rule_id=f"{prefix}-WEBCRYPTO-IMPORT-AES-001", algorithm="AES", variant=f"AES-{bits}" if bits else None, key_size=bits, role=CryptoRole.SYMMETRIC_ENCRYPTION, resolved=True)
                elif upper == "HMAC":
                    hname = arg0.get("hash") if isinstance(arg0, dict) else None
                    if isinstance(hname, str) and (info := _hash_from_name(hname)):
                        add_hit(node, rule_id=f"{prefix}-WEBCRYPTO-IMPORT-HMAC-001", algorithm=info[0], variant=info[1], role=CryptoRole.MAC)
                elif upper in {"RSASSA-PKCS1-V1_5", "RSA-PSS"}:
                    add_hit(node, rule_id=f"{prefix}-WEBCRYPTO-IMPORT-RSA-001", algorithm="RSA", role=CryptoRole.SIGNATURE)
                elif upper == "RSA-OAEP":
                    add_hit(node, rule_id=f"{prefix}-WEBCRYPTO-IMPORT-RSA-OAEP-001", algorithm="RSA", role=CryptoRole.KEY_ESTABLISHMENT)
                elif upper in {"ECDSA", "ECDH"}:
                    curve = normalize_curve(arg0["namedCurve"]) if isinstance(arg0, dict) and isinstance(arg0.get("namedCurve"), str) else None
                    role = CryptoRole.SIGNATURE if upper == "ECDSA" else CryptoRole.KEY_ESTABLISHMENT
                    add_hit(node, rule_id=f"{prefix}-WEBCRYPTO-IMPORT-{upper}-001", algorithm=upper, curve=curve, role=role)
                return
            if op == "generateKey":
                bits = arg0.get("modulusLength") if isinstance(arg0, dict) and isinstance(arg0.get("modulusLength"), int) else None
                if upper in {"RSA-PSS", "RSASSA-PKCS1-V1_5"}:
                    add_hit(node, rule_id=f"{prefix}-WEBCRYPTO-RSA-KEYGEN-001", algorithm="RSA", variant=f"RSA-{bits}" if bits else None, key_size=bits, role=CryptoRole.SIGNATURE, resolved=bits is not None)
                elif upper == "RSA-OAEP":
                    add_hit(node, rule_id=f"{prefix}-WEBCRYPTO-RSA-OAEP-001", algorithm="RSA", variant=f"RSA-{bits}" if bits else None, key_size=bits, role=CryptoRole.KEY_ESTABLISHMENT, resolved=bits is not None)
                elif upper in {"ECDSA", "ECDH"}:
                    curve = normalize_curve(arg0["namedCurve"]) if isinstance(arg0, dict) and isinstance(arg0.get("namedCurve"), str) else None
                    role = CryptoRole.SIGNATURE if upper == "ECDSA" else CryptoRole.KEY_ESTABLISHMENT
                    add_hit(node, rule_id=f"{prefix}-WEBCRYPTO-{upper}-KEYGEN-001", algorithm=upper, curve=curve, role=role, resolved=curve is not None)
            return

        # Node crypto (with or without `crypto.` prefix)
        method = chain.rsplit(".", 1)[-1]
        is_crypto_ns = chain.startswith(("crypto.", "jsonwebtoken.", "jose.", "CryptoJS.", "crypto-js.")) or chain == method

        if method == "createHash" and is_crypto_ns and args:
            val = _js_eval(args[0], source, scope_env)
            if isinstance(val, str) and (info := _hash_from_name(val)):
                alg, var = info
                rid = f"{prefix}-SHA256-001" if alg == "SHA-256" else f"{prefix}-SHA1-001" if alg == "SHA-1" else f"{prefix}-MD5-001" if alg == "MD5" else f"{prefix}-{alg}-001"
                add_hit(node, rule_id=rid, algorithm=alg, variant=var, role=CryptoRole.HASH)
            return

        if method == "createHmac" and is_crypto_ns and args:
            val = _js_eval(args[0], source, scope_env)
            if isinstance(val, str) and (info := _hash_from_name(val)):
                alg, var = info
                rid = f"{prefix}-HMAC-SHA256-001" if alg == "SHA-256" else f"{prefix}-HMAC-SHA1-001" if alg == "SHA-1" else f"{prefix}-HMAC-MD5-001" if alg == "MD5" else f"{prefix}-HMAC-{alg}-001"
                add_hit(node, rule_id=rid, algorithm=alg, variant=var, role=CryptoRole.MAC)
            return

        if method in {"createCipheriv", "createDecipheriv"} and is_crypto_ns and args:
            val = _js_eval(args[0], source, scope_env)
            if isinstance(val, str):
                parsed = _parse_cipher_string(val)
                if parsed:
                    alg, variant, size, role = parsed
                    add_hit(node, rule_id=f"{prefix}-CIPHER-001", algorithm=alg, variant=variant, key_size=size, role=role, resolved=size is not None or alg != "AES")
            return

        if method in {"generateKeyPair", "generateKeyPairSync"} and is_crypto_ns and args:
            arg0 = _js_eval(args[0], source, scope_env)
            if isinstance(arg0, str):
                lower = arg0.lower()
                opts = _js_eval(args[1], source, scope_env) if len(args) > 1 else None
                if lower == "rsa":
                    bits = opts.get("modulusLength") if isinstance(opts, dict) and isinstance(opts.get("modulusLength"), int) else None
                    add_hit(node, rule_id=f"{prefix}-RSA-001", algorithm="RSA", variant=f"RSA-{bits}" if bits else None, key_size=bits, resolved=bits is not None)
                elif lower == "ec":
                    curve = normalize_curve(opts["namedCurve"]) if isinstance(opts, dict) and isinstance(opts.get("namedCurve"), str) else None
                    add_hit(node, rule_id=f"{prefix}-EC-001", algorithm="EC", curve=curve, resolved=curve is not None)
                elif lower == "ed25519":
                    add_hit(node, rule_id=f"{prefix}-ED25519-001", algorithm="Ed25519", variant="Ed25519", role=CryptoRole.SIGNATURE)
                elif lower == "x25519":
                    add_hit(node, rule_id=f"{prefix}-X25519-001", algorithm="X25519", variant="X25519", role=CryptoRole.KEY_ESTABLISHMENT)
                elif lower.upper() in _JWT_ALGS:
                    alg, var, role = _JWT_ALGS[lower.upper()]
                    add_hit(node, rule_id=f"{prefix}-JOSE-KEYGEN-{var}", algorithm=alg, variant=var, role=role)
            return

        if method == "createECDH" and is_crypto_ns and args:
            val = _js_eval(args[0], source, scope_env)
            curve = normalize_curve(val) if isinstance(val, str) else None
            add_hit(node, rule_id=f"{prefix}-ECDH-001", algorithm="ECDH", variant="ECDH", curve=curve, role=CryptoRole.KEY_ESTABLISHMENT)
            return

        if method == "diffieHellman" and is_crypto_ns:
            add_hit(node, rule_id=f"{prefix}-DH-001", algorithm="ECDH", variant="ECDH", role=CryptoRole.KEY_ESTABLISHMENT)
            return

        if method in {"createSign", "createVerify"} and is_crypto_ns and args:
            val = _js_eval(args[0], source, scope_env)
            if isinstance(val, str):
                upper = val.upper()
                if "RSA" in upper:
                    add_hit(node, rule_id=f"{prefix}-SIGN-001", algorithm="RSA", role=CryptoRole.SIGNATURE)
                elif "ECDSA" in upper:
                    add_hit(node, rule_id=f"{prefix}-SIGN-ECDSA-001", algorithm="ECDSA", variant="ECDSA", role=CryptoRole.SIGNATURE)
            return

        if method in {"pbkdf2", "pbkdf2Sync"} and is_crypto_ns:
            add_hit(node, rule_id=f"{prefix}-KDF-001", algorithm="PBKDF2", variant="PBKDF2", role=CryptoRole.KEY_DERIVATION)
            return
        if method in {"scrypt", "scryptSync"} and is_crypto_ns:
            add_hit(node, rule_id=f"{prefix}-SCRYPT-001", algorithm="scrypt", variant="scrypt", role=CryptoRole.KEY_DERIVATION)
            return
        if method in {"hkdf", "hkdfSync"} and is_crypto_ns:
            add_hit(node, rule_id=f"{prefix}-HKDF-001", algorithm="HKDF", variant="HKDF", role=CryptoRole.KEY_DERIVATION)
            return
        if method == "randomBytes" and is_crypto_ns:
            add_hit(node, rule_id=f"{prefix}-RANDOM-001", algorithm="random-generation", role=CryptoRole.RANDOM_GENERATION)
            return

        # jsonwebtoken: jwt.sign / jwt.verify
        if chain in {"jwt.sign", "jwt.verify", "jsonwebtoken.sign", "jsonwebtoken.verify"} or (method in {"sign", "verify"} and chain.startswith("jsonwebtoken.")):
            for arg in args[2:4]:
                opts = _js_eval(arg, source, scope_env)
                if isinstance(opts, dict):
                    alg_val = opts.get("algorithm") or (opts.get("algorithms")[0] if isinstance(opts.get("algorithms"), list) and opts.get("algorithms") else None)
                    if isinstance(alg_val, str) and alg_val.upper() in _JWT_ALGS:
                        alg, var, role = _JWT_ALGS[alg_val.upper()]
                        add_hit(node, rule_id=f"{prefix}-JWT-{var}", algorithm=alg, variant=var, role=role)
                        return
            return

        # CryptoJS
        if chain.startswith(("CryptoJS.", "crypto-js.")):
            if ".AES." in chain:
                add_hit(node, rule_id=f"{prefix}-CRYPTOJS-AES-001", algorithm="AES", role=CryptoRole.SYMMETRIC_ENCRYPTION, resolved=False)
            elif method == "MD5":
                add_hit(node, rule_id=f"{prefix}-CRYPTOJS-MD5-001", algorithm="MD5", variant="MD5", role=CryptoRole.HASH)
            elif method == "SHA1":
                add_hit(node, rule_id=f"{prefix}-CRYPTOJS-SHA1-001", algorithm="SHA-1", variant="SHA-1", role=CryptoRole.HASH)
            elif method == "SHA256":
                add_hit(node, rule_id=f"{prefix}-CRYPTOJS-SHA256-001", algorithm="SHA-256", variant="SHA-256", role=CryptoRole.HASH)
            elif method == "HmacSHA256":
                add_hit(node, rule_id=f"{prefix}-CRYPTOJS-HMAC-SHA256-001", algorithm="SHA-256", variant="SHA-256", role=CryptoRole.MAC)
            elif method == "PBKDF2":
                add_hit(node, rule_id=f"{prefix}-CRYPTOJS-PBKDF2-001", algorithm="PBKDF2", variant="PBKDF2", role=CryptoRole.KEY_DERIVATION)

    def walk(node: Node, scope_env: dict[str, Any]) -> None:
        t = node.type
        if t == "import_statement":
            record_import(node)
            return
        if t in {"function_declaration", "arrow_function", "function", "method_definition"}:
            local_env = dict(scope_env)
            for child in node.children:
                walk(child, local_env)
            return
        if t == "variable_declarator":
            name_node = node.child_by_field_name("name")
            value_node = node.child_by_field_name("value")
            if value_node is not None:
                record_require(name_node, value_node)
                if name_node and name_node.type == "identifier":
                    ident_name = _node_text(name_node, source)
                    val = _js_eval(value_node, source, scope_env)
                    if val is not None:
                        scope_env[ident_name] = val
                    else:
                        scope_env.pop(ident_name, None)
                walk(value_node, scope_env)
            return
        if t == "assignment_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left and left.type == "identifier" and right is not None:
                ident_name = _node_text(left, source)
                val = _js_eval(right, source, scope_env)
                if val is not None:
                    scope_env[ident_name] = val
                else:
                    scope_env.pop(ident_name, None)
            if right is not None:
                walk(right, scope_env)
            return
        if t == "member_expression":
            text_val = _node_text(node, source)
            if re.fullmatch(r"process\.env\.[A-Z0-9_]*(?:ALGORITHM|CIPHER|HASH|CRYPTO)[A-Z0-9_]*", text_val, re.IGNORECASE):
                ls, le = line_range(node)
                hits.append(_dynamic_hit(
                    rel_path=rel_path, line_start=ls, line_end=le,
                    rule_id="dynamic-js-env-algorithm", excerpt=text_val,
                    source_context=source_context,
                ))
            for child in node.children:
                walk(child, scope_env)
            return
        if t == "call_expression":
            for child in node.children:
                walk(child, scope_env)
            handle_call(node, scope_env)
            return
        for child in node.children:
            walk(child, scope_env)

    walk(root, env)
    return hits


def scan_source_ast(
    text: str,
    rel_path: str,
    language: Language,
    source_context: str,
) -> tuple[list[AstHit], list[list[tuple[int, int]]], list[list[tuple[int, int]]] | None, bool]:
    """Run AST or Tree-sitter analysis for Python, Java, JS, or TS.

    Returns ``(hits, comment_spans, string_spans, parsed_ok)``.
    """
    if language == Language.PYTHON:
        hits, comments, ok = _scan_python_ast(text, rel_path, source_context)
        return hits, comments, None, ok

    if language in {Language.JAVA, Language.JAVASCRIPT, Language.JSX, Language.TYPESCRIPT, Language.TSX}:
        source = text.encode("utf-8")
        tree = _ts_parser(language).parse(source)
        comments, strings = _extract_ts_comments_and_strings(tree.root_node, source)
        if language == Language.JAVA:
            hits = _analyze_java_tree(tree.root_node, source, rel_path, source_context)
        else:
            hits = _analyze_js_tree(tree.root_node, source, language, rel_path, source_context)
        return hits, comments, strings, True

    return [], [], None, False
