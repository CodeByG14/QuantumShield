"""Conservative discovery of cryptographic settings in JSON documents.

JSON is parsed as data, never executed. Only recognizable algorithms, curves,
JWKs, BOM cryptographic assets/libraries, or TLS protocols under security-related
keys produce potential findings; raw values and key material are never copied
into evidence.
"""

from __future__ import annotations

import json
import re
from typing import Any

from quantumshield.common.models import (
    Confidence,
    CryptoFinding,
    CryptoRole,
    DetectionMethod,
    Evidence,
    EvidenceType,
    FindingStatus,
)
from quantumshield.discovery.curves import normalize_curve
from quantumshield.discovery.sbom_scanner import _is_known_crypto_package
from quantumshield.discovery.scanner import _source_context
from quantumshield.discovery.stage import StageOutput

_SECURITY_KEY = re.compile(
    r"(?:algorithm|crypto|cipher|encrypt|decrypt|hash|hmac|mac|sign|signature|"
    r"jwt|jose|jwk|jwks|tls|ssl|key|kex|kdf|curve|group|protocol|security|digest|kem|pqc)"
    r"|(?:^|[_-])(?:alg|kty|crv|enc)(?:$|[_-])",
    re.IGNORECASE,
)

_SIZE_KEYS = {"keysize", "key_size", "keylength", "key_length", "moduluslength", "modulus_length", "bits"}
_CURVE_KEYS = {"curve", "namedcurve", "named_curve", "crv", "eccurve", "ec_curve"}
_ROLE_KEYS = {"role", "use", "usage", "purpose", "key_ops", "keyops"}
_VALID_KEY_BITS = {56, 64, 112, 128, 160, 168, 192, 224, 255, 256, 384, 448, 512, 521, 768, 1024, 1536, 2048, 3072, 4096, 7680, 8192, 15360}

_JWT_ALGORITHM = re.compile(
    r"(?<![A-Z0-9])(?P<family>HS|RS|PS|ES)(?P<bits>256|384|512)(?P<suffix>K)?(?![A-Z0-9])",
    re.IGNORECASE,
)

_JWE_PATTERNS: tuple[tuple[re.Pattern[str], str, str | None, int | None, CryptoRole], ...] = (
    (re.compile(r"(?<![A-Z0-9])RSA-OAEP(?:-(?:256|384|512))?(?![A-Z0-9])", re.I), "RSA", None, None, CryptoRole.KEY_ESTABLISHMENT),
    (re.compile(r"(?<![A-Z0-9])RSA1_5(?![A-Z0-9])", re.I), "RSA", "RSA1_5", None, CryptoRole.KEY_ESTABLISHMENT),
    (re.compile(r"(?<![A-Z0-9])ECDH-ES(?:\+A(?:128|192|256)KW)?(?![A-Z0-9])", re.I), "ECDH", None, None, CryptoRole.KEY_ESTABLISHMENT),
    (re.compile(r"(?<![A-Z0-9])A(128|192|256)(?:GCM|KW|GCMKW|CBC-HS(?:256|384|512))(?![A-Z0-9])", re.I), "AES", None, None, CryptoRole.SYMMETRIC_ENCRYPTION),
)

_ALGORITHM_PATTERNS: tuple[tuple[re.Pattern[str], str, str | None, CryptoRole], ...] = (
    (re.compile(r"(?<![A-Z0-9])(?:X25519MLKEM768|X25519[-_ ]?KYBER[-_ ]?768|SECP256R1MLKEM768)(?![A-Z0-9])", re.I), "ML-KEM", None, CryptoRole.KEY_ESTABLISHMENT),
    (re.compile(r"(?<![A-Z0-9])AES(?:[-_ ]?(?:128|192|256)(?:[-_ ]?(?:GCM|CBC|CTR|XTS))?)?(?![A-Z0-9])", re.I), "AES", None, CryptoRole.SYMMETRIC_ENCRYPTION),
    (re.compile(r"(?<![A-Z0-9])CHACHA20(?:[-_ ]?POLY1305)?(?![A-Z0-9])", re.I), "ChaCha20", None, CryptoRole.SYMMETRIC_ENCRYPTION),
    (re.compile(r"(?<![A-Z0-9])SHA3[-_ ]?(?:224|256|384|512)(?![A-Z0-9])", re.I), "SHA-3", None, CryptoRole.HASH),
    (re.compile(r"(?<![A-Z0-9])HMAC[-_ ]?SHA[-_ ]?(?:1|224|256|384|512)(?![A-Z0-9])", re.I), "SHA", None, CryptoRole.MAC),
    (re.compile(r"(?<![A-Z0-9])HMAC[-_ ]?MD5(?![A-Z0-9])", re.I), "MD5", "MD5", CryptoRole.MAC),
    (re.compile(r"(?<![A-Z0-9])SHA[-_ ]?(?:1|224|256|384|512)(?![A-Z0-9])", re.I), "SHA", None, CryptoRole.HASH),
    (re.compile(r"(?<![A-Z0-9])MD5(?![A-Z0-9])", re.I), "MD5", "MD5", CryptoRole.HASH),
    (re.compile(r"(?<![A-Z0-9])3DES(?![A-Z0-9])|(?<![A-Z0-9])TRIPLE[-_ ]?DES(?![A-Z0-9])", re.I), "3DES", "3DES", CryptoRole.SYMMETRIC_ENCRYPTION),
    (re.compile(r"(?<![A-Z0-9])DES(?![A-Z0-9])", re.I), "DES", "DES", CryptoRole.SYMMETRIC_ENCRYPTION),
    (re.compile(r"(?<![A-Z0-9])RC4(?![A-Z0-9])", re.I), "RC4", "RC4", CryptoRole.SYMMETRIC_ENCRYPTION),
    (re.compile(r"(?<![A-Z0-9])BLOWFISH(?![A-Z0-9])", re.I), "Blowfish", "Blowfish", CryptoRole.SYMMETRIC_ENCRYPTION),
    (re.compile(r"(?<![A-Z0-9])CAMELLIA(?![A-Z0-9])", re.I), "Camellia", "Camellia", CryptoRole.SYMMETRIC_ENCRYPTION),
    (re.compile(r"(?<![A-Z0-9])PBKDF2(?![A-Z0-9])", re.I), "PBKDF2", "PBKDF2", CryptoRole.KEY_DERIVATION),
    (re.compile(r"(?<![A-Z0-9])SCRYPT(?![A-Z0-9])", re.I), "scrypt", "scrypt", CryptoRole.KEY_DERIVATION),
    (re.compile(r"(?<![A-Z0-9])ARGON2(?:ID|I|D)?(?![A-Z0-9])", re.I), "Argon2", None, CryptoRole.KEY_DERIVATION),
    (re.compile(r"(?<![A-Z0-9])HKDF(?![A-Z0-9])", re.I), "HKDF", "HKDF", CryptoRole.KEY_DERIVATION),
    (re.compile(r"(?<![A-Z0-9])BCRYPT(?![A-Z0-9])", re.I), "bcrypt", "bcrypt", CryptoRole.KEY_DERIVATION),
    (re.compile(r"(?<![A-Z0-9])ECDSA(?![A-Z0-9])", re.I), "ECDSA", None, CryptoRole.SIGNATURE),
    (re.compile(r"(?<![A-Z0-9])ED25519(?![A-Z0-9])", re.I), "Ed25519", "Ed25519", CryptoRole.SIGNATURE),
    (re.compile(r"(?<![A-Z0-9])ED448(?![A-Z0-9])", re.I), "Ed448", "Ed448", CryptoRole.SIGNATURE),
    (re.compile(r"(?<![A-Z0-9])EDDSA(?![A-Z0-9])", re.I), "EdDSA", "EdDSA", CryptoRole.SIGNATURE),
    (re.compile(r"(?<![A-Z0-9])X25519(?![A-Z0-9])", re.I), "X25519", "X25519", CryptoRole.KEY_ESTABLISHMENT),
    (re.compile(r"(?<![A-Z0-9])X448(?![A-Z0-9])", re.I), "X448", "X448", CryptoRole.KEY_ESTABLISHMENT),
    (re.compile(r"(?<![A-Z0-9])ECDH(?![A-Z0-9])", re.I), "ECDH", None, CryptoRole.KEY_ESTABLISHMENT),
    (re.compile(r"(?<![A-Z0-9])EC(?![A-Z0-9])", re.I), "EC", None, CryptoRole.UNDETERMINED),
    (re.compile(r"(?<![A-Z0-9])DH(?![A-Z0-9])", re.I), "DH", None, CryptoRole.KEY_ESTABLISHMENT),
    (re.compile(r"(?<![A-Z0-9])RSA(?![A-Z0-9])", re.I), "RSA", None, CryptoRole.UNDETERMINED),
    (re.compile(r"(?<![A-Z0-9])ML[-_ ]?KEM(?:[-_ ]?(?:512|768|1024))?(?![A-Z0-9])", re.I), "ML-KEM", None, CryptoRole.KEY_ESTABLISHMENT),
    (re.compile(r"(?<![A-Z0-9])ML[-_ ]?DSA(?:[-_ ]?(?:44|65|87))?(?![A-Z0-9])", re.I), "ML-DSA", None, CryptoRole.SIGNATURE),
    (re.compile(r"(?<![A-Z0-9])SLH[-_ ]?DSA(?:[-_ ]?(?:SHA2|SHAKE)[-_ ]?(?:128|192|256)[SF]?)?(?![A-Z0-9])", re.I), "SLH-DSA", None, CryptoRole.SIGNATURE),
    (re.compile(r"(?<![A-Z0-9])FALCON[-_ ]?(?:512|1024)(?![A-Z0-9])", re.I), "Falcon", None, CryptoRole.SIGNATURE),
)

_CURVE_RE = re.compile(
    r"(?<![A-Z0-9])(P-(?:192|224|256|384|521)|secp(?:192|224|256|384|521)[rk]1|prime(?:192|224|256)v1)(?![A-Z0-9])",
    re.IGNORECASE,
)
_TLS_VERSION = re.compile(r"(?<![A-Z0-9])(?:TLS|SSL)\s*v?1(?:\.[0-3])?|SSLv3(?![A-Z0-9])", re.I)
_HASH_VARIANTS = {
    "SHA1": "SHA-1",
    "SHA224": "SHA-224",
    "SHA256": "SHA-256",
    "SHA384": "SHA-384",
    "SHA512": "SHA-512",
}


def _json_path(path: tuple[str | int, ...]) -> str:
    return "$" + "".join(
        f"[{part}]" if isinstance(part, int) else f".{part}"
        for part in path
    )


def _extract_aes_bits(token: str) -> int | None:
    match = re.search(r"(?:AES[-_ ]?|A)(128|192|256)", token, re.IGNORECASE)
    return int(match.group(1)) if match else None


def _algorithm_matches(value: str, context: str) -> list[tuple[str, str | None, int | None, str | None, CryptoRole, str]]:
    """Return (algorithm, variant, key_size, curve, role, token) tuples."""
    matches: list[tuple[str, str | None, int | None, str | None, CryptoRole, str]] = []
    seen: set[tuple[str, str | None, CryptoRole, str | None]] = set()
    upper_context = context.upper()

    for match in _JWT_ALGORITHM.finditer(value):
        family = match.group("family").upper()
        bits = match.group("bits")
        suffix = (match.group("suffix") or "").upper()
        if family == "HS":
            algorithm, role = f"SHA-{bits}", CryptoRole.MAC
        elif family == "ES":
            algorithm, role = "ECDSA", CryptoRole.SIGNATURE
        else:
            algorithm, role = "RSA", CryptoRole.SIGNATURE
        variant = f"{family}{bits}{suffix}"
        key = (algorithm, variant, role, None)
        if key not in seen:
            matches.append((algorithm, variant, None, None, role, match.group(0)))
            seen.add(key)

    for pattern, algorithm, variant, bits, role in _JWE_PATTERNS:
        for match in pattern.finditer(value):
            tok = match.group(0)
            resolved_bits = bits or (_extract_aes_bits(tok) if algorithm == "AES" else None)
            resolved_variant = variant or (None if algorithm == "EC" else tok.upper())
            key = (algorithm, resolved_variant, role, None)
            if key not in seen:
                matches.append((algorithm, resolved_variant, resolved_bits, None, role, tok))
                seen.add(key)

    for pattern, algorithm, variant, default_role in _ALGORITHM_PATTERNS:
        for match in pattern.finditer(value):
            tok = match.group(0)
            role = (
                CryptoRole.MAC
                if default_role == CryptoRole.HASH and re.search(r"(?:HMAC|MAC)", upper_context)
                else default_role
            )
            if algorithm == "RSA" and re.search(r"(?:SIGN|SIGNATURE|JWT|JOSE)", upper_context):
                role = CryptoRole.SIGNATURE
            if algorithm == "RSA" and re.search(r"(?:ENCRYPT|DECRYPT)", upper_context):
                role = CryptoRole.KEY_ESTABLISHMENT
            resolved_variant = variant or (None if algorithm == "EC" else tok.upper())
            resolved_algorithm = algorithm
            resolved_bits = _extract_aes_bits(tok) if algorithm == "AES" else None
            if algorithm == "SHA":
                stripped = re.sub(r"^HMAC[-_ ]?", "", tok, flags=re.IGNORECASE)
                normalized = re.sub(r"[-_ ]", "", stripped).upper()
                resolved_variant = _HASH_VARIANTS.get(normalized)
                resolved_algorithm = resolved_variant or algorithm
            key = (resolved_algorithm, resolved_variant, role, None)
            if key not in seen:
                matches.append((resolved_algorithm, resolved_variant, resolved_bits, None, role, tok))
                seen.add(key)

    for match in _CURVE_RE.finditer(value):
        canonical = normalize_curve(match.group(1))
        key = ("EC", None, CryptoRole.UNDETERMINED, canonical)
        if key not in seen and not any(m[0] in {"ECDSA", "ECDH", "Ed25519", "Ed448", "X25519", "X448"} for m in matches):
            matches.append(("EC", None, None, canonical, CryptoRole.UNDETERMINED, match.group(0)))
            seen.add(key)

    for match in _TLS_VERSION.finditer(value):
        token = re.sub(r"\s+", "", match.group(0))
        key = ("TLS", token, CryptoRole.UNDETERMINED, None)
        if key not in seen:
            matches.append(("TLS", token, None, None, CryptoRole.UNDETERMINED, match.group(0)))
            seen.add(key)

    return matches


def _extract_sibling_hints(obj: dict[str, Any]) -> tuple[int | None, str | None, CryptoRole | None, set[str]]:
    """Inspect sibling keys in an object for key_size, curve, and role hints."""
    key_size: int | None = None
    curve: str | None = None
    role: CryptoRole | None = None
    consumed_keys: set[str] = set()

    for k, v in obj.items():
        kl = str(k).lower()
        if kl in _SIZE_KEYS and isinstance(v, int) and not isinstance(v, bool) and v in _VALID_KEY_BITS:
            key_size = v
            consumed_keys.add(str(k))
        elif kl in _CURVE_KEYS and isinstance(v, str):
            match = _CURVE_RE.search(v)
            if match:
                curve = normalize_curve(match.group(1))
                consumed_keys.add(str(k))
            elif v.strip().lower() in {"ed25519", "ed448", "x25519", "x448"}:
                curve = v.strip()
                consumed_keys.add(str(k))
        elif kl in _ROLE_KEYS:
            tokens = [str(item).lower() for item in v] if isinstance(v, list) else [str(v).lower()] if isinstance(v, str) else []
            if any(t in {"sig", "sign", "verify", "signature", "signing"} for t in tokens):
                role = CryptoRole.SIGNATURE
                consumed_keys.add(str(k))
            elif any(t in {"enc", "encrypt", "decrypt", "wrapkey", "unwrapkey", "derivekey", "derivebits", "key-establishment", "kex"} for t in tokens):
                role = CryptoRole.KEY_ESTABLISHMENT
                consumed_keys.add(str(k))
    return key_size, curve, role, consumed_keys


def _build_json_finding(
    *,
    rel_path: str,
    location: str,
    setting_key: str,
    token: str,
    algorithm: str,
    variant: str | None,
    key_size: int | None,
    curve: str | None,
    role: CryptoRole,
    source_context: str,
    rule_id: str = "JSON-CRYPTO-SETTING-001",
    purpose: str = "static-json-cryptographic-setting",
) -> CryptoFinding:
    evidence = Evidence(
        file_path=rel_path,
        evidence_type=EvidenceType.KEYWORD,
        detection_method=DetectionMethod.JSON,
        rule_id=rule_id,
        excerpt=f"{setting_key[:48]}: {token[:48]}",
        confidence=Confidence.MEDIUM,
        metadata={
            "json_path": location[:256],
            "setting_key": setting_key[:96],
            "algorithm_token": token[:48],
            "static_analysis_only": "true",
            "source_context": source_context,
        },
    )
    return CryptoFinding(
        algorithm=algorithm,
        variant=variant,
        key_size=key_size,
        curve=curve,
        role=role,
        purpose=purpose,
        status=FindingStatus.POTENTIAL,
        evidence=[evidence],
        assumptions=[
            "A JSON setting indicates configured or declared cryptographic capability; it does not establish runtime use."
        ],
    )


def _jwk_finding(
    obj: dict[str, Any],
    path: tuple[str | int, ...],
    rel_path: str,
    source_context: str,
) -> CryptoFinding | None:
    kty = str(obj.get("kty") or "").strip().upper()
    if kty not in {"RSA", "EC", "OKP", "OCT"}:
        return None
    alg_raw = str(obj.get("alg") or "").strip()
    key_size, curve, role_hint, _ = _extract_sibling_hints(obj)
    location = _json_path(path)

    if alg_raw and (alg_matches := _algorithm_matches(alg_raw, "jwk")):
        alg, variant, parsed_bits, _, alg_role, tok = alg_matches[0]
        effective_bits = key_size or parsed_bits
        effective_role = alg_role if alg_role != CryptoRole.UNDETERMINED else (role_hint or CryptoRole.UNDETERMINED)
        if effective_bits and not variant:
            variant = f"{alg}-{effective_bits}"
        return _build_json_finding(
            rel_path=rel_path,
            location=location,
            setting_key="jwk",
            token=f"{kty}/{tok}",
            algorithm=alg,
            variant=variant,
            key_size=effective_bits,
            curve=curve,
            role=effective_role,
            source_context=source_context,
            rule_id="JSON-JWK-001",
            purpose="static-json-web-key",
        )

    if kty == "RSA":
        return _build_json_finding(
            rel_path=rel_path,
            location=location,
            setting_key="jwk.kty",
            token="RSA",
            algorithm="RSA",
            variant=f"RSA-{key_size}" if key_size else None,
            key_size=key_size,
            curve=None,
            role=role_hint or CryptoRole.UNDETERMINED,
            source_context=source_context,
            rule_id="JSON-JWK-001",
            purpose="static-json-web-key",
        )

    if kty == "EC":
        return _build_json_finding(
            rel_path=rel_path,
            location=location,
            setting_key="jwk.kty",
            token=f"EC/{curve or 'unknown'}",
            algorithm="EC",
            variant=None,
            key_size=key_size,
            curve=curve,
            role=role_hint or CryptoRole.UNDETERMINED,
            source_context=source_context,
            rule_id="JSON-JWK-001",
            purpose="static-json-web-key",
        )

    if kty == "OKP" and curve:
        norm = curve.lower()
        if norm in {"ed25519", "ed448"}:
            alg = "Ed25519" if norm == "ed25519" else "Ed448"
            return _build_json_finding(
                rel_path=rel_path, location=location, setting_key="jwk.crv", token=alg,
                algorithm=alg, variant=alg, key_size=None, curve=alg,
                role=role_hint or CryptoRole.SIGNATURE, source_context=source_context,
                rule_id="JSON-JWK-001", purpose="static-json-web-key",
            )
        if norm in {"x25519", "x448"}:
            alg = "X25519" if norm == "x25519" else "X448"
            return _build_json_finding(
                rel_path=rel_path, location=location, setting_key="jwk.crv", token=alg,
                algorithm=alg, variant=alg, key_size=None, curve=alg,
                role=role_hint or CryptoRole.KEY_ESTABLISHMENT, source_context=source_context,
                rule_id="JSON-JWK-001", purpose="static-json-web-key",
            )
    return None


def _embedded_bom_findings(payload: dict[str, Any], rel_path: str, source_context: str) -> list[CryptoFinding] | None:
    """Detect embedded CycloneDX or SPDX BOM documents inside a repository scan."""
    is_cdx = payload.get("bomFormat") == "CycloneDX" and isinstance(payload.get("components"), list)
    spdx_ver = payload.get("spdxVersion")
    is_spdx = isinstance(spdx_ver, str) and bool(re.fullmatch(r"SPDX-2\.\d+", spdx_ver)) and isinstance(payload.get("packages"), list)
    if not (is_cdx or is_spdx):
        return None

    findings: list[CryptoFinding] = []
    if is_cdx:
        stack = list(reversed(payload["components"]))
        visited = 0
        while stack and visited < 50_000:
            comp = stack.pop()
            if not isinstance(comp, dict):
                continue
            visited += 1
            if isinstance(comp.get("components"), list):
                stack.extend(reversed(comp["components"]))
            ctype = comp.get("type")
            name = str(comp.get("name") or "").strip()
            if ctype == "cryptographic-asset" and name:
                for alg, var, bits, curve, role, tok in _algorithm_matches(name, "cbom"):
                    findings.append(_build_json_finding(
                        rel_path=rel_path, location="$.components", setting_key="cbom.component",
                        token=tok, algorithm=alg, variant=var, key_size=bits, curve=curve,
                        role=role, source_context=source_context, rule_id="JSON-EMBEDDED-CBOM-001",
                        purpose="embedded-cbom-asset",
                    ))
            elif ctype in {"library", "framework", "application"} and name:
                purl = str(comp.get("purl") or "").strip() or None
                if _is_known_crypto_package(name, purl):
                    findings.append(_build_json_finding(
                        rel_path=rel_path, location="$.components", setting_key="sbom.component",
                        token=name, algorithm=f"library:{name.casefold()}", variant=name,
                        key_size=None, curve=None, role=CryptoRole.UNDETERMINED,
                        source_context=source_context, rule_id="JSON-EMBEDDED-SBOM-001",
                        purpose="embedded-sbom-library",
                    ))
        return findings

    for pkg in payload.get("packages", []):
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("name") or "").strip()
        refs = pkg.get("externalRefs") if isinstance(pkg.get("externalRefs"), list) else []
        purl = next(
            (str(ref.get("referenceLocator")) for ref in refs if isinstance(ref, dict) and str(ref.get("referenceLocator", "")).startswith("pkg:")),
            None,
        )
        if name and _is_known_crypto_package(name, purl):
            findings.append(_build_json_finding(
                rel_path=rel_path, location="$.packages", setting_key="sbom.package",
                token=name, algorithm=f"library:{name.casefold()}", variant=name,
                key_size=None, curve=None, role=CryptoRole.UNDETERMINED,
                source_context=source_context, rule_id="JSON-EMBEDDED-SBOM-001",
                purpose="embedded-sbom-library",
            ))
    return findings


def _walk(
    value: Any,
    path: tuple[str | int, ...],
    inherited_context: str,
    rel_path: str,
    source_context: str,
) -> list[CryptoFinding]:
    findings: list[CryptoFinding] = []
    if isinstance(value, dict):
        if jwk := _jwk_finding(value, path, rel_path, source_context):
            findings.append(jwk)
            for key, child in value.items():
                if isinstance(child, (dict, list)):
                    key_text = str(key)
                    context = " ".join(part for part in (inherited_context, key_text) if part)
                    findings.extend(_walk(child, (*path, key_text), context, rel_path, source_context))
            return findings

        sib_bits, sib_curve, sib_role, consumed_keys = _extract_sibling_hints(value)
        alg_leaf_keys = [
            str(k) for k, v in value.items()
            if isinstance(v, str) and _SECURITY_KEY.search(" ".join(p for p in (inherited_context, str(k)) if p))
            and str(k) not in consumed_keys
            and _algorithm_matches(v, " ".join(p for p in (inherited_context, str(k)) if p))
        ]
        # Only apply sibling hints (keySize/curve/role) when the object has a single algorithm declaration.
        apply_siblings = len(alg_leaf_keys) == 1

        for key, child in value.items():
            key_text = str(key)
            if apply_siblings and key_text in consumed_keys and key_text != alg_leaf_keys[0]:
                continue
            context = " ".join(part for part in (inherited_context, key_text) if part)
            if isinstance(child, str) and apply_siblings and key_text == alg_leaf_keys[0]:
                location = _json_path((*path, key_text))
                for alg, variant, bits, curve, role, tok in _algorithm_matches(child, context):
                    eff_bits = bits or sib_bits
                    eff_curve = curve or (sib_curve if alg in {"EC", "ECDSA", "ECDH"} else None)
                    eff_role = role
                    if eff_role == CryptoRole.UNDETERMINED and sib_role is not None:
                        eff_role = sib_role
                    elif alg == "AES" and sib_role is not None:
                        eff_role = CryptoRole.SYMMETRIC_ENCRYPTION
                    eff_variant = variant
                    if eff_bits and (not eff_variant or eff_variant.upper() == alg.upper()) and alg in {"RSA", "DH", "DSA", "AES"}:
                        eff_variant = f"{alg}-{eff_bits}"
                    findings.append(_build_json_finding(
                        rel_path=rel_path,
                        location=location,
                        setting_key=key_text,
                        token=tok,
                        algorithm=alg,
                        variant=eff_variant,
                        key_size=eff_bits,
                        curve=eff_curve,
                        role=eff_role,
                        source_context=source_context,
                    ))
            else:
                findings.extend(
                    _walk(child, (*path, key_text), context, rel_path, source_context)
                )
    elif isinstance(value, list):
        for index, child in enumerate(value):
            findings.extend(
                _walk(child, (*path, index), inherited_context, rel_path, source_context)
            )
    elif isinstance(value, str) and _SECURITY_KEY.search(inherited_context):
        location = _json_path(path)
        setting_key = next(
            (str(part) for part in reversed(path) if isinstance(part, str)),
            "value",
        )
        for algorithm, variant, bits, curve, role, token in _algorithm_matches(
            value, inherited_context
        ):
            findings.append(_build_json_finding(
                rel_path=rel_path,
                location=location,
                setting_key=setting_key,
                token=token,
                algorithm=algorithm,
                variant=variant,
                key_size=bits,
                curve=curve,
                role=role,
                source_context=source_context,
            ))
    return findings


def scan_json(text: str, rel_path: str) -> StageOutput:
    """Parse JSON and report only recognizable cryptographic settings."""
    try:
        payload = json.loads(text)
    except (json.JSONDecodeError, RecursionError) as exc:
        return StageOutput(ok=False, reason=f"invalid JSON: {exc}")

    source_context = _source_context(rel_path)
    if isinstance(payload, dict):
        bom_findings = _embedded_bom_findings(payload, rel_path, source_context)
        if bom_findings is not None:
            return StageOutput(findings=bom_findings)

    try:
        findings = _walk(payload, (), "", rel_path, source_context)
    except RecursionError as exc:
        return StageOutput(ok=False, reason=f"JSON nesting is too deep: {exc}")
    return StageOutput(findings=findings)
