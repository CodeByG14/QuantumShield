"""Conservative discovery of cryptographic settings in JSON documents.

JSON is parsed as data, never executed. Only recognizable algorithms or
protocols under security-related keys produce potential findings; raw values
and key material are never copied into evidence.
"""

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
from quantumshield.discovery.scanner import _source_context
from quantumshield.discovery.stage import StageOutput

_SECURITY_KEY = re.compile(
    r"(?:algorithm|crypto|cipher|encrypt|decrypt|hash|hmac|mac|sign|signature|"
    r"jwt|jose|tls|ssl|key|kex|curve|group|protocol|security)",
    re.IGNORECASE,
)
_JWT_ALGORITHM = re.compile(r"(?<![A-Z0-9])(?P<family>HS|RS|PS|ES)(?P<bits>256|384|512)(?![A-Z0-9])", re.IGNORECASE)
_ALGORITHM_PATTERNS: tuple[tuple[re.Pattern[str], str, str | None, CryptoRole], ...] = (
    (re.compile(r"(?<![A-Z0-9])AES[-_ ]?(?:128|192|256)(?:[-_ ]?(?:GCM|CBC|CTR|XTS))?(?![A-Z0-9])", re.I), "AES", None, CryptoRole.SYMMETRIC_ENCRYPTION),
    (re.compile(r"(?<![A-Z0-9])SHA[-_ ]?(?:1|224|256|384|512)(?![A-Z0-9])", re.I), "SHA", None, CryptoRole.HASH),
    (re.compile(r"(?<![A-Z0-9])MD5(?![A-Z0-9])", re.I), "MD5", "MD5", CryptoRole.HASH),
    (re.compile(r"(?<![A-Z0-9])3DES(?![A-Z0-9])|(?<![A-Z0-9])TRIPLE[-_ ]?DES(?![A-Z0-9])", re.I), "3DES", "3DES", CryptoRole.SYMMETRIC_ENCRYPTION),
    (re.compile(r"(?<![A-Z0-9])DES(?![A-Z0-9])", re.I), "DES", "DES", CryptoRole.SYMMETRIC_ENCRYPTION),
    (re.compile(r"(?<![A-Z0-9])RC4(?![A-Z0-9])", re.I), "RC4", "RC4", CryptoRole.SYMMETRIC_ENCRYPTION),
    (re.compile(r"(?<![A-Z0-9])ECDSA(?![A-Z0-9])", re.I), "ECDSA", None, CryptoRole.SIGNATURE),
    (re.compile(r"(?<![A-Z0-9])ED25519(?![A-Z0-9])", re.I), "Ed25519", "Ed25519", CryptoRole.SIGNATURE),
    (re.compile(r"(?<![A-Z0-9])ED448(?![A-Z0-9])", re.I), "Ed448", "Ed448", CryptoRole.SIGNATURE),
    (re.compile(r"(?<![A-Z0-9])EDDSA(?![A-Z0-9])", re.I), "EdDSA", None, CryptoRole.SIGNATURE),
    (re.compile(r"(?<![A-Z0-9])X25519(?![A-Z0-9])", re.I), "X25519", "X25519", CryptoRole.KEY_ESTABLISHMENT),
    (re.compile(r"(?<![A-Z0-9])X448(?![A-Z0-9])", re.I), "X448", "X448", CryptoRole.KEY_ESTABLISHMENT),
    (re.compile(r"(?<![A-Z0-9])ECDH(?![A-Z0-9])", re.I), "ECDH", None, CryptoRole.KEY_ESTABLISHMENT),
    (re.compile(r"(?<![A-Z0-9])DH(?![A-Z0-9])", re.I), "DH", None, CryptoRole.KEY_ESTABLISHMENT),
    (re.compile(r"(?<![A-Z0-9])RSA(?![A-Z0-9])", re.I), "RSA", None, CryptoRole.UNDETERMINED),
    (re.compile(r"(?<![A-Z0-9])ML[-_ ]?KEM(?:[-_ ]?(?:512|768|1024))?(?![A-Z0-9])", re.I), "ML-KEM", None, CryptoRole.KEY_ESTABLISHMENT),
    (re.compile(r"(?<![A-Z0-9])ML[-_ ]?DSA(?:[-_ ]?(?:44|65|87))?(?![A-Z0-9])", re.I), "ML-DSA", None, CryptoRole.SIGNATURE),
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


def _algorithm_matches(value: str, context: str) -> list[tuple[str, str | None, CryptoRole, str]]:
    matches: list[tuple[str, str | None, CryptoRole, str]] = []
    seen: set[tuple[str, str | None, CryptoRole]] = set()
    upper_context = context.upper()

    for match in _JWT_ALGORITHM.finditer(value):
        family = match.group("family").upper()
        bits = match.group("bits")
        if family == "HS":
            algorithm, role = f"SHA-{bits}", CryptoRole.MAC
        elif family == "ES":
            algorithm, role = "ECDSA", CryptoRole.SIGNATURE
        else:
            algorithm, role = "RSA", CryptoRole.SIGNATURE
        variant = f"{family}{bits}"
        key = (algorithm, variant, role)
        if key not in seen:
            matches.append((*key, match.group(0)))
            seen.add(key)

    for pattern, algorithm, variant, default_role in _ALGORITHM_PATTERNS:
        for match in pattern.finditer(value):
            role = (
                CryptoRole.MAC
                if default_role == CryptoRole.HASH
                and re.search(r"(?:HMAC|MAC)", upper_context)
                else default_role
            )
            if algorithm == "RSA" and re.search(r"(?:SIGN|SIGNATURE|JWT|JOSE)", upper_context):
                role = CryptoRole.SIGNATURE
            if algorithm == "RSA" and re.search(r"(?:ENCRYPT|DECRYPT)", upper_context):
                role = CryptoRole.KEY_ESTABLISHMENT
            resolved_variant = variant or match.group(0).upper()
            resolved_algorithm = algorithm
            if algorithm == "SHA":
                normalized = re.sub(r"[-_ ]", "", match.group(0)).upper()
                resolved_variant = _HASH_VARIANTS.get(normalized)
                resolved_algorithm = resolved_variant or algorithm
            key = (resolved_algorithm, resolved_variant, role)
            if key not in seen:
                matches.append((*key, match.group(0)))
                seen.add(key)

    for match in _TLS_VERSION.finditer(value):
        token = re.sub(r"\s+", "", match.group(0))
        key = ("TLS", token, CryptoRole.UNDETERMINED)
        if key not in seen:
            matches.append((*key, match.group(0)))
            seen.add(key)
    return matches


def _walk(
    value: Any,
    path: tuple[str | int, ...],
    inherited_context: str,
    rel_path: str,
    source_context: str,
) -> list[CryptoFinding]:
    findings: list[CryptoFinding] = []
    if isinstance(value, dict):
        for key, child in value.items():
            key_text = str(key)
            context = " ".join(part for part in (inherited_context, key_text) if part)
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
        for algorithm, variant, role, token in _algorithm_matches(
            value, inherited_context
        ):
            evidence = Evidence(
                file_path=rel_path,
                evidence_type=EvidenceType.KEYWORD,
                detection_method=DetectionMethod.JSON,
                rule_id="JSON-CRYPTO-SETTING-001",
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
            findings.append(
                CryptoFinding(
                    algorithm=algorithm,
                    variant=variant,
                    role=role,
                    purpose="static-json-cryptographic-setting",
                    status=FindingStatus.POTENTIAL,
                    evidence=[evidence],
                    assumptions=[
                        "A JSON setting indicates configured or declared cryptographic capability; it does not establish runtime use."
                    ],
                )
            )
    return findings


def scan_json(text: str, rel_path: str) -> StageOutput:
    """Parse JSON and report only recognizable cryptographic settings."""
    try:
        payload = json.loads(text)
    except (json.JSONDecodeError, RecursionError) as exc:
        return StageOutput(ok=False, reason=f"invalid JSON: {exc}")

    try:
        findings = _walk(payload, (), "", rel_path, _source_context(rel_path))
    except RecursionError as exc:
        return StageOutput(ok=False, reason=f"JSON nesting is too deep: {exc}")
    return StageOutput(findings=findings)
