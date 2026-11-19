"""
Manifest stage: crypto-capable libraries declared in requirements.txt / pyproject.toml.

A declared dependency shows capability, not use, so findings are POTENTIAL with
MEDIUM confidence and no algorithm: the manifest alone cannot say which
algorithms the code actually calls.
"""

import json
import re
import tomllib

from quantumshield.common.models import (
    Confidence,
    CryptoFinding,
    DetectionMethod,
    Evidence,
    EvidenceType,
    FindingStatus,
)
from quantumshield.discovery.stage import StageOutput

KNOWN_CRYPTO_LIBS = {
    "cryptography": "RSA, ECC, DH, AES, SHA-2 and X.509 support",
    "pycryptodome": "RSA, ECC, DH, AES, DES, hashing",
    "pycryptodomex": "RSA, ECC, DH, AES, DES, hashing",
    "pyopenssl": "TLS and X.509 via OpenSSL",
    "pynacl": "X25519, Ed25519, libsodium primitives",
    "rsa": "RSA encryption and signatures",
    "ecdsa": "ECDSA signatures",
    "paramiko": "SSH (RSA, ECDSA, Ed25519 host and user keys)",
    "crypto-js": "JavaScript cryptographic primitives; APIs and algorithms depend on application calls",
    "node-forge": "JavaScript cryptographic primitives; APIs and algorithms depend on application calls",
    "jsonwebtoken": "JWT signing and verification; algorithm depends on application configuration",
    "jose": "JOSE/JWT signing and verification; algorithm depends on application configuration",
    "@noble/curves": "JavaScript elliptic-curve cryptography; APIs depend on application calls",
    "@noble/ciphers": "JavaScript cipher implementations; APIs depend on application calls",
    "@noble/hashes": "JavaScript hash implementations; APIs depend on application calls",
}

_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def _canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _package_name(spec: str) -> str | None:
    m = _NAME.match(spec)
    return _canonical(m.group(1)) if m else None


def _requirements(text: str) -> list[tuple[str, int, str]]:
    found = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.split(" #")[0].strip()
        if not line or line.startswith(("#", "-", "git+", "http")):
            continue
        name = _package_name(line)
        if name:
            found.append((name, lineno, line))
    return found


def _pyproject(text: str) -> list[tuple[str, int, str]]:
    data = tomllib.loads(text)  # raises tomllib.TOMLDecodeError on invalid TOML
    specs: list[str] = []
    project = data.get("project", {})
    specs += [s for s in project.get("dependencies", []) if isinstance(s, str)]
    for group in project.get("optional-dependencies", {}).values():
        specs += [s for s in group if isinstance(s, str)]
    for group in data.get("dependency-groups", {}).values():
        specs += [s for s in group if isinstance(s, str)]  # PEP 735; include-group dicts skipped
    specs += list(data.get("tool", {}).get("poetry", {}).get("dependencies", {}))

    lines = text.splitlines()
    found = []
    for spec in specs:
        name = _package_name(spec)
        if not name:
            continue
        lineno = next(
            (
                i
                for i, ln in enumerate(lines, start=1)
                if not ln.lstrip().startswith("#")
                and re.search(rf"(?<![\w.-]){re.escape(name)}(?![\w.-])", _canonical_line(ln))
            ),
            None,
        )
        found.append((name, lineno, spec))
    return found


def _package_json(text: str) -> list[tuple[str, int, str, str]]:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("package.json must contain a JSON object")
    dependencies: list[tuple[str, str, str]] = []
    for section, scope in (
        ("dependencies", "runtime"),
        ("optionalDependencies", "optional"),
        ("peerDependencies", "peer"),
        ("devDependencies", "development"),
    ):
        values = data.get(section, {})
        if values is None:
            continue
        if not isinstance(values, dict) or any(
            not isinstance(name, str) or not isinstance(version, str)
            for name, version in values.items()
        ):
            raise ValueError(f"package.json {section} must be an object of package names and version strings")
        dependencies.extend((name, version, scope) for name, version in values.items())

    lines = text.splitlines()
    result: list[tuple[str, int, str, str]] = []
    for name, version, scope in dependencies:
        normalized = _canonical(name)
        line = next(
            (
                number
                for number, content in enumerate(lines, start=1)
                if f'"{name}"' in content
            ),
            None,
        )
        result.append((normalized, line, f"{name}@{version}", scope))
    return result


def _canonical_line(line: str) -> str:
    return re.sub(r"[-_.]+", "-", line).lower()


def scan_manifest(text: str, rel_path: str, file_name: str) -> StageOutput:
    try:
        if file_name == "pyproject.toml":
            deps = [(name, line, spec, "declared") for name, line, spec in _pyproject(text)]
        elif file_name == "package.json":
            deps = _package_json(text)
        else:
            deps = [(name, line, spec, "declared") for name, line, spec in _requirements(text)]
    except tomllib.TOMLDecodeError as exc:
        return StageOutput(ok=False, reason=f"invalid TOML: {exc}")
    except (json.JSONDecodeError, ValueError) as exc:
        return StageOutput(ok=False, reason=f"invalid manifest: {exc}")

    by_lib: dict[str, list[tuple[int | None, str, str]]] = {}
    for name, lineno, spec, scope in deps:
        if name in KNOWN_CRYPTO_LIBS:
            by_lib.setdefault(name, []).append((lineno, spec, scope))

    findings = []
    for lib, entries in sorted(by_lib.items()):
        evidence = [
            Evidence(
                file_path=rel_path,
                line_start=lineno,
                evidence_type=EvidenceType.DEPENDENCY,
                detection_method=DetectionMethod.MANIFEST,
                rule_id="MANIFEST-001",
                excerpt=spec,
                confidence=Confidence.MEDIUM,
                metadata={
                    "package": lib,
                    "capability": KNOWN_CRYPTO_LIBS[lib],
                    "dependency_scope": scope,
                    "source_context": "manifest",
                },
            )
            for lineno, spec, scope in entries
        ]
        findings.append(
            CryptoFinding(
                algorithm=f"library:{lib}",
                status=FindingStatus.POTENTIAL,
                evidence=evidence,
            )
        )
    return StageOutput(findings=findings)
