from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from quantumshield.common.models import (
    Confidence,
    CoverageReport,
    CryptoFinding,
    CryptoRole,
    DetectionMethod,
    Evidence,
    EvidenceType,
    FileRecord,
    FindingStatus,
    ScanResult,
    assign_ids,
)

KNOWN_CRYPTO_PACKAGES = {
    "crypto-js",
    "openssl",
    "libcrypto",
    "libssl",
    "boringssl",
    "bouncycastle",
    "nss",
    "libgcrypt",
    "gnutls",
    "wolfssl",
    "matrixssl",
    "mbedtls",
    "tlslite",
    "cryptography",
    "pycryptodome",
    "pycryptodomex",
    "pynacl",
    "pyopenssl",
    "rsa",
    "ecdsa",
    "paramiko",
}


def _canonical_name(value: str | None) -> str:
    if not value:
        return ""
    return re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")


def _package_kind(purl: str | None) -> str | None:
    if not purl or not purl.startswith("pkg:"):
        return None
    kind = purl[4:].split("/", 1)[0]
    return kind.strip() or None


def _is_known_crypto_package(name: str | None, purl: str | None = None) -> bool:
    canonical = _canonical_name(name)
    if not canonical:
        return False
    purl_name = _canonical_name(purl.rsplit("@", 1)[0].split("/", 1)[-1] if purl and "@" in purl else "") if purl else ""
    if canonical in KNOWN_CRYPTO_PACKAGES or purl_name in KNOWN_CRYPTO_PACKAGES:
        return True
    needles = ("crypto", "openssl", "gnutls", "gcrypt", "nss", "tls", "ssl", "bouncycastle")
    return any(needle in canonical for needle in needles) and "log" not in canonical and "logger" not in canonical


def _relationship_label(component_ref: str | None, dependencies: list[dict[str, Any]], component_map: dict[str, Any]) -> str:
    if not dependencies:
        return "unknown"
    ref = str(component_ref or "").strip()
    if not ref:
        return "unknown"
    direct_dependents = [d for d in dependencies if ref in (d.get("dependsOn") or [])]
    if direct_dependents:
        return "direct"
    if any(ref in (d.get("dependsOn") or []) for d in dependencies):
        return "transitive"
    if ref in component_map:
        return "unknown"
    return "unknown"


def _validate_cyclonedx(payload: dict[str, Any]) -> None:
    """Validate the stable JSON fields used for inventory across CycloneDX releases.

    Full-version JSON schemas are intentionally not used here: pinning the
    importer to one schema version rejects otherwise compatible BOMs and
    vendor extensions. The importer only consumes common inventory fields.
    """
    spec_version = payload.get("specVersion")
    if payload.get("bomFormat") != "CycloneDX":
        raise ValueError("CycloneDX SBOM must include a bomFormat of 'CycloneDX'.")
    if not isinstance(spec_version, str) or not re.fullmatch(r"1\.\d+", spec_version):
        raise ValueError("CycloneDX SBOM must include a supported 1.x specVersion such as '1.2'.")
    version = payload.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise ValueError("CycloneDX SBOM must include a positive integer document version.")
    components = payload.get("components", [])
    if not isinstance(components, list):
        raise ValueError("CycloneDX SBOM components must be an array when present.")
    metadata = payload.get("metadata")
    if metadata is not None and not isinstance(metadata, dict):
        raise ValueError("CycloneDX SBOM metadata must be an object when present.")
    if isinstance(metadata, dict) and metadata.get("component") is not None and not isinstance(metadata["component"], dict):
        raise ValueError("CycloneDX SBOM metadata.component must be an object when present.")
    dependencies = payload.get("dependencies", [])
    if not isinstance(dependencies, list) or any(not isinstance(item, dict) for item in dependencies):
        raise ValueError("CycloneDX SBOM dependencies must be an array of objects when present.")


def _iter_cyclonedx_components(components: Any):
    if not isinstance(components, list):
        raise ValueError("CycloneDX SBOM components must be an array.")
    stack = list(reversed(components))
    visited = 0
    while stack:
        component = stack.pop()
        if not isinstance(component, dict):
            raise ValueError("CycloneDX SBOM components must contain only objects.")
        visited += 1
        if visited > 100_000:
            raise ValueError("CycloneDX SBOM contains too many components to import safely.")
        yield component
        nested = component.get("components")
        if nested is not None and not isinstance(nested, list):
            raise ValueError("CycloneDX component components must be an array when present.")
        if isinstance(nested, list):
            stack.extend(reversed(nested))


def _iter_spdx_packages(packages: Any):
    if isinstance(packages, list):
        return [p for p in packages if isinstance(p, dict)]
    return []


def _sbom_finding_for_component(
    *,
    component: dict[str, Any],
    input_name: str,
    format_name: str,
    format_version: str,
    relationship: str,
    package_id: str,
) -> CryptoFinding:
    name = str(component.get("name") or "").strip() or "unknown-package"
    version = str(component.get("version") or component.get("versionInfo") or "").strip()
    purl = str(component.get("purl") or component.get("referenceLocator") or "").strip() or None
    ecosystem = _package_kind(purl) or str(component.get("type") or "package").strip() or "unknown"
    metadata = {
        "import_source": "sbom",
        "package": name,
        "version": version or "unknown",
        "package_id": package_id,
        "ecosystem": ecosystem,
        "relationship": relationship,
        "document_format": format_name,
        "document_version": format_version,
        "catalogue_rule": "SBOM-CRYPTO-LIBRARY-001",
    }
    if purl:
        metadata["purl"] = purl[:2048]
    if component.get("supplier"):
        metadata["supplier"] = str(component["supplier"])[:2048]
    if component.get("author"):
        metadata["author"] = str(component["author"])[:2048]
    if component.get("licenses"):
        metadata["licenses"] = json.dumps(component["licenses"], ensure_ascii=False)[:2048]
    if component.get("hashes"):
        metadata["hashes"] = json.dumps(component["hashes"], ensure_ascii=False)[:2048]
    evidence = [
        Evidence(
            file_path=input_name,
            evidence_type=EvidenceType.DEPENDENCY,
            detection_method=DetectionMethod.SBOM,
            rule_id="SBOM-CRYPTO-LIBRARY-001",
            excerpt=f"SBOM declared {name} {version} ({ecosystem})",
            confidence=Confidence.MEDIUM,
            metadata=metadata,
        )
    ]
    return CryptoFinding(
        algorithm=f"library:{_canonical_name(name)}",
        variant=(f"{name} {version}".strip())[:255],
        role=CryptoRole.UNDETERMINED,
        status=FindingStatus.POTENTIAL,
        evidence=evidence,
        evidence_gap_reason=(
            "SBOM package declaration is not proof of active application use, specific algorithm invocation, or cryptographic role. "
            "This finding requires code review or direct runtime evidence before it can be treated as a confirmed usage claim."
        ),
        assumptions=[
            "Package presence in the SBOM does not prove the library is used by the shipped application or that a specific algorithm is invoked.",
            "The imported inventory may be incomplete, stale, or lack runtime context.",
        ],
    )


def parse_sbom_file(path: str | Path, *, input_name: str | None = None) -> ScanResult:
    """Parse validated CycloneDX or SPDX JSON SBOM data into a QuantumShield ScanResult."""
    file_path = Path(path)
    evidence_path = input_name or file_path.name
    if not file_path.is_file():
        raise FileNotFoundError(f"SBOM file not found: {file_path}")
    try:
        payload = json.loads(file_path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"SBOM file is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("SBOM JSON document must be an object at the top level.")

    findings: list[CryptoFinding] = []
    component_map: dict[str, dict[str, Any]] = {}
    dependencies: list[dict[str, Any]] = []

    if payload.get("bomFormat") == "CycloneDX":
        spec_version = str(payload.get("specVersion", "")).strip()
        _validate_cyclonedx(payload)
        deps = payload.get("dependencies") if isinstance(payload.get("dependencies"), list) else []
        dependencies = [d for d in deps if isinstance(d, dict)]
        metadata = payload.get("metadata")
        root_components = list(payload.get("components", []))
        if isinstance(metadata, dict) and isinstance(metadata.get("component"), dict):
            root_components.insert(0, metadata["component"])
        for component in _iter_cyclonedx_components(root_components):
            ref = str(component.get("bom-ref") or component.get("name") or "").strip()
            if ref:
                component_map[ref] = component
            name = str(component.get("name") or "").strip()
            purl = str(component.get("purl") or "").strip() or None
            if not name or not _is_known_crypto_package(name, purl):
                continue
            relationship = _relationship_label(ref or name, dependencies, component_map)
            package_id = component.get("bom-ref") or f"{name}:{version if (version := str(component.get('version') or '')) else 'unknown'}"
            findings.append(_sbom_finding_for_component(
                component=component,
                input_name=evidence_path,
                format_name="CycloneDX",
                format_version=spec_version,
                relationship=relationship,
                package_id=str(package_id)[:2048],
            ))

    elif (
        isinstance(payload.get("spdxVersion"), str)
        and re.fullmatch(r"SPDX-2\.\d+", payload["spdxVersion"])
    ):
        raw_packages = payload.get("packages")
        if not isinstance(raw_packages, list):
            raise ValueError("SPDX SBOM must include a packages array.")
        packages = _iter_spdx_packages(raw_packages)
        if len(packages) != len(raw_packages):
            raise ValueError("SPDX SBOM packages must contain only objects.")
        for package in packages:
            name = str(package.get("name") or "").strip()
            refs = package.get("externalRefs") if isinstance(package.get("externalRefs"), list) else []
            purl = next((str(ref.get("referenceLocator")) for ref in refs if isinstance(ref, dict) and str(ref.get("referenceLocator", "")).startswith("pkg:")), None)
            if not name or not _is_known_crypto_package(name, purl):
                continue
            relationship = "unknown"
            findings.append(_sbom_finding_for_component(
                component={
                    "name": name,
                    "version": package.get("versionInfo"),
                    "purl": purl,
                    "type": "package",
                    "supplier": package.get("supplier") or package.get("originator"),
                    "licenses": package.get("licenseConcluded"),
                    "hashes": package.get("checksums"),
                },
                input_name=evidence_path,
                format_name="SPDX",
                format_version=str(payload.get("spdxVersion", "unknown")),
                relationship=relationship,
                package_id=str(package.get("SPDXID") or name)[:2048],
            ))

    else:
        raise ValueError(
            "Unsupported or unrecognized SBOM format; supported inputs are CycloneDX JSON "
            "(numeric specVersion) and SPDX JSON 2.x."
        )

    records = [FileRecord(path=evidence_path, outcome="analyzed")]  # type: ignore[arg-type]
    return ScanResult(findings=assign_ids(findings), coverage=CoverageReport.from_records(records))


__all__ = [
    "KNOWN_CRYPTO_PACKAGES",
    "parse_sbom_file",
]
