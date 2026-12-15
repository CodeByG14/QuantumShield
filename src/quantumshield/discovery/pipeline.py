"""
Discovery pipeline: walk a project once, classify every file exactly once,
run the applicable stages, and return findings plus an honest coverage report.

Stages (chosen by file name / extension):
  source    Python, Java, JavaScript, and TypeScript source extensions
  manifest  requirements*.txt, pyproject.toml, package.json, pom.xml
  json      cryptographic settings in JSON documents
  xml       cryptographic settings in XML documents
  x509      .pem .crt .cer .der .key
Extension-only detection (.p12 .pfx .jks) yields a finding but is recorded as
unsupported-in-scope in coverage, since the contents are never examined.
"""

import os
from pathlib import Path, PurePosixPath
from typing import Any

from quantumshield.common.models import (
    CoverageReport,
    CryptoFinding,
    FileRecord,
    FileScope,
    FileStageResult,
    ScanResult,
    StageStatus,
    assign_ids,
)
from quantumshield.discovery.artifact_scanner import detect_artifact
from quantumshield.discovery.manifest_scanner import scan_manifest
from quantumshield.discovery.json_scanner import scan_json
from quantumshield.discovery.rules import CompiledRule, load_rules
from quantumshield.discovery.scanner import LANGUAGE_BY_SUFFIX, scan_source
from quantumshield.discovery.stage import StageOutput
from quantumshield.discovery.tls_scanner import scan_tls_endpoints, TLSEndpointResult
from quantumshield.discovery.x509_scanner import scan_x509
from quantumshield.discovery.xml_scanner import scan_xml
from quantumshield.discovery.config_scanner import is_config_candidate, scan_config
from quantumshield.discovery.rootfs_scanner import scan_rootfs

DEFAULT_RULES = Path(__file__).with_name("patterns.yaml")
MAX_FILE_BYTES = 2_000_000
SKIP_DIRS = {
    ".git", ".hg", ".svn", "__pycache__", ".venv", "venv", "node_modules",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", ".idea", ".vscode",
    "vendor", ".next", ".nuxt",
}
X509_SUFFIXES = {".pem", ".crt", ".cer", ".der", ".key"}
ROOT_OUTPUT_DIRS = {"dist", "build", "target", "coverage"}
SUPPORTED_MANIFESTS = {"pyproject.toml", "package.json", "pom.xml"}
EXCLUDED_LOCKFILES = {
    "pipfile.lock",
    "poetry.lock",
    "uv.lock",
    "gradle.lockfile",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
}
UNSUPPORTED_MANIFESTS = {
    "pipfile",
    "build.gradle",
    "build.gradle.kts",
}
UNRELATED_ASSET_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp", ".tif", ".tiff",
    ".mp3", ".wav", ".ogg", ".mp4", ".mov", ".avi", ".mkv",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".pyc", ".pyo", ".class", ".jar", ".war", ".o", ".a", ".so", ".dll", ".exe",
}


def _stages_for(name: str) -> list[str]:
    lower = name.lower()
    suffix = PurePosixPath(lower).suffix
    if suffix in LANGUAGE_BY_SUFFIX:
        return ["source"]
    if lower in SUPPORTED_MANIFESTS or (lower.startswith("requirements") and lower.endswith(".txt")):
        return ["manifest"]
    if suffix == ".json" and lower not in UNSUPPORTED_MANIFESTS and lower not in EXCLUDED_LOCKFILES:
        return ["json"]
    if suffix == ".xml" and lower not in UNSUPPORTED_MANIFESTS and lower not in EXCLUDED_LOCKFILES:
        return ["xml"]
    if suffix in X509_SUFFIXES:
        return ["x509"]
    if is_config_candidate(name):
        return ["config"]
    return []


def _classify_file(name: str, rel_path: str = "") -> tuple[FileScope, str, list[str]]:
    lower = PurePosixPath(name).name.lower()
    suffix = PurePosixPath(lower).suffix
    stages = _stages_for(lower)
    if "source" in stages:
        language = LANGUAGE_BY_SUFFIX[suffix].value
        if language in {"jsx", "tsx"}:
            language = "javascript" if language == "jsx" else "typescript"
        return FileScope.IN_SCOPE, f"source:{language}", stages
    if "manifest" in stages:
        language = "javascript" if lower == "package.json" else "java" if lower == "pom.xml" else "python"
        return FileScope.IN_SCOPE, f"manifest:{language}", stages
    if "json" in stages:
        return FileScope.IN_SCOPE, "json:structured-data", stages
    if "xml" in stages:
        return FileScope.IN_SCOPE, "xml:structured-data", stages
    if "x509" in stages:
        return FileScope.IN_SCOPE, "artifact:certificate-or-key", stages
    if "config" in stages:
        return FileScope.IN_SCOPE, "configuration:selected", stages
    if lower in EXCLUDED_LOCKFILES or (
        lower.endswith(".lockfile")
        and any(part.lower() == "gradle" for part in PurePosixPath(rel_path).parts)
    ):
        return FileScope.EXCLUDED, "excluded:lockfile", []
    if lower in UNSUPPORTED_MANIFESTS:
        return FileScope.UNSUPPORTED_IN_SCOPE, "manifest:unsupported-format", []
    if suffix in {".p12", ".pfx", ".jks"}:
        return FileScope.UNSUPPORTED_IN_SCOPE, "artifact:unsupported-container", []
    if suffix == ".zip":
        return FileScope.UNSUPPORTED_IN_SCOPE, "archive:nested-zip", []
    if suffix in UNRELATED_ASSET_SUFFIXES:
        return FileScope.EXCLUDED, "unrelated:asset-or-binary", []
    return FileScope.EXCLUDED, "unrelated:unrecognized-format", []


def _excluded_directory(rel: str) -> str | None:
    parts = PurePosixPath(rel).parts[:-1]
    for index, part in enumerate(parts):
        if part in SKIP_DIRS:
            return part
        if index == 0 and part in ROOT_OUTPUT_DIRS:
            return part
    return None


def _decode(data: bytes) -> tuple[str | None, str | None]:
    try:
        return data.decode("utf-8-sig"), None
    except UnicodeDecodeError as exc:
        return None, f"not valid UTF-8 (byte offset {exc.start})"


def _run_stage(stage: str, data: bytes, rel: str, name: str, rules: list[CompiledRule]) -> StageOutput:
    if stage == "x509":
        return scan_x509(data, rel)
    text, error = _decode(data)
    if error:
        return StageOutput(ok=False, reason=error)
    if stage == "source":
        return scan_source(text, rel, LANGUAGE_BY_SUFFIX[PurePosixPath(name.lower()).suffix], rules)
    if stage == "config":
        return scan_config(text, rel)
    if stage == "json":
        return scan_json(text, rel)
    if stage == "xml":
        return scan_xml(text, rel)
    return scan_manifest(text, rel, name.lower())


def _process_file(
    path: Path,
    rel: str,
    rules: list[CompiledRule],
    max_bytes: int,
    stages: list[str],
    scope: FileScope,
    scope_category: str,
):
    findings: list[CryptoFinding] = detect_artifact(rel)
    if not stages:
        return FileRecord.from_stage_results(
            rel,
            [],
            scope=scope,
            scope_category=scope_category,
        ), findings

    results: list[FileStageResult] = []
    try:
        data = path.read_bytes()
    except OSError as exc:
        reason = f"cannot read file: {exc.strerror or type(exc).__name__}"
        results = [FileStageResult(path=rel, stage=s, status=StageStatus.FAILED, reason=reason) for s in stages]
        return FileRecord.from_stage_results(
            rel, results, scope=scope, scope_category=scope_category
        ), findings

    for stage in stages:
        try:
            out = _run_stage(stage, data, rel, path.name, rules)
        except Exception as exc:  # a scanner bug must show up as FAILED, never crash or pass silently
            out = StageOutput(ok=False, reason=f"internal error: {type(exc).__name__}: {exc}")
        findings.extend(out.findings)
        results.append(
            FileStageResult(
                path=rel,
                stage=stage,
                status=StageStatus.SUCCESS if out.ok else StageStatus.FAILED,
                reason=out.reason,
            )
        )
    return FileRecord.from_stage_results(
        rel, results, scope=scope, scope_category=scope_category
    ), findings


def run_scan(
    target: str | Path,
    rules_path: str | Path = DEFAULT_RULES,
    max_file_bytes: int = MAX_FILE_BYTES,
    tls_endpoints: list[tuple[str, int]] | None = None,
    rootfs: str | Path | None = None,
) -> ScanResult:
    root = Path(target)
    if not root.is_dir():
        raise NotADirectoryError(f"scan target is not a directory: {root}")
    rules = load_rules(rules_path)

    records: list[FileRecord] = []
    findings: list[CryptoFinding] = []
    rootfs_coverage: CoverageReport | None = None

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for d in dirnames:
            p = Path(dirpath) / d
            if p.is_symlink():
                rel = p.relative_to(root).as_posix()
                records.append(FileRecord.from_stage_results(
                    rel,
                    [],
                    skip_reason="symlinked directory not followed",
                    scope=FileScope.EXCLUDED,
                    scope_category="excluded:symlink-directory",
                ))
        for name in sorted(filenames):
            path = Path(dirpath) / name
            rel = path.relative_to(root).as_posix()
            scope, category, stages = _classify_file(name, rel)
            skipped_dir = _excluded_directory(rel)
            if skipped_dir:
                scope = FileScope.EXCLUDED
                category = f"excluded:directory:{skipped_dir}"
                reason = f"excluded by policy (directory: {skipped_dir})"
            elif path.is_symlink():
                reason = "symlink not followed"
            elif path.stat().st_size > max_file_bytes:
                reason = f"larger than {max_file_bytes} bytes"
            elif scope == FileScope.EXCLUDED:
                if category == "excluded:lockfile":
                    reason = "excluded by policy (lockfile)"
                else:
                    reason = f"outside supported scanning scope ({category})"
            else:
                reason = None
            if reason:
                records.append(FileRecord.from_stage_results(
                    rel,
                    [],
                    skip_reason=reason,
                    scope=scope,
                    scope_category=category,
                ))
                continue
            record, file_findings = _process_file(
                path, rel, rules, max_file_bytes, stages, scope, category
            )
            records.append(record)
            findings.extend(file_findings)

    # Rootfs inventory is a separate coverage scope. It only examines an
    # explicitly supplied, already-extracted directory and never scans live OS
    # paths or follows symlinks.
    if rootfs is not None:
        rootfs_findings, rootfs_coverage = scan_rootfs(
            rootfs, max_metadata_bytes=max_file_bytes
        )
        findings.extend(rootfs_findings)

    # TLS endpoint scanning
    if tls_endpoints:
        tls_results: list[TLSEndpointResult] = scan_tls_endpoints(tls_endpoints)
        for tls_result in tls_results:
            # Add findings from TLS scan
            findings.extend(tls_result.findings)
            # Add coverage record for endpoint
            endpoint_path = f"tls://{tls_result.host}:{tls_result.port}"
            if tls_result.handshake_successful:
                records.append(FileRecord.from_stage_results(
                    endpoint_path,
                    [FileStageResult(path=endpoint_path, stage="tls", status=StageStatus.SUCCESS, reason=None)]
                ))
            else:
                records.append(FileRecord.from_stage_results(
                    endpoint_path,
                    [FileStageResult(path=endpoint_path, stage="tls", status=StageStatus.FAILED, reason=tls_result.error_message)]
                ))

    records.sort(key=lambda r: r.path)
    return ScanResult(
        findings=assign_ids(findings),
        coverage=CoverageReport.from_records(records),
        rootfs_coverage=rootfs_coverage,
    )
