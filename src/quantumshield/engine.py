"""Small, importable interface to the existing QuantumShield engine.

The facade deliberately delegates to the existing discovery, scoring,
migration-planning, compliance, and diff implementations. It does not write
output files or invoke the command-line interface.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import date
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from quantumshield.common.models import AssessmentResult, ProjectContext
from quantumshield.compliance.checker import (
    ComplianceAssessmentError,
    check_compliance,
)
from quantumshield.compliance.rules import ComplianceRulesError
from quantumshield.discovery.pipeline import run_scan
from quantumshield.discovery.sbom_scanner import parse_sbom_file
from quantumshield.monitor.diff import diff_assessments
from quantumshield.scoring.assessment_writer import build_assessment
from quantumshield.scoring.migration_plan_writer import build_migration_plan


class EngineError(RuntimeError):
    """Base class for expected, user-safe engine errors."""


class BadTargetError(EngineError):
    """The scan target or extracted root filesystem is invalid."""


class InvalidContextError(EngineError):
    """The supplied project context cannot be validated."""


class InvalidAssessmentError(EngineError):
    """An operation received an unsupported assessment input."""


def _require_directory(value: str | Path, label: str) -> Path:
    """Return an existing absolute directory without consulting the CWD."""
    try:
        path = Path(value).expanduser()
    except (TypeError, ValueError) as exc:
        raise BadTargetError(f"{label} must be a valid filesystem path.") from exc

    if not path.is_absolute():
        raise BadTargetError(f"{label} must be an absolute path.")

    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise BadTargetError(f"{label} must refer to an existing directory.") from exc

    if not resolved.is_dir():
        raise BadTargetError(f"{label} must refer to an existing directory.")

    return resolved


def _resolve_context(
    context: ProjectContext | Mapping[str, Any] | None,
    target: Path,
    project_name: str | None = None,
) -> tuple[ProjectContext, bool]:
    if project_name is not None:
        if not isinstance(project_name, str) or not project_name.strip():
            raise InvalidContextError("project_name must be a non-empty string.")
        project_name = project_name.strip()

    if context is None:
        # The durable project name must not be inferred from a random temporary
        # workspace directory. No risk context was supplied in this branch.
        return (
            ProjectContext(
                project_name=project_name or target.name or "unnamed-project",
                asset_contexts=[],
            ),
            False,
        )

    try:
        if isinstance(context, ProjectContext):
            resolved_context = context
        else:
            resolved_context = ProjectContext.model_validate(context)
        if project_name is not None:
            # The persistent project record is authoritative for display name;
            # context fields still supply the risk/context overrides.
            resolved_context = resolved_context.model_copy(
                update={"project_name": project_name}
            )
        return resolved_context, True
    except (ValidationError, TypeError, ValueError) as exc:
        raise InvalidContextError(
            "Project context is invalid; check its fields and values."
        ) from exc

def _require_assessment(value: AssessmentResult, argument: str = "assessment") -> AssessmentResult:
    if not isinstance(value, AssessmentResult):
        raise InvalidAssessmentError(f"{argument} must be an AssessmentResult model.")
    return value


def scan(
    target: str | Path,
    *,
    rootfs: str | Path | None = None,
    context: ProjectContext | Mapping[str, Any] | None = None,
    project_name: str | None = None,
    context_loaded: bool | None = None,
) -> AssessmentResult:
    """Scan an absolute project directory and return its risk assessment.

    ``rootfs`` optionally names an existing, already-extracted root filesystem
    directory. Live TLS endpoint scanning is intentionally not part of this
    minimal public interface.

    ``project_name`` is the durable display name and must not be derived from a
    random temporary workspace folder. ``context_loaded`` can explicitly tell
    the report whether user risk context was supplied; pass False when only a
    database-owned project name was injected into an otherwise empty context.

    The function performs no output-file writes. Relative paths are rejected
    so callers, including future backend workers, must resolve paths explicitly.
    """
    target_path = _require_directory(target, "target")
    rootfs_path = _require_directory(rootfs, "rootfs") if rootfs is not None else None
    project_context, inferred_context_loaded = _resolve_context(
        context, target_path, project_name=project_name
    )
    if context_loaded is not None and not isinstance(context_loaded, bool):
        raise InvalidContextError("context_loaded must be a boolean or None.")
    effective_context_loaded = (
        inferred_context_loaded if context_loaded is None else context_loaded
    )

    try:
        scan_result = run_scan(target_path, rootfs=rootfs_path)
        return build_assessment(
            scan_result,
            target=target_path,
            context=project_context,
            context_loaded=effective_context_loaded,
        )
    except OSError as exc:
        raise EngineError(
            "The scan could not complete because an input file or scanner resource could not be read."
        ) from exc


def sbom(
    target: str | Path,
    *,
    input_name: str | None = None,
    context: ProjectContext | Mapping[str, Any] | None = None,
    project_name: str | None = None,
    context_loaded: bool | None = None,
    assessment_id: str | None = None,
    scan_timestamp: date | Any | None = None,
    assessment_year: int | None = None,
) -> AssessmentResult:
    """Assess an explicit SBOM JSON file without treating arbitrary JSON as a scan target."""
    try:
        path = Path(target).expanduser()
    except (TypeError, ValueError) as exc:
        raise BadTargetError("target must be a valid filesystem path.") from exc

    if not path.is_absolute():
        raise BadTargetError("target must be an absolute path.")
    if not path.is_file():
        raise BadTargetError("target must refer to an existing SBOM file.")

    project_context, inferred_context_loaded = _resolve_context(
        context, path.parent, project_name=project_name or path.stem
    )
    if context_loaded is not None and not isinstance(context_loaded, bool):
        raise InvalidContextError("context_loaded must be a boolean or None.")
    effective_context_loaded = (
        inferred_context_loaded if context_loaded is None else context_loaded
    )

    try:
        scan_result = parse_sbom_file(path, input_name=input_name)
        assessment = build_assessment(
            scan_result,
            target=path,
            context=project_context,
            context_loaded=effective_context_loaded,
            assessment_id=assessment_id,
            scan_timestamp=scan_timestamp,
            assessment_year=assessment_year,
        )
        limitations = list(assessment.limitations)
        limitations.append(
            "Input provenance: imported from SBOM; source code was not rescanned."
        )
        if not scan_result.findings:
            limitations.append(
                "No supported cryptographic-library packages were identified in the imported SBOM. "
                "This does not prove that the source contains no cryptography."
            )
        return assessment.model_copy(update={"limitations": limitations})
    except (OSError, ValueError, TypeError) as exc:
        raise EngineError(f"The SBOM could not be parsed or assessed: {exc}") from exc


def scan_zip(
    target: str | Path,
    *,
    context: ProjectContext | Mapping[str, Any] | None = None,
    project_name: str | None = None,
    context_loaded: bool | None = None,
    assessment_id: str | None = None,
    scan_timestamp: date | Any | None = None,
    assessment_year: int | None = None,
) -> AssessmentResult:
    """Scan an uploaded ZIP archive using the same engine pipeline as directory scans."""
    from quantumshield.discovery.zip_adapter import ZipScanError, scan_zip as _scan_zip

    try:
        return _scan_zip(
            target,
            context=context,
            project_name=project_name,
            context_loaded=context_loaded,
            assessment_id=assessment_id,
            scan_timestamp=scan_timestamp,
            assessment_year=assessment_year,
        )
    except ZipScanError as exc:
        raise EngineError(str(exc)) from exc


def plan(
    assessment: AssessmentResult,
    *,
    start_date: date | str | None = None,
    weekly_capacity_person_days: float = 10.0,
) -> dict[str, Any]:
    """Build a migration plan from a validated assessment model."""
    assessment = _require_assessment(assessment)
    try:
        return build_migration_plan(
            assessment,
            start_date=start_date,
            weekly_capacity_person_days=weekly_capacity_person_days,
        )
    except OSError as exc:
        raise EngineError("Migration-planning resources could not be read.") from exc


def comply(
    assessment: AssessmentResult,
    plan: Mapping[str, Any] | None = None,
    *,
    as_of: str | date | None = None,
) -> dict[str, Any]:
    """Evaluate a validated assessment against the configured compliance rules."""
    assessment = _require_assessment(assessment)
    if plan is not None and not isinstance(plan, Mapping):
        raise InvalidAssessmentError("plan must be a mapping returned by the plan function.")

    try:
        return check_compliance(
            assessment.model_dump(mode="json"),
            migration_plan=plan,
            as_of=as_of,
        )
    except ComplianceAssessmentError as exc:
        raise InvalidAssessmentError(
            "The assessment or migration plan could not be used for compliance evaluation."
        ) from exc
    except ComplianceRulesError as exc:
        raise EngineError("Compliance rules could not be loaded.") from exc
    except ValueError as exc:
        raise EngineError("The compliance evaluation input, including as_of, is invalid.") from exc


def diff(
    baseline: AssessmentResult,
    current: AssessmentResult,
) -> dict[str, Any]:
    """Compare two validated assessment models using stable finding identity."""
    baseline = _require_assessment(baseline, "baseline")
    current = _require_assessment(current, "current")
    return diff_assessments(
        baseline.model_dump(mode="json"),
        current.model_dump(mode="json"),
    )


__all__ = [
    "BadTargetError",
    "EngineError",
    "InvalidAssessmentError",
    "InvalidContextError",
    "comply",
    "diff",
    "plan",
    "scan",
    "scan_zip",
    "sbom",
]
