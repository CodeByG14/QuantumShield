"""ZIP project adapter for the shared engine scan pipeline.

The adapter intentionally normalizes uploaded zip archives into the same
project-on-disk model used by directory scans. It does not invent a separate
risk engine or output schema.
"""

from __future__ import annotations

import tempfile
from datetime import date
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from quantumshield.api.source_adapters import SourceInputError, extract_zip_safely
from quantumshield.common.models import ProjectContext
from quantumshield.discovery.pipeline import run_scan
from quantumshield.scoring.assessment_writer import build_assessment


class ZipScanError(RuntimeError):
    """Failure to validate or scan a ZIP archive."""


def _resolve_context(
    context: ProjectContext | dict[str, Any] | None,
    source_path: Path,
    project_name: str | None = None,
) -> tuple[ProjectContext, bool]:
    if project_name is not None:
        if not isinstance(project_name, str) or not project_name.strip():
            raise ZipScanError("project_name must be a non-empty string.")
        project_name = project_name.strip()

    if context is None:
        return (
            ProjectContext(
                project_name=project_name or source_path.name or "unnamed-project",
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
            resolved_context = resolved_context.model_copy(
                update={"project_name": project_name}
            )
        return resolved_context, True
    except (ValidationError, TypeError, ValueError) as exc:
        raise ZipScanError("Project context is invalid; check its fields and values.") from exc


def _require_zip_path(value: str | Path, label: str = "archive") -> Path:
    try:
        path = Path(value).expanduser()
    except (TypeError, ValueError) as exc:
        raise ZipScanError(f"{label} must be a valid filesystem path.") from exc

    if not path.is_absolute():
        raise ZipScanError(f"{label} must be an absolute path.")
    if not path.exists() or not path.is_file():
        raise ZipScanError(f"{label} must refer to an existing ZIP file.")
    if path.suffix.lower() != ".zip":
        raise ZipScanError(f"{label} must refer to a .zip archive.")
    return path.resolve(strict=True)


def scan_zip(
    archive: str | Path,
    *,
    context: ProjectContext | dict[str, Any] | None = None,
    project_name: str | None = None,
    context_loaded: bool | None = None,
    assessment_id: str | None = None,
    scan_timestamp: date | Any | None = None,
    assessment_year: int | None = None,
):
    """Scan a ZIP archive and return a shared assessment model."""
    zip_path = _require_zip_path(archive, "archive")
    project_context, inferred_context_loaded = _resolve_context(
        context,
        zip_path.parent,
        project_name=project_name or zip_path.stem,
    )
    if context_loaded is not None and not isinstance(context_loaded, bool):
        raise ZipScanError("context_loaded must be a boolean or None.")
    effective_context_loaded = (
        inferred_context_loaded if context_loaded is None else context_loaded
    )

    with tempfile.TemporaryDirectory(prefix="quantumshield-zip-") as workspace_root:
        workspace = Path(workspace_root)
        try:
            extracted_root = extract_zip_safely(zip_path, workspace)
            scan_result = run_scan(extracted_root)
            return build_assessment(
                scan_result,
                target=zip_path,
                context=project_context,
                context_loaded=effective_context_loaded,
                assessment_id=assessment_id,
                scan_timestamp=scan_timestamp,
                assessment_year=assessment_year,
            )
        except SourceInputError as exc:
            raise ZipScanError(f"The ZIP archive could not be extracted safely: {exc}") from exc
        except (OSError, ValueError, TypeError) as exc:
            raise ZipScanError(f"The ZIP archive could not be scanned: {exc}") from exc


__all__ = ["scan_zip", "ZipScanError"]
