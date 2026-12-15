"""Migration plan writer for QuantumShield Week 6 Track 2.

Generates migration_plan.json containing ordered, explainable migration tasks.
"""

from __future__ import annotations

import argparse
import json
import math
import uuid
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from quantumshield.common.models import AssessmentResult
from quantumshield.scoring.migration_engine import (
    MigrationRecommendationRegistry,
    MigrationTask,
    generate_migration_tasks,
)
from quantumshield.scoring.policy import DEFAULT_THREAT_HORIZON_YEAR


def _rootfs_inventory(assessment: AssessmentResult) -> list[dict[str, Any]]:
    """Extract rootfs library facts without inferring application linkage."""
    inventory: list[dict[str, Any]] = []
    for finding in assessment.findings:
        if not finding.algorithm.lower().startswith("library:"):
            continue
        rootfs_evidence = [e for e in finding.evidence if e.metadata.get("inventory_source") == "rootfs"]
        if not rootfs_evidence:
            continue
        metadata = rootfs_evidence[0].metadata
        inventory.append({
            "library": metadata.get("library_name", finding.algorithm.split(":", 1)[1]),
            "version": metadata.get("library_version", "unknown"),
            "pqc_capability": metadata.get("pqc_capability", "unknown"),
            "capability_reason": metadata.get("pqc_capability_reason", "No capability rationale supplied."),
            "capability_source": metadata.get("pqc_capability_source", ""),
            "evidence_paths": sorted({e.file_path for e in rootfs_evidence}),
        })
    return sorted(inventory, key=lambda item: (item["library"], item["version"], item["evidence_paths"]))


def _rootfs_prerequisite(item: dict[str, Any]) -> str:
    library = item["library"].replace("_", " ")
    version = item["version"] or "unknown version"
    capability = item["pqc_capability"]
    if capability == "yes":
        return (
            f"Verify that the application uses the inventoried {library} {version} build and that the required PQC algorithms, providers, "
            "and protocol settings are enabled; version-level capability does not prove application use."
        )
    if capability == "no":
        return (
            f"Assess upgrading or replacing the inventoried {library} {version} before integrating PQC APIs, because the sourced upstream "
            "capability table does not identify standardized PQC support for this version."
        )
    return (
        f"Verify PQC API and provider support for the inventoried {library} {version} in the deployed build before selecting migration "
        "targets; available rootfs metadata is inconclusive."
    )


def _estimate_effort(task: MigrationTask) -> tuple[float, float]:
    if task.action_type == "no-action-needed":
        return 0.0, 0.0
    bases = {
        "INVESTIGATION": (0.5, 1.0),
        "CLASSICAL_HYGIENE": (1.0, 3.0),
        "DEPENDENCY": (2.0, 6.0),
        "PQC_MIGRATION": (
            (8.0, 20.0)
            if task.source_role in {"key-establishment", "signature"}
            else (4.0, 10.0)
        ),
    }
    minimum, maximum = bases.get(task.category, (1.0, 3.0))
    additional_locations = (
        0 if task.category == "INVESTIGATION"
        else max(0, len(set(task.affected_locations)) - 1)
    )
    minimum = min(20.0, minimum + 0.5 * additional_locations)
    maximum = min(40.0, maximum + 1.0 * additional_locations)
    return minimum, max(minimum, maximum)


def _wave_for_task(task: MigrationTask, risk: Any | None) -> int | None:
    if task.action_type == "no-action-needed" or task.category == "INVESTIGATION":
        return None
    risk_level = getattr(getattr(risk, "risk_level", None), "value", None)
    escalations = getattr(risk, "escalations", []) or []
    if risk_level in {"critical", "very-high"} and any(
        "mosca" in str(item).casefold() for item in escalations
    ):
        return 1
    if task.action_type == "urgent-classical":
        return 2
    if risk_level in {"critical", "very-high", "high"}:
        return 2
    if risk_level == "moderate":
        return 3
    if risk_level == "low":
        return 4
    if task.wave in {1, 2, 3, 4}:
        return task.wave
    return 4


def _mosca_check(
    task: MigrationTask,
    *,
    finding: Any | None,
    risk: Any | None,
    context: Any,
) -> dict[str, Any]:
    if getattr(getattr(risk, "risk_kind", None), "value", None) != "hndl-confidentiality":
        return {"applicable": False, "status": "not-applicable", "margin_years": None}

    asset_context = context.get_asset_context(finding) if finding is not None else None
    confidentiality_years = (
        getattr(asset_context, "confidentiality_years", None)
        if asset_context is not None else None
    )
    if confidentiality_years is None:
        confidentiality_years = context.confidentiality_years
    threat_horizon_year = (
        getattr(asset_context, "threat_horizon_year", None)
        if asset_context is not None else None
    )
    if threat_horizon_year is None:
        threat_horizon_year = context.threat_horizon_year

    missing = []
    if confidentiality_years is None:
        missing.append("confidentiality_years")
    if missing:
        if threat_horizon_year is None:
            missing.append("threat_horizon_year")
        return {
            "applicable": True,
            "status": "insufficient-inputs",
            "margin_years": None,
            "missing_inputs": missing,
            "assumptions": [],
            "assessment_escalations": list(getattr(risk, "escalations", []) or []),
        }

    assumptions = [
        "Planned completion is estimated from task wave capacity; calendar-year granularity is used for the horizon comparison."
    ]
    if threat_horizon_year is None:
        threat_horizon_year = DEFAULT_THREAT_HORIZON_YEAR
        assumptions.append(
            f"threat_horizon_year was not supplied; policy default {DEFAULT_THREAT_HORIZON_YEAR} is used."
        )

    completion_year = date.fromisoformat(
        task.end_date or datetime.now(timezone.utc).date().isoformat()
    ).year
    margin = float(threat_horizon_year) - completion_year - float(confidentiality_years)
    return {
        "applicable": True,
        "status": "within-horizon" if margin >= 0 else "exceeds-horizon",
        "margin_years": round(margin, 2),
        "confidentiality_years": float(confidentiality_years),
        "threat_horizon_year": int(threat_horizon_year),
        "completion_year": completion_year,
        "assessment_escalations": list(getattr(risk, "escalations", []) or []),
        "assumptions": assumptions,
    }


def _schedule_tasks(
    tasks: list[MigrationTask],
    *,
    findings_by_id: dict[str | None, Any],
    risks_by_id: dict[str, Any],
    context: Any,
    plan_start: date,
    weekly_capacity_person_days: float,
) -> None:
    for task in tasks:
        finding = findings_by_id.get(task.finding_id)
        risk = risks_by_id.get(task.finding_id or "")
        task.effort_person_days_min, task.effort_person_days_max = _estimate_effort(task)
        task.wave = _wave_for_task(task, risk)

    key_tasks = [
        task for task in tasks
        if task.source_role == "key-establishment"
        and task.category == "PQC_MIGRATION"
        and task.action_type == "migrate"
    ]
    signature_tasks = [
        task for task in tasks
        if task.source_role == "signature"
        and task.category == "PQC_MIGRATION"
        and task.action_type == "migrate"
    ]
    for signature_task in signature_tasks:
        signature_finding = findings_by_id.get(signature_task.finding_id)
        signature_paths = {
            evidence.file_path for evidence in getattr(signature_finding, "evidence", [])
            if evidence.file_path
        }
        for key_task in key_tasks:
            if key_task.wave != signature_task.wave:
                continue
            key_finding = findings_by_id.get(key_task.finding_id)
            key_paths = {
                evidence.file_path for evidence in getattr(key_finding, "evidence", [])
                if evidence.file_path
            }
            if signature_paths & key_paths and key_task.task_id not in signature_task.depends_on:
                signature_task.depends_on.append(key_task.task_id)

    _validate_task_dependencies(tasks)
    wave_start = plan_start
    scheduled_end: dict[str, date] = {}
    scheduled_ids: set[str] = set()
    for wave in range(1, 5):
        pending = [task for task in tasks if task.wave == wave]
        cursor = 0.0
        wave_ends: list[date] = []
        while pending:
            ready = [task for task in pending if set(task.depends_on) <= scheduled_ids]
            if not ready:
                raise ValueError(f"Migration task dependencies cannot be scheduled in wave W{wave}")
            task = min(ready, key=lambda item: (item.priority, item.task_id))
            pending.remove(task)
            offset_start = math.floor(cursor / weekly_capacity_person_days * 7)
            dependency_ends = [
                scheduled_end[dependency]
                for dependency in task.depends_on
                if dependency in scheduled_end
            ]
            if dependency_ends:
                offset_start = max(
                    offset_start,
                    (max(dependency_ends) - wave_start).days + 1,
                )
            work_cursor = max(
                cursor,
                offset_start / 7 * weekly_capacity_person_days,
            )
            if task.effort_person_days_max > 0:
                offset_end = max(
                    offset_start,
                    math.ceil(
                        (work_cursor + task.effort_person_days_max)
                        / weekly_capacity_person_days
                        * 7
                    ) - 1,
                )
            else:
                offset_end = offset_start
            start = wave_start + timedelta(days=offset_start)
            end = wave_start + timedelta(days=offset_end)
            task.start_date = start.isoformat()
            task.end_date = end.isoformat()
            task.mosca_check = _mosca_check(
                task, finding=findings_by_id.get(task.finding_id),
                risk=risks_by_id.get(task.finding_id or ""), context=context,
            )
            wave_ends.append(end)
            cursor = work_cursor + task.effort_person_days_max
            scheduled_end[task.task_id] = end
            scheduled_ids.add(task.task_id)
        if wave_ends:
            wave_start = max(wave_ends) + timedelta(days=1)


def _validate_task_dependencies(tasks: list[MigrationTask]) -> None:
    tasks_by_id = {task.task_id: task for task in tasks}
    known = set(tasks_by_id)
    graph = {task.task_id: set(task.depends_on) for task in tasks}
    for task_id, dependencies in graph.items():
        missing = dependencies - known
        if missing:
            raise ValueError(f"{task_id} has unknown task dependencies: {', '.join(sorted(missing))}")
        if task_id in dependencies:
            raise ValueError(f"{task_id} cannot depend on itself")
        for dependency in dependencies:
            dependency_wave = tasks_by_id[dependency].wave
            task_wave = tasks_by_id[task_id].wave
            if dependency_wave is not None and task_wave is not None and dependency_wave > task_wave:
                raise ValueError(f"{task_id} depends on a task in a later migration wave")

    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(task_id: str) -> None:
        if task_id in visiting:
            raise ValueError(f"Migration task dependency cycle detected at {task_id}")
        if task_id in visited:
            return
        visiting.add(task_id)
        for dependency in graph[task_id]:
            visit(dependency)
        visiting.remove(task_id)
        visited.add(task_id)

    for task_id in graph:
        visit(task_id)


def _wave_summaries(
    tasks: list[MigrationTask],
    plan_start: date,
    weekly_capacity_person_days: float,
) -> list[dict[str, Any]]:
    summaries = []
    for wave in range(1, 5):
        wave_tasks = [task for task in tasks if task.wave == wave]
        if not wave_tasks:
            continue
        minimum = round(sum(task.effort_person_days_min for task in wave_tasks), 2)
        maximum = round(sum(task.effort_person_days_max for task in wave_tasks), 2)
        start = min(date.fromisoformat(task.start_date) for task in wave_tasks if task.start_date)
        end = max(date.fromisoformat(task.end_date) for task in wave_tasks if task.end_date)
        summaries.append({
            "wave": f"W{wave}",
            "task_count": len(wave_tasks),
            "start_date": start.isoformat(),
            "end_date": end.isoformat(),
            "effort_person_days": {"minimum": minimum, "maximum": maximum},
            "weekly_capacity_person_days": weekly_capacity_person_days,
            "informational_no_action_count": sum(
                task.action_type == "no-action-needed" for task in wave_tasks
            ),
        })
    return summaries


def build_migration_plan(
    assessment: AssessmentResult,
    *,
    plan_id: str | None = None,
    registry: MigrationRecommendationRegistry | None = None,
    start_date: date | str | None = None,
    weekly_capacity_person_days: float = 10.0,
) -> dict[str, Any]:
    """Build migration plan from an assessment.

    Args:
        assessment: The assessment containing findings
        plan_id: Optional plan identifier
        registry: Optional migration recommendation registry

    Returns:
        Migration plan as dictionary ready for JSON serialization
    """
    if registry is None:
        registry = MigrationRecommendationRegistry()
    generated_at = datetime.now(timezone.utc)
    if isinstance(start_date, str):
        try:
            plan_start = date.fromisoformat(start_date)
        except ValueError as exc:
            raise ValueError("start_date must be an ISO date (YYYY-MM-DD)") from exc
    elif start_date is None:
        plan_start = generated_at.date()
    elif isinstance(start_date, datetime):
        plan_start = start_date.date()
    elif isinstance(start_date, date):
        plan_start = start_date
    else:
        raise ValueError("start_date must be an ISO date or date object")
    if not math.isfinite(weekly_capacity_person_days) or weekly_capacity_person_days <= 0:
        raise ValueError("weekly_capacity_person_days must be a positive finite number")

    # Generate tasks
    tasks = generate_migration_tasks(assessment.findings, registry=registry)
    findings_by_id = {finding.finding_id: finding for finding in assessment.findings}
    risks_by_id = {risk.finding_id: risk for risk in assessment.risks}
    _schedule_tasks(
        tasks,
        findings_by_id=findings_by_id,
        risks_by_id=risks_by_id,
        context=assessment.project_context,
        plan_start=plan_start,
        weekly_capacity_person_days=weekly_capacity_person_days,
    )
    _validate_task_dependencies(tasks)
    rootfs_libraries = _rootfs_inventory(assessment) if assessment.rootfs_coverage is not None else []
    rootfs_prerequisites = [_rootfs_prerequisite(item) for item in rootfs_libraries]
    for task in tasks:
        task.prerequisites = list(dict.fromkeys([*task.prerequisites, *rootfs_prerequisites]))

    # Build plan structure
    plan = {
        "migration_plan_id": plan_id or str(uuid.uuid4()),
        "plan_version": "1.1",
        "generated_at": generated_at.isoformat(),
        "plan_start_date": plan_start.isoformat(),
        "weekly_capacity_person_days": weekly_capacity_person_days,
        "source_assessment_id": assessment.assessment_id,
        "recommendation_policy_version": registry.version,
        "schema_version": "1.1",

        "summary": {
            "total_tasks": len(tasks),
            "by_priority": _count_by_priority(tasks),
            "by_action": _count_by_action(tasks),
            "by_effort": _count_by_effort(tasks),
            "by_confidence": _count_by_confidence(tasks),
            "by_category": _count_by_category(tasks),
            "by_wave": _count_by_wave(tasks),
            "estimated_person_days": {
                "minimum": round(sum(task.effort_person_days_min for task in tasks), 2),
                "maximum": round(sum(task.effort_person_days_max for task in tasks), 2),
                "no_action_excluded": sum(
                    task.action_type == "no-action-needed" for task in tasks
                ),
            },
        },

        "tasks": [_task_to_dict(task) for task in tasks],
        "waves": _wave_summaries(tasks, plan_start, weekly_capacity_person_days),

        "metadata": {
            "project_name": assessment.project_context.project_name,
            "target": assessment.target,
            "policy_version": assessment.policy_version,
            "findings_count": len(assessment.findings),
            "effort_model_version": "1.0",
            "effort_model_note": (
                "Heuristic person-day ranges; one person-day is eight work hours. "
                "Each additional source location adds 0.5-1.0 days, capped at 20-40 days. "
                "No-action records contribute zero effort."
            ),
            "schedule_note": (
                "Wave dates are calendar-date estimates derived sequentially from the "
                "weekly person-day capacity; they are not delivery commitments."
            ),
        },

        "advisory_notice": (
            "This migration plan is advisory only. All recommendations require "
            "compatibility testing, application changes, and verification in your "
            "specific environment. Do not apply changes automatically without review."
        ),
    }

    if assessment.rootfs_coverage is not None:
        capability_summary = {"yes": 0, "no": 0, "unknown": 0}
        for item in rootfs_libraries:
            status = item["pqc_capability"]
            capability_summary[status if status in capability_summary else "unknown"] += 1
        plan["metadata"]["rootfs_inventory"] = {
            "scanned": True,
            "files_discovered": assessment.rootfs_coverage.files_discovered,
            "files_analyzed": assessment.rootfs_coverage.files_analyzed,
            "files_failed": assessment.rootfs_coverage.files_failed,
            "files_skipped": assessment.rootfs_coverage.files_skipped,
            "file_coverage_percent": assessment.rootfs_coverage.file_coverage_percent,
            "library_findings": rootfs_libraries,
            "pqc_capability_counts": capability_summary,
            "scope_note": "Filename/package-metadata inventory only; does not establish which libraries applications load or whether PQC is enabled.",
        }

    return plan


def _task_to_dict(task: MigrationTask) -> dict[str, Any]:
    """Convert a MigrationTask to a dictionary for JSON serialization."""
    return {
        "task_id": task.task_id,
        "finding_id": task.finding_id,
        "affected_component": task.affected_component,
        "source": {
            "algorithm": task.source_algorithm,
            "role": task.source_role,
            "location": task.source_location,
            "locations": task.affected_locations,
            "context": task.source_context,
            "evidence_references": task.evidence_references,
        },
        "recommendation": {
            "algorithm": task.recommended_algorithm,
            "standard": task.recommendation_standard,
            "rationale": task.rationale,
        },
        "compatibility_notes": task.compatibility_notes,
        "prerequisites": task.prerequisites,
        "verification_steps": task.verification_steps,
        "effort_band": task.effort_band,
        "effort_person_days": {
            "minimum": task.effort_person_days_min,
            "maximum": task.effort_person_days_max,
        },
        "priority": task.priority,
        "confidence": task.confidence,
        "action_type": task.action_type,
        "status": task.status,
        "depends_on": task.depends_on,
        "recommendation_id": task.recommendation_id,
        "policy_version": task.policy_version,
        "registry_version": task.registry_version,
        "start_date": task.start_date,
        "end_date": task.end_date,
        "mosca_check": task.mosca_check,
        # Phase 2 additions
        "category": task.category,
        "wave": f"W{task.wave}" if task.wave is not None else None,
        "timeline_months": task.timeline_months,
        "strategy_rule": task.strategy_rule,
        "kb_sources": task.kb_sources,
    }


def _count_by_priority(tasks: list[MigrationTask]) -> dict[str, int]:
    """Count tasks by priority band."""
    counts = {
        "urgent": 0,  # priority <= 15
        "high": 0,    # priority 16-35
        "medium": 0,  # priority 36-60
        "low": 0,     # priority > 60
    }

    for task in tasks:
        if task.priority <= 15:
            counts["urgent"] += 1
        elif task.priority <= 35:
            counts["high"] += 1
        elif task.priority <= 60:
            counts["medium"] += 1
        else:
            counts["low"] += 1

    return counts


def _count_by_action(tasks: list[MigrationTask]) -> dict[str, int]:
    """Count tasks by action type (from the recommendation's explicit action type)."""
    counts: dict[str, int] = {}

    for task in tasks:
        # Use the recommendation's explicit action type; do not infer from
        # priority or from whether a target algorithm exists.
        action = task.action_type or "migrate"
        counts[action] = counts.get(action, 0) + 1

    return counts


def _count_by_effort(tasks: list[MigrationTask]) -> dict[str, int]:
    """Count tasks by effort band."""
    counts: dict[str, int] = {}

    for task in tasks:
        band = task.effort_band or "unknown"
        counts[band] = counts.get(band, 0) + 1

    return counts


def _count_by_confidence(tasks: list[MigrationTask]) -> dict[str, int]:
    """Count tasks by confidence level."""
    counts: dict[str, int] = {}

    for task in tasks:
        conf = task.confidence
        counts[conf] = counts.get(conf, 0) + 1

    return counts


def _count_by_category(tasks: list[MigrationTask]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for task in tasks:
        counts[task.category] = counts.get(task.category, 0) + 1
    return counts


def _count_by_wave(tasks: list[MigrationTask]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for task in tasks:
        if task.wave is not None:
            label = f"W{task.wave}"
            counts[label] = counts.get(label, 0) + 1
    return counts


def write_migration_plan(
    plan: dict[str, Any],
    output_path: str | Path = "migration_plan.json",
) -> Path:
    """Write migration plan to JSON file.

    Args:
        plan: Migration plan dictionary
        output_path: Output file path

    Returns:
        Path to written file
    """
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)

    with open(destination, "w", encoding="utf-8") as f:
        json.dump(plan, f, indent=2, ensure_ascii=False)
        f.write("\n")

    return destination


def main(argv: list[str] | None = None) -> None:
    """Generate migration plan from an existing assessment."""
    parser = argparse.ArgumentParser(
        description="Generate migration_plan.json from assessment.json"
    )
    parser.add_argument("assessment", nargs="?", default="assessment.json",
                        help="Path to assessment.json")
    parser.add_argument("-o", "--output", default="migration_plan.json",
                        help="Output path for migration_plan.json")
    args = parser.parse_args(argv)

    # Load assessment
    assessment_path = Path(args.assessment)
    if not assessment_path.exists():
        parser.error(f"Assessment file not found: {assessment_path}")

    with open(assessment_path, "r", encoding="utf-8") as f:
        assessment_data = json.load(f)

    # Reconstruct AssessmentResult from JSON
    from quantumshield.common.models import AssessmentResult
    assessment = AssessmentResult.model_validate(assessment_data)

    # Build migration plan
    plan = build_migration_plan(assessment)

    # Write to file
    output_path = write_migration_plan(plan, args.output)

    # Print summary
    summary = plan["summary"]
    print(f"Wrote {output_path}: {summary['total_tasks']} migration tasks")
    print(f"  Priority: {dict(summary['by_priority'])}")
    print(f"  Effort: {dict(summary['by_effort'])}")
    print(f"  Confidence: {dict(summary['by_confidence'])}")
    print(f"  Plan ID: {plan['migration_plan_id']}")


if __name__ == "__main__":
    main()
