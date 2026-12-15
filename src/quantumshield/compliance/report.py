"""JSON and Markdown writers for compliance reports."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping


def _cell(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "yes" if value else "no"
    return str(value).replace("|", "\\|").replace("\n", " ")


def _finding_group_key(item: Mapping[str, Any]) -> tuple[str, str, str, str, str]:
    return (
        str(item.get("algorithm") or "unknown").casefold(),
        str(item.get("role") or "unknown").casefold(),
        str(item.get("variant") or "").casefold(),
        str(item.get("curve") or "").casefold(),
        str(item.get("key_size") or ""),
    )


def render_markdown(report: Mapping[str, Any]) -> str:
    summary = report.get("summary", {})
    counts = summary.get("by_status", {})
    lines = [
        "# QuantumShield Compliance Assessment",
        "",
        f"> **{_cell(report.get('headline') or summary.get('headline') or 'No headline available.')}**",
        "",
        f"- **As of:** `{report.get('as_of', 'unknown')}`",
        f"- **Assessment ID:** `{report.get('assessment_id', 'unknown')}`",
        f"- **Ruleset:** `{report.get('ruleset_version', 'unknown')}` (updated `{report.get('ruleset_updated_on', 'unknown')}`)",
        f"- **Findings evaluated:** {summary.get('findings', 0)}",
        f"- **Rule results:** {summary.get('results', 0)}",
        "",
        "## Status summary",
        "",
        "| Status | Total | NIST IR 8547 | CNSA 2.0 / CNSSP No. 15 |",
        "|---|---:|---:|---:|",
    ]
    framework_counts = summary.get("by_framework", {})
    nist_counts = framework_counts.get("NIST IR 8547", {})
    cnsa_counts = framework_counts.get("CNSA 2.0 / CNSSP No. 15", {})
    for status in ("compliant", "deprecated-soon", "past-deadline", "not assessed", "not applicable"):
        lines.append(f"| {status} | {counts.get(status, 0)} | {nist_counts.get(status, 0)} | {cnsa_counts.get(status, 0)} |")
    lines += [
        "",
        "## Findings",
        "",
        "| Findings | Algorithm / variant | Role | NIST IR 8547 | CNSA 2.0 / CNSSP No. 15 | NIST deadline | Estimated plan completion | Files | Sources |",
        "|---:|---|---|---|---|---:|---|---|---|",
    ]
    findings: dict[tuple[str, str, str, str, str], list[Mapping[str, Any]]] = {}
    for item in report.get("results", []):
        if isinstance(item, Mapping):
            findings.setdefault(_finding_group_key(item), []).append(item)

    for items in findings.values():
        primary = items[0]
        algo = str(primary.get("algorithm") or "unknown")
        variant = primary.get("variant")
        if variant:
            algo += f" / {variant}"
        by_framework: dict[str, list[Mapping[str, Any]]] = {}
        for item in items:
            by_framework.setdefault(str(item.get("framework") or "Other"), []).append(item)

        def summarize_framework(framework: str) -> tuple[str, list[Mapping[str, Any]]]:
            framework_items = by_framework.get(framework, [])
            status_counts: dict[str, int] = {}
            for item in framework_items:
                status = str(item.get("status") or "unknown")
                status_counts[status] = status_counts.get(status, 0) + 1
            status = "; ".join(
                f"{label} ({count})" if count > 1 else label
                for label, count in sorted(status_counts.items())
            ) or "—"
            return status, framework_items

        nist_status, nist_items = summarize_framework("NIST IR 8547")
        cnsa_status, _ = summarize_framework("CNSA 2.0 / CNSSP No. 15")
        sources = {
            source.get("id"): source
            for item in items
            for source in item.get("sources", [])
            if source.get("id")
        }
        source_links = ", ".join(
            f"[{src.get('id')}]({src.get('url')}) ({src.get('publication_status')})"
            for src in sources.values()
        ) or "—"
        files = sorted({file for item in items for file in item.get("files", [])})
        completion_dates = {
            item.get("plan_completion_date")
            for item in items
            if item.get("plan_completion_date")
        }
        completion = ", ".join(sorted(completion_dates)) or "—"
        deadlines = sorted({str(item["deadline_year"]) for item in nist_items if item.get("deadline_year") is not None})
        deadline = ", ".join(deadlines) or "—"
        comparisons = {
            item.get("plan_finishes_before_deadline")
            for item in nist_items
            if item.get("plan_finishes_before_deadline") is not None
        }
        if comparisons == {True}:
            completion += " (before deadline)"
        elif comparisons == {False}:
            completion += " (after deadline)"
        finding_ids = {item.get("finding_id") for item in items if item.get("finding_id")}
        lines.append("| " + " | ".join(_cell(v) for v in (
            len(finding_ids), algo, primary.get("role"), nist_status,
            cnsa_status, deadline, completion,
            ", ".join(files) or "—", source_links,
        )) + " |")
        reasons = {
            (item.get("framework"), item.get("reason"))
            for item in items
            if item.get("reason")
        }
        for framework, reason in sorted(reasons):
            lines.append(f"\n> **{_cell(algo)} — {_cell(framework)}:** {_cell(reason)}\n")
    lines += ["", "## Source register", ""]
    for source in report.get("sources", []):
        lines.append(
            f"- [{source.get('title')}]({source.get('url')}) — **{source.get('publication_status')}**, "
            f"published {source.get('published_on')}. Scope: {source.get('scope')}"
        )
    lines += ["", "## Scope and limitations", ""]
    for warning in report.get("warnings", []):
        lines.append(f"- {warning}")
    return "\n".join(lines).rstrip() + "\n"


def write_reports(
    report: Mapping[str, Any],
    json_path: str | Path = "compliance_report.json",
    markdown_path: str | Path = "compliance_report.md",
) -> tuple[Path, Path]:
    json_target, markdown_target = Path(json_path), Path(markdown_path)
    json_target.parent.mkdir(parents=True, exist_ok=True)
    markdown_target.parent.mkdir(parents=True, exist_ok=True)
    json_target.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    markdown_target.write_text(render_markdown(report), encoding="utf-8")
    return json_target, markdown_target
