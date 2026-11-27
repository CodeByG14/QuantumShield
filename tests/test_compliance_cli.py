from __future__ import annotations

import json
from argparse import Namespace

from quantumshield.__main__ import compliance_command


def test_cli_writes_json_and_markdown_without_revalidating_historical_risk_enums(tmp_path, monkeypatch, capsys):
    assessment = {
        "assessment_id": "legacy-assessment",
        "project_context": {"project_name": "test"},
        "findings": [{
            "finding_id": "CRYPTO-001", "algorithm": "RSA", "variant": "RSA-2048",
            "key_size": 2048, "curve": None, "role": "signature", "status": "confirmed",
            "evidence": [{"file_path": "src/auth.py", "line_start": 9, "metadata": {}}],
        }],
        # An older value from an earlier schema is irrelevant to compliance matching.
        "risks": [{"finding_id": "CRYPTO-001", "risk_kind": "authenticity"}],
    }
    assessment_path = tmp_path / "assessment.json"
    assessment_path.write_text(json.dumps(assessment), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    code = compliance_command(Namespace(
        assessment=str(assessment_path), plan=None, rules=None, as_of="2026-10-25",
        output="compliance_report.json", markdown_output="compliance_report.md",
    ))
    assert code == 0
    report = json.loads((tmp_path / "compliance_report.json").read_text(encoding="utf-8"))
    assert report["assessment_id"] == "legacy-assessment"
    assert (tmp_path / "compliance_report.md").exists()
    assert "Wrote compliance_report.json" in capsys.readouterr().out


def test_cli_links_explicit_nondefault_plan_and_as_of_date(tmp_path, monkeypatch):
    assessment_path = tmp_path / "assessment-zip.json"
    assessment_path.write_text(json.dumps({
        "assessment_id": "zip-assessment",
        "project_context": {"project_name": "zip-project"},
        "findings": [{
            "finding_id": "CRYPTO-001", "algorithm": "RSA", "variant": "RSA-2048",
            "key_size": 2048, "role": "signature", "status": "confirmed",
            "evidence": [{"file_path": "src/auth.js", "line_start": 9, "metadata": {}}],
        }],
    }), encoding="utf-8")
    plan_path = tmp_path / "plan-zip.json"
    plan_path.write_text(json.dumps({
        "migration_plan_id": "zip-plan",
        "source_assessment_id": "zip-assessment",
        "generated_at": "2026-10-25T00:00:00+00:00",
        "tasks": [{"finding_id": "CRYPTO-001", "timeline_months": 6}],
    }), encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    code = compliance_command(Namespace(
        assessment=str(assessment_path), plan=str(plan_path), rules=None, as_of="2026-10-29",
        output="compliance-zip.json", markdown_output="compliance-zip.md",
    ))

    assert code == 0
    report = json.loads((tmp_path / "compliance-zip.json").read_text(encoding="utf-8"))
    assert report["assessment_id"] == "zip-assessment"
    assert report["migration_plan_id"] == "zip-plan"
    assert report["as_of"] == "2026-10-29"


def test_cli_returns_error_for_bad_date_and_does_not_write_report(tmp_path, monkeypatch, capsys):
    assessment = {"assessment_id": "bad-date", "project_context": {}, "findings": []}
    assessment_path = tmp_path / "assessment.json"
    assessment_path.write_text(json.dumps(assessment), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    code = compliance_command(Namespace(
        assessment=str(assessment_path), plan=None, rules=None, as_of="25-10-2026",
        output="report.json", markdown_output="report.md",
    ))
    assert code == 2
    assert not (tmp_path / "report.json").exists()
    assert "ISO date" in capsys.readouterr().err
