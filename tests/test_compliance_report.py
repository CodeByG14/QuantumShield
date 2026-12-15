from __future__ import annotations

import json

from quantumshield.compliance.checker import check_compliance
from quantumshield.compliance.report import render_markdown, write_reports


def test_report_groups_framework_results_and_links_final_source():
    assessment = {
        "assessment_id": "report-test",
        "project_context": {},
        "findings": [
            {
                "finding_id": "CRYPTO-001", "algorithm": "RSA", "variant": "RSA-2048",
                "key_size": 2048, "curve": None, "role": "signature", "status": "confirmed",
                "evidence": [{"file_path": "src/auth.py", "line_start": 9, "metadata": {}}],
            },
            {
                "finding_id": "CRYPTO-002", "algorithm": "SHA-256", "variant": "SHA-256",
                "key_size": None, "curve": None, "role": "hash", "status": "confirmed",
                "evidence": [{"file_path": "src/hash.py", "line_start": 4, "metadata": {}}],
            },
        ],
    }
    report = check_compliance(assessment, as_of="2026-10-25")
    markdown = render_markdown(report)
    assert "NIST IR 8547 is final guidance" in " ".join(report["warnings"])
    assert "https://csrc.nist.gov/pubs/ir/8547/final" in markdown
    assert "(final)" in markdown
    assert markdown.count("| 1 | RSA / RSA-2048 | signature |") == 1
    assert "not applicable" in markdown
    assert "Potentially quantum-vulnerable public-key cryptography was detected" in markdown


def test_markdown_groups_same_algorithm_but_keeps_all_evidence_locations():
    findings = [
        {
            "finding_id": f"CRYPTO-{index:03d}",
            "algorithm": "SHA-256",
            "variant": "SHA-256",
            "key_size": None,
            "curve": None,
            "role": "hash",
            "status": "confirmed",
            "evidence": [{
                "file_path": f"test-fixtures/{index}/manifest.json",
                "line_start": 1,
                "metadata": {},
            }],
        }
        for index in range(1, 4)
    ]
    report = check_compliance(
        {"assessment_id": "grouped", "project_context": {}, "findings": findings},
        as_of="2026-10-25",
    )

    markdown = render_markdown(report)

    assert markdown.count("| 3 | SHA-256 / SHA-256 | hash |") == 1
    assert all(f"test-fixtures/{index}/manifest.json" in markdown for index in range(1, 4))


def test_report_writer_writes_both_json_and_markdown(tmp_path):
    report = check_compliance({"assessment_id": "empty", "project_context": {}, "findings": []}, as_of="2026-10-25")
    json_path, markdown_path = write_reports(report, tmp_path / "report.json", tmp_path / "report.md")
    loaded = json.loads(json_path.read_text(encoding="utf-8"))
    assert loaded["assessment_id"] == "empty"
    assert markdown_path.read_text(encoding="utf-8").startswith("# QuantumShield Compliance Assessment")


def test_default_as_of_date_matches_report_generation_date():
    report = check_compliance({
        "assessment_id": "date-consistency",
        "project_context": {},
        "findings": [],
    })

    assert report["as_of"] == report["generated_at"][:10]
