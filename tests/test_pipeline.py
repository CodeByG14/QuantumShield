import os

import pytest

from quantumshield.common.models import FileOutcome, FindingStatus
from quantumshield.discovery import pipeline
from quantumshield.discovery.pipeline import run_scan


def outcomes(result):
    return {r.path: r.outcome for r in result.coverage.files}


def test_every_file_is_accounted_for_with_the_right_outcome(sample_project):
    res = run_scan(sample_project)
    assert outcomes(res) == {
        "Demo.java": FileOutcome.ANALYZED,
        "app.py": FileOutcome.ANALYZED,
        "bad.py": FileOutcome.FAILED,
        "empty.pem": FileOutcome.FAILED,
        "enc.key": FileOutcome.FAILED,
        "node_modules/dep.py": FileOutcome.EXCLUDED,
        "notes.txt": FileOutcome.EXCLUDED,
        "requirements.txt": FileOutcome.ANALYZED,
        "server.pem": FileOutcome.ANALYZED,
        "store.p12": FileOutcome.UNSUPPORTED,
    }
    c = res.coverage
    assert c.files_discovered == 10
    assert (c.files_analyzed, c.files_failed, c.files_unsupported, c.files_skipped, c.files_excluded) == (4, 3, 1, 0, 2)
    assert c.file_coverage_percent == 40.0  # failures are not counted as analyzed
    assert c.files_eligible == 7
    assert c.unsupported_extensions == {".p12": 1}
    assert c.files_in_scope == 8
    assert c.files_in_scope_analyzed == 4
    assert c.files_unsupported_in_scope == 1
    assert c.in_scope_coverage_percent == 50.0
    assert c.excluded_by_category == {
        "excluded:directory:node_modules": 1,
        "unrelated:unrecognized-format": 1,
    }


def test_every_non_analyzed_file_has_a_reason(sample_project):
    res = run_scan(sample_project)
    for r in res.coverage.files:
        if r.outcome != FileOutcome.ANALYZED:
            assert r.reason, r.path
    reasons = {r.path: r.reason for r in res.coverage.files}
    assert "UTF-8" in reasons["bad.py"]
    assert "empty" in reasons["empty.pem"]
    assert "passphrase" in reasons["enc.key"]
    assert "node_modules" in reasons["node_modules/dep.py"]


def test_skipped_and_failed_files_produce_no_misleading_findings(sample_project):
    res = run_scan(sample_project)
    files = {f.evidence[0].file_path for f in res.findings}
    assert "node_modules/dep.py" not in files  # excluded: never scanned
    assert "bad.py" not in files  # undecodable: no findings invented
    # ...but unreadable crypto files stay visible as unable-to-analyze
    unable = {f.evidence[0].file_path for f in res.findings if f.status == FindingStatus.UNABLE_TO_ANALYZE}
    assert unable == {"empty.pem", "enc.key"}


def test_unsupported_container_still_yields_a_potential_finding(sample_project):
    res = run_scan(sample_project)
    (f,) = [f for f in res.findings if f.evidence[0].file_path == "store.p12"]
    assert f.status == FindingStatus.POTENTIAL and f.algorithm == "unknown"


def test_ids_are_deterministic(sample_project):
    root = sample_project
    a, b = run_scan(root), run_scan(root)
    assert [f.finding_id for f in a.findings] == [f.finding_id for f in b.findings]
    assert a.model_dump(mode="json") == b.model_dump(mode="json")
    assert a.findings[0].finding_id == "CRYPTO-001"


def test_scanner_bug_is_reported_as_failure_not_a_crash(tmp_path, monkeypatch):
    (tmp_path / "a.py").write_text("RSA.generate(2048)\n")

    def boom(*a, **k):
        raise RuntimeError("kaboom")

    monkeypatch.setattr(pipeline, "scan_source", boom)
    res = run_scan(tmp_path)
    (rec,) = res.coverage.files
    assert rec.outcome == FileOutcome.FAILED and "internal error" in rec.reason


def test_size_cap_skips_large_files(tmp_path):
    (tmp_path / "big.py").write_text("RSA.generate(2048)\n" * 50)
    res = run_scan(tmp_path, max_file_bytes=100)
    (rec,) = res.coverage.files
    assert rec.outcome == FileOutcome.SKIPPED and "larger than 100" in rec.reason
    assert res.findings == []
    assert res.coverage.files_in_scope == 1
    assert res.coverage.files_in_scope_skipped == 1
    assert res.coverage.in_scope_coverage_percent == 0.0


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="no symlink support")
def test_symlinks_are_not_followed(tmp_path):
    (tmp_path / "real.py").write_text("x = 1\n")
    try:
        (tmp_path / "link.py").symlink_to(tmp_path / "real.py")
        (tmp_path / "linkdir").symlink_to(tmp_path, target_is_directory=True)
    except OSError:
        pytest.skip("cannot create symlinks here")
    res = run_scan(tmp_path)
    got = outcomes(res)
    assert got["link.py"] == FileOutcome.SKIPPED
    assert got["linkdir"] == FileOutcome.EXCLUDED
    assert got["real.py"] == FileOutcome.ANALYZED


def test_clean_project_reports_full_coverage_and_no_findings(tmp_path):
    (tmp_path / "a.py").write_text("def f():\n    return 1\n")
    res = run_scan(tmp_path)
    assert res.findings == [] and res.coverage.file_coverage_percent == 100.0


def test_js_ts_and_package_json_are_analyzed_and_coverage_is_by_language(tmp_path):
    (tmp_path / "app.js").write_text("crypto.createHash('sha256');\n")
    (tmp_path / "helper.ts").write_text("crypto.randomBytes(32);\n")
    (tmp_path / "component.tsx").write_text("export const View = () => null;\n")
    (tmp_path / "package.json").write_text(
        '{"dependencies":{"crypto-js":"^4.0.0"}}\n'
    )
    (tmp_path / "notes.json").write_text('{"ignored": true}\n')

    result = run_scan(tmp_path)

    assert result.coverage.file_coverage_percent == 100.0
    assert result.coverage.language_counts["javascript"]["analyzed"] == 1
    assert result.coverage.language_counts["typescript"]["analyzed"] == 2
    assert result.coverage.unsupported_extensions == {}
    assert result.coverage.files_in_scope == 5
    assert result.coverage.in_scope_coverage_percent == 100.0
    assert result.coverage.scope_category_counts["source:javascript"] == 1
    assert result.coverage.scope_category_counts["source:typescript"] == 2
    assert result.coverage.scope_category_counts["json:structured-data"] == 1
    assert result.coverage.excluded_by_category == {}
    assert {finding.algorithm for finding in result.findings} >= {
        "SHA-256",
        "random-generation",
        "library:crypto-js",
    }


def test_all_supported_source_extensions_route_to_their_language(tmp_path):
    extensions = (
        ".py", ".java", ".js", ".mjs", ".cjs", ".jsx",
        ".ts", ".mts", ".cts", ".tsx",
    )
    for index, extension in enumerate(extensions):
        (tmp_path / f"source-{index}{extension}").write_text("")

    result = run_scan(tmp_path)
    records = result.coverage.files

    assert len(records) == len(extensions)
    assert all("source" in record.stages for record in records)
    assert all(record.outcome == FileOutcome.ANALYZED for record in records)
    assert result.coverage.language_counts["python"]["analyzed"] == 1
    assert result.coverage.language_counts["java"]["analyzed"] == 1
    assert result.coverage.language_counts["javascript"]["analyzed"] == 4
    assert result.coverage.language_counts["typescript"]["analyzed"] == 4


def test_empty_project(tmp_path):
    res = run_scan(tmp_path)
    assert res.coverage.files_discovered == 0 and res.coverage.file_coverage_percent == 0.0
    assert res.coverage.in_scope_coverage_percent == 0.0


def test_scope_routes_known_manifests_and_configs_and_marks_other_manifests_unsupported(tmp_path):
    (tmp_path / "requirements.txt").write_text("cryptography>=41\n")
    (tmp_path / "pyproject.toml").write_text('[project]\ndependencies = ["cryptography>=41"]\n')
    (tmp_path / "package.json").write_text('{"dependencies":{"jose":"^5.0.0"}}\n')
    (tmp_path / "pom.xml").write_text("<project />\n")
    (tmp_path / "package-lock.json").write_text("{}\n")
    (tmp_path / "build.gradle").write_text("plugins {}\n")
    (tmp_path / "pipfile").write_text("[packages]\n")
    (tmp_path / "nginx.conf").write_text("ssl_protocols TLSv1.3;\n")
    (tmp_path / "app.conf").write_text("ssl_ciphers HIGH;\n")
    (tmp_path / "security.xml").write_text("<security><cipher>AES-256-GCM</cipher></security>\n")
    (tmp_path / "gradle" / "dependency-locks").mkdir(parents=True)
    (tmp_path / "gradle" / "dependency-locks" / "runtime.lockfile").write_text("")

    result = run_scan(tmp_path)
    records = {record.path: record for record in result.coverage.files}

    assert records["requirements.txt"].scope_category == "manifest:python"
    assert records["pyproject.toml"].scope_category == "manifest:python"
    assert records["package.json"].scope_category == "manifest:javascript"
    assert records["pom.xml"].scope_category == "manifest:java"
    assert records["pom.xml"].outcome == FileOutcome.ANALYZED
    assert records["security.xml"].scope_category == "xml:structured-data"
    assert records["security.xml"].stages["xml"].value == "success"
    assert records["nginx.conf"].stages["config"].value == "success"
    assert records["app.conf"].stages["config"].value == "success"
    for name in ("build.gradle", "pipfile"):
        assert records[name].scope.value == "unsupported-in-scope"
        assert records[name].outcome == FileOutcome.UNSUPPORTED
    for name in ("package-lock.json", "gradle/dependency-locks/runtime.lockfile"):
        assert records[name].scope.value == "excluded"
        assert records[name].scope_category == "excluded:lockfile"
        assert records[name].outcome == FileOutcome.EXCLUDED
    assert result.coverage.files_unsupported_in_scope == 2
    assert result.coverage.files_excluded == 2
    assert result.coverage.in_scope_coverage_percent == 77.8


def test_generated_output_is_excluded_but_nested_first_party_build_source_is_scanned(tmp_path):
    (tmp_path / "build").mkdir()
    (tmp_path / "build" / "generated.py").write_text("crypto = 1\n")
    (tmp_path / "src" / "build").mkdir(parents=True)
    (tmp_path / "src" / "build" / "helper.py").write_text("crypto = 1\n")

    result = run_scan(tmp_path)
    records = {record.path: record for record in result.coverage.files}

    assert records["build/generated.py"].outcome == FileOutcome.EXCLUDED
    assert records["src/build/helper.py"].outcome == FileOutcome.ANALYZED
    assert records["src/build/helper.py"].scope_category == "source:python"


def test_target_must_be_a_directory(tmp_path):
    f = tmp_path / "x.py"
    f.write_text("")
    with pytest.raises(NotADirectoryError):
        run_scan(f)
