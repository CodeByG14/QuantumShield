import json

from quantumshield.common.models import (
    Confidence,
    CryptoRole,
    DetectionMethod,
    FileOutcome,
    FindingStatus,
)
from quantumshield.discovery.json_scanner import scan_json
from quantumshield.discovery.pipeline import run_scan


def test_json_crypto_settings_produce_conservative_role_aware_findings():
    result = scan_json(
        json.dumps(
            {
                "jwt": {"alg": "HS256"},
                "signatureAlgorithm": "RS256",
                "crypto": {
                    "cipher": "AES-256-GCM",
                    "hash": "SHA-256",
                },
                "tls": {"minVersion": "TLSv1.2"},
            }
        ),
        "config/security.json",
    )

    assert result.ok
    observed = {(finding.algorithm, finding.role) for finding in result.findings}
    assert observed == {
        ("SHA-256", CryptoRole.MAC),
        ("RSA", CryptoRole.SIGNATURE),
        ("AES", CryptoRole.SYMMETRIC_ENCRYPTION),
        ("SHA-256", CryptoRole.HASH),
        ("TLS", CryptoRole.UNDETERMINED),
    }
    assert all(finding.status == FindingStatus.POTENTIAL for finding in result.findings)
    assert all(finding.confidence == Confidence.MEDIUM for finding in result.findings)
    assert all(
        evidence.detection_method == DetectionMethod.JSON
        for finding in result.findings
        for evidence in finding.evidence
    )


def test_json_arrays_under_security_settings_are_scanned():
    result = scan_json(
        '{"tls":{"cipherSuites":["TLS_AES_256_GCM_SHA384"]}}',
        "config/tls.json",
    )
    assert {finding.algorithm for finding in result.findings} >= {
        "AES",
        "SHA-384",
    }


def test_ordinary_json_is_analyzed_without_crypto_findings():
    result = scan_json(
        '{"name":"example","version":"2.1","algorithm":"sorting"}',
        "metadata.json",
    )
    assert result.ok
    assert result.findings == []


def test_json_findings_preserve_test_context():
    result = scan_json('{"hashAlgorithm":"SHA-1"}', "tests/crypto-settings.json")

    assert result.findings
    assert all(
        evidence.metadata["source_context"] == "test"
        for finding in result.findings
        for evidence in finding.evidence
    )


def test_invalid_json_is_reported_as_stage_failure(tmp_path):
    (tmp_path / "security.json").write_text('{"crypto": ')
    result = run_scan(tmp_path)
    (record,) = result.coverage.files

    assert record.outcome == FileOutcome.FAILED
    assert "invalid JSON" in record.reason
    assert result.coverage.files_in_scope_failed == 1
    assert result.coverage.in_scope_coverage_percent == 0.0


def test_generic_json_pipeline_finds_crypto_without_exposing_other_values(tmp_path):
    secret = "PRIVATE-KEY-SHOULD-NOT-APPEAR-IN-REPORT"
    (tmp_path / "appsettings.json").write_text(
        json.dumps(
            {
                "crypto": {"algorithm": "AES-256-GCM", "privateKey": secret},
                "feature": "enabled",
            }
        )
    )
    (tmp_path / "ordinary.json").write_text('{"title":"hello","version":"1"}')

    result = run_scan(tmp_path)
    records = {record.path: record for record in result.coverage.files}
    serialized = result.model_dump_json()

    assert records["appsettings.json"].outcome == FileOutcome.ANALYZED
    assert records["appsettings.json"].scope_category == "json:structured-data"
    assert records["ordinary.json"].outcome == FileOutcome.ANALYZED
    assert len(result.findings) == 1
    assert result.findings[0].algorithm == "AES"
    assert secret not in serialized
    assert result.coverage.files_in_scope == 2
    assert result.coverage.in_scope_coverage_percent == 100.0


def test_package_lock_remains_unsupported_instead_of_being_treated_as_generic_json(tmp_path):
    (tmp_path / "package-lock.json").write_text("{}")
    result = run_scan(tmp_path)
    (record,) = result.coverage.files

    assert record.outcome == FileOutcome.UNSUPPORTED
    assert record.scope.value == "unsupported-in-scope"
