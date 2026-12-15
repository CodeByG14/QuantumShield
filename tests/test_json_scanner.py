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


def test_package_lock_is_excluded_instead_of_being_treated_as_generic_json(tmp_path):
    (tmp_path / "package-lock.json").write_text('{"crypto":{"algorithm":"AES-256-GCM"}}')
    result = run_scan(tmp_path)
    (record,) = result.coverage.files

    assert record.outcome == FileOutcome.EXCLUDED
    assert record.scope.value == "excluded"
    assert record.scope_category == "excluded:lockfile"
    assert result.findings == []
    assert result.coverage.unsupported_extensions == {}


def test_json_correlates_jwk_and_sibling_parameters():
    payload = {
        "keys": [
            {"kty": "EC", "crv": "secp256r1", "use": "sig", "alg": "ES256"},
            {"kty": "RSA", "use": "enc", "alg": "RSA-OAEP-256", "modulusLength": 2048},
            {"kty": "OKP", "crv": "Ed25519", "use": "sig"},
            {"kty": "OKP", "crv": "X25519"},
        ],
        "signing": {"algorithm": "RSA", "keySize": 3072, "purpose": "sign"},
        "encryption": {"cipher": "AES", "keySize": 256},
    }
    result = scan_json(json.dumps(payload), "config/jwks.json")
    assert result.ok

    by_alg = {(f.algorithm, f.variant, f.key_size, f.curve, f.role) for f in result.findings}
    assert ("ECDSA", "ES256", None, "P-256", CryptoRole.SIGNATURE) in by_alg
    assert ("RSA", "RSA-OAEP-256", 2048, None, CryptoRole.KEY_ESTABLISHMENT) in by_alg
    assert ("Ed25519", "Ed25519", None, "Ed25519", CryptoRole.SIGNATURE) in by_alg
    assert ("X25519", "X25519", None, "X25519", CryptoRole.KEY_ESTABLISHMENT) in by_alg
    assert ("RSA", "RSA-3072", 3072, None, CryptoRole.SIGNATURE) in by_alg
    assert ("AES", "AES-256", 256, None, CryptoRole.SYMMETRIC_ENCRYPTION) in by_alg


def test_json_recognizes_jwe_kdfs_pqc_hybrids_and_short_keys():
    payload = {
        "alg": "ECDH-ES+A256KW",
        "enc": "A256GCM",
        "kdf": "Argon2id",
        "cipher": "ChaCha20-Poly1305",
        "kex": "X25519MLKEM768",
        "pqc_sig": "SLH-DSA-SHA2-128s",
        "ordinary": {"use": "internal", "name": "demo"},
    }
    result = scan_json(json.dumps(payload), "config/pqc.json")
    assert result.ok
    observed = {(f.algorithm, f.role) for f in result.findings}
    assert ("ECDH", CryptoRole.KEY_ESTABLISHMENT) in observed
    assert ("AES", CryptoRole.SYMMETRIC_ENCRYPTION) in observed
    assert ("Argon2", CryptoRole.KEY_DERIVATION) in observed
    assert ("ChaCha20", CryptoRole.SYMMETRIC_ENCRYPTION) in observed
    assert ("ML-KEM", CryptoRole.KEY_ESTABLISHMENT) in observed
    assert ("SLH-DSA", CryptoRole.SIGNATURE) in observed


def test_json_detects_embedded_cyclonedx_sbom_and_cbom_in_directory_scan(tmp_path):
    (tmp_path / "sbom.json").write_text(json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": [{"type": "library", "name": "openssl", "version": "3.0.0"}],
    }))
    (tmp_path / "cbom.json").write_text(json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [{"type": "cryptographic-asset", "name": "ML-KEM-768"}],
    }))

    result = run_scan(tmp_path)
    algs = {f.algorithm for f in result.findings}
    assert "library:openssl" in algs
    assert "ML-KEM" in algs
