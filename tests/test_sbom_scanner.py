import json

import pytest

from quantumshield.discovery.sbom_scanner import parse_sbom_file


@pytest.mark.parametrize(
    "spec_version",
    ["1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7"],
)
def test_cyclonedx_sbom_versions_use_common_inventory_structure(
    tmp_path, spec_version
):
    sbom_path = tmp_path / "inventory.json"
    sbom_path.write_text(json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "version": 1,
        "components": [{
            "type": "library",
            "bom-ref": "pkg:npm/crypto-js@4.2.0",
            "name": "crypto-js",
            "version": "4.2.0",
            "purl": "pkg:npm/crypto-js@4.2.0",
        }],
    }), encoding="utf-8")

    result = parse_sbom_file(sbom_path, input_name="uploaded-sbom.json")

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.algorithm == "library:crypto-js"
    assert finding.status.value == "potential"
    assert finding.evidence[0].file_path == "uploaded-sbom.json"
    assert finding.evidence[0].metadata["document_version"] == spec_version
    assert result.coverage.files_analyzed == 1


def test_cyclonedx_sbom_without_root_components_imports_metadata_component(tmp_path):
    sbom_path = tmp_path / "metadata-only.json"
    sbom_path.write_text(json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.2",
        "version": 1,
        "metadata": {
            "component": {
                "type": "library",
                "name": "OpenSSL",
                "version": "1.0.2",
                "purl": "pkg:generic/openssl@1.0.2",
            }
        },
    }), encoding="utf-8")

    result = parse_sbom_file(sbom_path)

    assert [finding.algorithm for finding in result.findings] == ["library:openssl"]
    assert result.findings[0].evidence[0].metadata["document_version"] == "1.2"


@pytest.mark.parametrize("spdx_version", ["SPDX-2.0", "SPDX-2.1", "SPDX-2.2", "SPDX-2.3"])
def test_spdx_2x_json_versions_are_imported(tmp_path, spdx_version):
    sbom_path = tmp_path / "inventory.json"
    sbom_path.write_text(json.dumps({
        "spdxVersion": spdx_version,
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "test-inventory",
        "dataLicense": "CC0-1.0",
        "documentNamespace": "https://example.test/spdx",
        "packages": [{
            "name": "cryptography",
            "SPDXID": "SPDXRef-Package",
            "versionInfo": "42.0",
        }],
    }), encoding="utf-8")

    result = parse_sbom_file(sbom_path)

    assert len(result.findings) == 1
    assert result.findings[0].algorithm == "library:cryptography"
    assert result.findings[0].evidence[0].metadata["document_version"] == spdx_version


@pytest.mark.parametrize(
    "payload",
    [
        {"bomFormat": "CycloneDX", "specVersion": "version-one", "version": 1},
        {"bomFormat": "CycloneDX", "specVersion": "1.2", "version": 1, "components": "not-an-array"},
        {"bomFormat": "CycloneDX", "specVersion": "1.2", "version": 1, "components": ["not-an-object"]},
        {"spdxVersion": "SPDX-2.x", "packages": []},
        {"spdxVersion": "SPDX-2.3", "packages": "not-an-array"},
        {"other": "json"},
    ],
)
def test_invalid_or_unrecognized_sbom_json_fails_clearly(tmp_path, payload):
    sbom_path = tmp_path / "invalid.json"
    sbom_path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError):
        parse_sbom_file(sbom_path)
