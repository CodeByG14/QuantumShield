"""Tests for conservative XML cryptographic configuration discovery."""

from quantumshield.common.models import (
    Confidence,
    CryptoRole,
    DetectionMethod,
    FileOutcome,
    FindingStatus,
)
from quantumshield.discovery.pipeline import run_scan
from quantumshield.discovery.xml_scanner import scan_xml


def test_xml_scans_tomcat_connector_and_xmldsig_uris():
    xml = """<Server>
  <Service name="Catalina">
    <Connector port="8443" SSLEnabled="true"
               sslProtocol="TLSv1.2"
               ciphers="TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" />
  </Service>
  <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
    <SignedInfo>
      <SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" />
      <DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256" />
    </SignedInfo>
  </Signature>
</Server>
"""
    result = scan_xml(xml, "conf/server.xml")
    assert result.ok

    observed = {(f.algorithm, f.role) for f in result.findings}
    assert ("TLS", CryptoRole.UNDETERMINED) in observed
    assert ("ECDH", CryptoRole.KEY_ESTABLISHMENT) in observed
    assert ("AES", CryptoRole.SYMMETRIC_ENCRYPTION) in observed
    assert ("SHA-384", CryptoRole.HASH) in observed
    assert ("RSA", CryptoRole.SIGNATURE) in observed
    assert ("SHA-256", CryptoRole.HASH) in observed
    assert all(f.status == FindingStatus.POTENTIAL for f in result.findings)
    assert all(f.confidence == Confidence.MEDIUM for f in result.findings)
    assert all(
        e.detection_method == DetectionMethod.XML
        for f in result.findings
        for e in f.evidence
    )


def test_xml_correlates_sibling_key_size_curve_and_role_without_leaking_secrets():
    secret = "PRIVATE-KEY-SENTINEL-MUST-NOT-LEAK"
    xml = f"""<SecurityConfig>
  <Key algorithm="RSA" keySize="2048" use="sign" />
  <Key>
    <Algorithm>EC</Algorithm>
    <Curve>secp256r1</Curve>
    <Role>sig</Role>
  </Key>
  <Crypto>
    <PrivateKey>{secret}</PrivateKey>
    <Kex>X25519MLKEM768</Kex>
  </Crypto>
</SecurityConfig>
"""
    result = scan_xml(xml, "config/security.xml")
    assert result.ok
    serialized = "".join(f.model_dump_json() for f in result.findings)
    assert secret not in serialized

    summary = {(f.algorithm, f.variant, f.key_size, f.curve, f.role) for f in result.findings}
    assert ("RSA", "RSA-2048", 2048, None, CryptoRole.SIGNATURE) in summary
    assert ("EC", None, None, "P-256", CryptoRole.SIGNATURE) in summary
    assert ("ML-KEM", "X25519MLKEM768", None, None, CryptoRole.KEY_ESTABLISHMENT) in summary


def test_xml_rejects_doctype_xxe_and_ordinary_xml_has_no_findings():
    ordinary = '<Metadata><Name>demo</Name><Algorithm>sorting</Algorithm></Metadata>'
    clean = scan_xml(ordinary, "metadata.xml")
    assert clean.ok and clean.findings == []

    xxe = '<?xml version="1.0"?><!DOCTYPE note [<!ENTITY a "b">]><note/>'
    bad = scan_xml(xxe, "xxe.xml")
    assert not bad.ok and "DOCTYPE" in bad.reason


def test_xml_pipeline_marks_invalid_xml_as_failed_and_valid_xml_as_analyzed(tmp_path):
    (tmp_path / "good.xml").write_text("<Security><Cipher>AES-256-GCM</Cipher></Security>")
    (tmp_path / "broken.xml").write_text("<Security><Cipher>AES-256-GCM")

    result = run_scan(tmp_path)
    records = {r.path: r for r in result.coverage.files}

    assert records["good.xml"].outcome == FileOutcome.ANALYZED
    assert records["good.xml"].scope_category == "xml:structured-data"
    assert records["broken.xml"].outcome == FileOutcome.FAILED
    assert "invalid XML" in records["broken.xml"].reason
    assert len(result.findings) == 1
    assert result.findings[0].algorithm == "AES"
    assert result.findings[0].key_size == 256
