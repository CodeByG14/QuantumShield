"""Tests for Python AST and Tree-sitter (Java, JS, TS) discovery and E2E flow."""

from quantumshield import engine
from quantumshield.common.models import (
    Confidence,
    CryptoRole,
    DetectionMethod,
    EvidenceType,
    FindingStatus,
)
from quantumshield.discovery.pipeline import DEFAULT_RULES
from quantumshield.discovery.rules import Language, load_rules
from quantumshield.discovery.scanner import scan_source

RULES = load_rules(DEFAULT_RULES)


def _scan(text: str, lang: Language, path: str):
    return scan_source(text, path, lang, RULES).findings


def _one(findings, algorithm: str):
    hits = [f for f in findings if f.algorithm == algorithm]
    assert len(hits) == 1, [(f.algorithm, f.variant, f.role) for f in findings]
    return hits[0]


def test_python_ast_resolves_constants_aliases_and_key_usage_role():
    src = '''
"""Docstring mentioning RSA.generate(2048) must stay a comment mention."""
from hashlib import md5 as legacy_hash
from cryptography.hazmat.primitives.asymmetric import rsa

BITS = 2048
private_key = rsa.generate_private_key(public_exponent=65537, key_size=BITS)
sig = private_key.sign(b"payload")
if legacy_hash(b"data").hexdigest() == "abc":
    pass
'''
    findings = _scan(src, Language.PYTHON, "src/auth.py")
    rsa_f = _one(findings, "RSA")
    assert rsa_f.variant == "RSA-2048"
    assert rsa_f.key_size == 2048
    assert rsa_f.role == CryptoRole.SIGNATURE
    assert rsa_f.status == FindingStatus.CONFIRMED
    assert rsa_f.confidence == Confidence.HIGH
    assert rsa_f.evidence[0].detection_method == DetectionMethod.AST

    md5_f = _one(findings, "MD5")
    assert md5_f.status == FindingStatus.CONFIRMED
    assert md5_f.evidence[0].detection_method == DetectionMethod.AST


def test_python_docstring_is_never_confirmed_even_if_multiline():
    src = '"""\nRSA.generate(2048)\nhashlib.md5(b"x")\n"""\nx = 1\n'
    findings = _scan(src, Language.PYTHON, "src/docs.py")
    assert findings
    assert all(f.status == FindingStatus.POTENTIAL for f in findings)
    assert all(f.confidence == Confidence.LOW for f in findings)
    assert all(e.evidence_type == EvidenceType.COMMENT_MENTION for f in findings for e in f.evidence)


def test_python_ast_resolves_constant_hashlib_new_and_jwt_and_falls_back_on_syntax_error():
    src = """
import hashlib, hmac, jwt
ALG = "sha256"
JWT_ALG = "ES256"
h = hashlib.new(ALG)
m = hmac.new(b"k", b"msg", "sha1")
tok = jwt.encode({"sub": "1"}, "secret", algorithm=JWT_ALG)
"""
    findings = _scan(src, Language.PYTHON, "src/tokens.py")
    assert _one(findings, "SHA-256").status == FindingStatus.CONFIRMED
    assert _one(findings, "SHA-1").role == CryptoRole.MAC
    assert _one(findings, "ECDSA").variant == "ES256"
    assert not any(e.evidence_type == EvidenceType.DYNAMIC_SELECTION for f in findings for e in f.evidence)

    broken = "def broken(:\n    hashlib.md5(b'x')\n"
    broken_findings = _scan(broken, Language.PYTHON, "src/broken.py")
    assert _one(broken_findings, "MD5").status == FindingStatus.CONFIRMED


def test_java_treesitter_links_multiline_kpg_initialize_and_ec_spec():
    src = """
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;

public class CryptoService {
    private static final int RSA_BITS = 2048;
    private static final String AES_TRANS = "AES/GCM/NoPadding";

    public void run() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(RSA_BITS);

        ECGenParameterSpec spec = new ECGenParameterSpec("secp256r1");
        KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
        ecGen.initialize(spec);

        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);

        Cipher c = Cipher.getInstance(AES_TRANS);
        Mac mac = Mac.getInstance("HmacSHA256");
        byte[] digest = MessageDigest.getInstance("SHA-1").digest(new byte[0]);
    }
}
"""
    findings = _scan(src, Language.JAVA, "src/CryptoService.java")

    rsa_f = _one(findings, "RSA")
    assert rsa_f.key_size == 2048
    assert rsa_f.variant == "RSA-2048"
    assert rsa_f.status == FindingStatus.CONFIRMED
    assert rsa_f.confidence == Confidence.HIGH
    assert rsa_f.evidence[0].detection_method == DetectionMethod.AST

    ec_f = _one(findings, "EC")
    assert ec_f.curve == "P-256"
    assert ec_f.status == FindingStatus.CONFIRMED
    assert ec_f.confidence == Confidence.HIGH

    aes_findings = [f for f in findings if f.algorithm == "AES"]
    assert any(f.key_size == 256 and f.variant == "AES-256" and f.status == FindingStatus.CONFIRMED for f in aes_findings)
    assert any(f.variant is None and f.status == FindingStatus.POTENTIAL for f in aes_findings)

    mac_f = _one(findings, "SHA-256")
    assert mac_f.role == CryptoRole.MAC
    assert _one(findings, "SHA-1").role == CryptoRole.HASH
    # AES_TRANS constant was resolved, so no false dynamic-java-getinstance should be emitted.
    assert not any(e.evidence_type == EvidenceType.DYNAMIC_SELECTION for f in findings for e in f.evidence)


def test_js_and_ts_treesitter_resolves_imports_objects_jose_and_cryptojs():
    src = """
import { createHash as makeHash, generateKeyPair } from 'node:crypto';
import jwt from 'jsonwebtoken';
import { SignJWT } from 'jose';
import CryptoJS from 'crypto-js';

const KEY_BITS = 2048;
const rsaOpts = { modulusLength: KEY_BITS };
const jwtAlg = 'RS256' as const;

export async function demo(rawKey: Uint8Array, dynamicParams: AlgorithmIdentifier) {
  const h = makeHash('sha256');
  generateKeyPair('rsa', rsaOpts, () => {});
  const token = jwt.sign({ ok: true }, 'secret', { algorithm: jwtAlg });
  const j = await new SignJWT({ ok: true }).setProtectedHeader({ alg: 'ES256' });
  const legacy = CryptoJS.MD5('abc');
  await crypto.subtle.importKey('raw', rawKey, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  await crypto.subtle.generateKey(dynamicParams, true, ['sign']);
}
"""
    findings = _scan(src, Language.TYPESCRIPT, "src/crypto.ts")

    assert _one(findings, "SHA-256").status == FindingStatus.CONFIRMED
    assert _one(findings, "ECDSA").variant == "ES256"
    assert _one(findings, "MD5").status == FindingStatus.CONFIRMED
    assert _one(findings, "AES").variant == "AES-256"

    rsa_findings = [f for f in findings if f.algorithm == "RSA"]
    assert any(f.key_size == 2048 and f.status == FindingStatus.CONFIRMED for f in rsa_findings)
    assert any(f.variant == "RS256" and f.role == CryptoRole.SIGNATURE for f in rsa_findings)

    dynamic = [e for f in findings for e in f.evidence if e.evidence_type == EvidenceType.DYNAMIC_SELECTION]
    assert len(dynamic) == 1
    assert dynamic[0].rule_id == "dynamic-js-crypto-parameters"


def test_end_to_end_ast_scan_unlocks_java_scoring_migration_and_compliance(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "KeyExchange.java").write_text(
        """
        import java.security.KeyPairGenerator;
        public class KeyExchange {
            public void init() throws Exception {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
                kpg.initialize(2048);
            }
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "src" / "app.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "BITS = 2048\n"
        "k = rsa.generate_private_key(public_exponent=65537, key_size=BITS)\n"
        "k.sign(b'msg')\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "web.ts").write_text(
        "const opts = { modulusLength: 2048 };\n"
        "crypto.generateKeyPair('rsa', opts, () => {});\n",
        encoding="utf-8",
    )

    assessment = engine.scan(
        tmp_path,
        context={"confidentiality_years": 10, "data_sensitivity": 4},
        project_name="ast-e2e",
    )
    assert len(assessment.findings) == 3
    assert all(f.status == FindingStatus.CONFIRMED for f in assessment.findings)
    assert all(f.key_size == 2048 for f in assessment.findings)

    java_finding = next(f for f in assessment.findings if f.evidence[0].file_path == "src/KeyExchange.java")
    java_risk = next(r for r in assessment.risks if r.finding_id == java_finding.finding_id)
    assert java_risk.risk_level.value == "critical"
    assert any("Mosca escalation" in item for item in java_risk.escalations)

    plan = engine.plan(assessment, start_date="2026-10-29")
    python_finding = next(f for f in assessment.findings if f.evidence[0].file_path == "src/app.py")
    py_task = next(t for t in plan["tasks"] if t["finding_id"] == python_finding.finding_id)
    assert py_task["action_type"] == "migrate"
    assert "ML-DSA" in py_task["recommendation"]["algorithm"]

    compliance = engine.comply(assessment, plan, as_of="2031-06-01")
    nist_java = next(
        row for row in compliance["results"]
        if row["finding_id"] == java_finding.finding_id and row["framework"] == "NIST IR 8547"
    )
    assert nist_java["rule_id"] == "NIST-IR8547-PUBLICKEY-112"
    assert nist_java["security_strength_bits"] == 112
    assert nist_java["status"] == "deprecated-soon"
