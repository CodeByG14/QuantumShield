from quantumshield.common.models import Confidence, FindingStatus
from quantumshield.discovery.manifest_scanner import scan_manifest


def libs(out):
    return {f.algorithm for f in out.findings}


def test_requirements_txt_detects_crypto_libraries_only():
    text = "# deps\nCryptography>=41.0\nrequests==2.31.0\npycryptodome ; python_version>'3'\n-r other.txt\n"
    out = scan_manifest(text, "requirements.txt", "requirements.txt")
    assert libs(out) == {"library:cryptography", "library:pycryptodome"}
    f = next(f for f in out.findings if f.algorithm == "library:cryptography")
    assert f.status == FindingStatus.POTENTIAL and f.confidence == Confidence.MEDIUM
    assert f.evidence[0].line_start == 2
    assert f.variant is None  # capability, not a claimed algorithm


def test_name_normalisation():
    out = scan_manifest("PyCryptodome_x==1\npy_crypto.dome\npyOpenSSL\n", "requirements.txt", "requirements.txt")
    assert libs(out) == {"library:pyopenssl"}


def test_pyproject_dependencies_groups_and_poetry():
    text = '''[project]
dependencies = ["cryptography>=41", "requests"]

[project.optional-dependencies]
ssh = ["paramiko"]

[dependency-groups]
dev = ["pytest", {include-group = "x"}, "ecdsa"]

[tool.poetry.dependencies]
pynacl = "^1.5"
'''
    out = scan_manifest(text, "pyproject.toml", "pyproject.toml")
    assert libs(out) == {
        "library:cryptography", "library:paramiko", "library:ecdsa", "library:pynacl",
    }
    crypto = next(f for f in out.findings if f.algorithm == "library:cryptography")
    assert crypto.evidence[0].line_start == 2


def test_same_library_declared_twice_is_one_finding_with_two_evidence():
    out = scan_manifest("cryptography>=1\ncryptography[ssh]>=2\n", "requirements.txt", "requirements.txt")
    (f,) = out.findings
    assert len(f.evidence) == 2


def test_invalid_toml_fails_visibly():
    out = scan_manifest("[project\nbroken", "pyproject.toml", "pyproject.toml")
    assert not out.ok and "invalid TOML" in out.reason


def test_manifest_without_crypto_libs_is_clean_success():
    out = scan_manifest("requests\nflask\n", "requirements.txt", "requirements.txt")
    assert out.ok and out.findings == []


def test_package_json_preserves_runtime_and_development_dependency_scope():
    text = '''{
  "name": "demo",
  "dependencies": {"crypto-js": "^4.2.0", "jsonwebtoken": "^9.0.0"},
  "devDependencies": {"node-forge": "^1.3.0"}
}'''
    out = scan_manifest(text, "package.json", "package.json")
    assert libs(out) == {
        "library:crypto-js",
        "library:jsonwebtoken",
        "library:node-forge",
    }
    scopes = {
        finding.algorithm: finding.evidence[0].metadata["dependency_scope"]
        for finding in out.findings
    }
    assert scopes["library:crypto-js"] == "runtime"
    assert scopes["library:node-forge"] == "development"
    assert all(f.status == FindingStatus.POTENTIAL for f in out.findings)


def test_pom_xml_detects_java_crypto_libraries_and_rejects_xxe():
    pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencies>
    <dependency>
      <groupId>org.bouncycastle</groupId>
      <artifactId>bcprov-jdk18on</artifactId>
      <version>1.78</version>
    </dependency>
    <dependency>
      <groupId>com.nimbusds</groupId>
      <artifactId>nimbus-jose-jwt</artifactId>
      <version>9.37</version>
      <scope>compile</scope>
    </dependency>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
      <version>3.2.0</version>
    </dependency>
  </dependencies>
</project>
"""
    out = scan_manifest(pom, "pom.xml", "pom.xml")
    assert out.ok
    assert libs(out) == {"library:bcprov", "library:nimbus-jose-jwt"}
    bc = next(f for f in out.findings if f.algorithm == "library:bcprov")
    assert bc.evidence[0].line_start == 5
    assert bc.evidence[0].metadata["dependency_scope"] == "compile"

    xxe_pom = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><project/>'
    bad = scan_manifest(xxe_pom, "pom.xml", "pom.xml")
    assert not bad.ok and "DOCTYPE" in bad.reason
