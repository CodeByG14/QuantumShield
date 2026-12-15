"""Conservative static discovery of cryptographic settings in XML files.

XML is parsed safely (DTD and entity declarations are rejected to prevent XXE).
Only recognizable algorithms, curves, cipher suites, or TLS protocols under
security-related tag/attribute names produce potential findings; raw values and
key material are never copied into evidence.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from quantumshield.common.models import (
    Confidence,
    CryptoFinding,
    CryptoRole,
    DetectionMethod,
    Evidence,
    EvidenceType,
    FindingStatus,
)
from quantumshield.discovery.json_scanner import (
    _SECURITY_KEY,
    _VALID_KEY_BITS,
    _algorithm_matches,
    _extract_sibling_hints,
)
from quantumshield.discovery.scanner import _source_context
from quantumshield.discovery.stage import StageOutput

_DTD_OR_ENTITY_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_XML_CIPHER_ECDHE_RE = re.compile(r"(?<![A-Z0-9])ECDHE?(?![A-Z0-9])", re.IGNORECASE)
_XML_CIPHER_DHE_RE = re.compile(r"(?<![A-Z0-9])DHE(?![A-Z0-9])", re.IGNORECASE)
_XML_URI_RSA_SIG_RE = re.compile(r"(?:xmldsig[^#]*#|#)rsa-sha(?:1|224|256|384|512)\b", re.IGNORECASE)
_XML_URI_ECDSA_SIG_RE = re.compile(r"(?:xmldsig[^#]*#|#)ecdsa-sha(?:1|224|256|384|512)\b", re.IGNORECASE)
_XML_URI_HMAC_RE = re.compile(r"(?:xmldsig[^#]*#|#)hmac-sha(?:1|224|256|384|512)\b", re.IGNORECASE)


def safe_parse_xml(text: str) -> ET.Element:
    """Parse XML while rejecting DTD/ENTITY declarations to guard against XXE."""
    if _DTD_OR_ENTITY_RE.search(text):
        raise ValueError("XML DOCTYPE and ENTITY declarations are disallowed for safety")
    return ET.fromstring(text)


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _xml_algorithm_matches(
    value: str,
    context: str,
) -> list[tuple[str, str | None, int | None, str | None, CryptoRole, str]]:
    """Extend JSON algorithm matching with XMLDSig URIs and TLS cipher tokens."""
    matches = _algorithm_matches(value, context)
    seen = {(m[0], m[1], m[4], m[3]) for m in matches}

    # XMLDSig/SAML URI fragments such as #rsa-sha256 or #ecdsa-sha256
    if rsa_uri := _XML_URI_RSA_SIG_RE.search(value):
        matches = [
            ("RSA", None, bits, curve, CryptoRole.SIGNATURE, tok) if alg == "RSA" else (alg, var, bits, curve, role, tok)
            for alg, var, bits, curve, role, tok in matches
        ]
        if not any(m[0] == "RSA" for m in matches):
            matches.append(("RSA", None, None, None, CryptoRole.SIGNATURE, rsa_uri.group(0)))
    if ecdsa_uri := _XML_URI_ECDSA_SIG_RE.search(value):
        if not any(m[0] == "ECDSA" for m in matches):
            matches.append(("ECDSA", "ECDSA", None, None, CryptoRole.SIGNATURE, ecdsa_uri.group(0)))
    if _XML_URI_HMAC_RE.search(value):
        # _algorithm_matches sees sha256; ensure role reflects HMAC when URI specifies hmac-sha*
        updated: list[tuple[str, str | None, int | None, str | None, CryptoRole, str]] = []
        for alg, var, bits, curve, role, tok in matches:
            if alg.startswith("SHA-"):
                role = CryptoRole.MAC
            updated.append((alg, var, bits, curve, role, tok))
        matches = updated

    # TLS cipher suite components (ECDHE / DHE)
    if _XML_CIPHER_ECDHE_RE.search(value) and not any(m[0] == "ECDH" for m in matches):
        tok = _XML_CIPHER_ECDHE_RE.search(value).group(0)  # type: ignore[union-attr]
        matches.append(("ECDH", tok.upper(), None, None, CryptoRole.KEY_ESTABLISHMENT, tok))
    elif _XML_CIPHER_DHE_RE.search(value) and not any(m[0] == "DH" for m in matches):
        tok = _XML_CIPHER_DHE_RE.search(value).group(0)  # type: ignore[union-attr]
        matches.append(("DH", "DHE", None, None, CryptoRole.KEY_ESTABLISHMENT, tok))

    return matches


def _build_xml_finding(
    *,
    rel_path: str,
    xml_path: str,
    setting_key: str,
    token: str,
    algorithm: str,
    variant: str | None,
    key_size: int | None,
    curve: str | None,
    role: CryptoRole,
    source_context: str,
) -> CryptoFinding:
    evidence = Evidence(
        file_path=rel_path,
        evidence_type=EvidenceType.KEYWORD,
        detection_method=DetectionMethod.XML,
        rule_id="XML-CRYPTO-SETTING-001",
        excerpt=f"{setting_key[:48]}: {token[:48]}",
        confidence=Confidence.MEDIUM,
        metadata={
            "xml_path": xml_path[:256],
            "setting_key": setting_key[:96],
            "algorithm_token": token[:48],
            "static_analysis_only": "true",
            "source_context": source_context,
        },
    )
    return CryptoFinding(
        algorithm=algorithm,
        variant=variant,
        key_size=key_size,
        curve=curve,
        role=role,
        purpose="static-xml-cryptographic-setting",
        status=FindingStatus.POTENTIAL,
        evidence=[evidence],
        assumptions=[
            "An XML setting indicates configured or declared cryptographic capability; it does not establish runtime use."
        ],
    )


def _sibling_map(elem: ET.Element) -> tuple[dict[str, object], dict[str, ET.Element]]:
    """Collect attribute values and leaf child text on an XML element."""
    obj: dict[str, object] = {}
    leaf_children: dict[str, ET.Element] = {}
    for attr_name, attr_val in elem.attrib.items():
        local_attr = _local_name(attr_name)
        if attr_val.strip().isdigit() and int(attr_val.strip()) in _VALID_KEY_BITS:
            obj[local_attr] = int(attr_val.strip())
        else:
            obj[local_attr] = attr_val

    child_counts: dict[str, int] = {}
    for child in elem:
        cname = _local_name(child.tag)
        child_counts[cname] = child_counts.get(cname, 0) + 1

    for child in elem:
        cname = _local_name(child.tag)
        if child_counts[cname] == 1 and len(child) == 0 and not child.attrib and child.text and child.text.strip():
            txt = child.text.strip()
            if txt.isdigit() and int(txt) in _VALID_KEY_BITS:
                obj[cname] = int(txt)
            else:
                obj[cname] = txt
            leaf_children[cname] = child
    return obj, leaf_children


def _walk_xml(
    elem: ET.Element,
    path: str,
    inherited_context: str,
    rel_path: str,
    source_context: str,
) -> list[CryptoFinding]:
    findings: list[CryptoFinding] = []
    tag = _local_name(elem.tag)
    elem_path = f"{path}/{tag}" if path else f"/{tag}"
    elem_context = " ".join(part for part in (inherited_context, tag) if part)

    obj, leaf_children = _sibling_map(elem)
    sib_bits, sib_curve, sib_role, consumed_keys = _extract_sibling_hints(obj)

    alg_keys: list[str] = []
    for key, val in obj.items():
        if key in consumed_keys or not isinstance(val, str):
            continue
        ctx = f"{elem_context} {key}".strip()
        if _SECURITY_KEY.search(ctx) and _xml_algorithm_matches(val, ctx):
            alg_keys.append(key)

    apply_siblings = len(alg_keys) == 1
    skip_leaf_children: set[str] = set()
    if apply_siblings:
        skip_leaf_children.update(c for c in consumed_keys if c in leaf_children)

    for attr_name, attr_val in elem.attrib.items():
        local_attr = _local_name(attr_name)
        if apply_siblings and local_attr in consumed_keys and local_attr != alg_keys[0]:
            continue
        ctx = f"{elem_context} {local_attr}".strip()
        if not _SECURITY_KEY.search(ctx):
            continue
        for alg, variant, bits, curve, role, tok in _xml_algorithm_matches(attr_val, ctx):
            eff_bits = bits or (sib_bits if apply_siblings and local_attr == alg_keys[0] else None)
            eff_curve = curve or (sib_curve if apply_siblings and local_attr == alg_keys[0] and alg in {"EC", "ECDSA", "ECDH"} else None)
            eff_role = role
            if eff_role == CryptoRole.UNDETERMINED and apply_siblings and local_attr == alg_keys[0] and sib_role is not None:
                eff_role = sib_role
            elif alg == "AES" and apply_siblings and local_attr == alg_keys[0] and sib_role is not None:
                eff_role = CryptoRole.SYMMETRIC_ENCRYPTION
            eff_variant = variant
            if eff_bits and (not eff_variant or eff_variant.upper() == alg.upper()) and alg in {"RSA", "DH", "DSA", "AES"}:
                eff_variant = f"{alg}-{eff_bits}"
            findings.append(_build_xml_finding(
                rel_path=rel_path,
                xml_path=f"{elem_path}/@{local_attr}",
                setting_key=local_attr,
                token=tok,
                algorithm=alg,
                variant=eff_variant,
                key_size=eff_bits,
                curve=eff_curve,
                role=eff_role,
                source_context=source_context,
            ))

    if apply_siblings and alg_keys[0] in leaf_children:
        target_key = alg_keys[0]
        child = leaf_children[target_key]
        ctx = f"{elem_context} {target_key}".strip()
        child_text = (child.text or "").strip()
        for alg, variant, bits, curve, role, tok in _xml_algorithm_matches(child_text, ctx):
            eff_bits = bits or sib_bits
            eff_curve = curve or (sib_curve if alg in {"EC", "ECDSA", "ECDH"} else None)
            eff_role = role
            if eff_role == CryptoRole.UNDETERMINED and sib_role is not None:
                eff_role = sib_role
            elif alg == "AES" and sib_role is not None:
                eff_role = CryptoRole.SYMMETRIC_ENCRYPTION
            eff_variant = variant
            if eff_bits and (not eff_variant or eff_variant.upper() == alg.upper()) and alg in {"RSA", "DH", "DSA", "AES"}:
                eff_variant = f"{alg}-{eff_bits}"
            findings.append(_build_xml_finding(
                rel_path=rel_path,
                xml_path=f"{elem_path}/{target_key}",
                setting_key=target_key,
                token=tok,
                algorithm=alg,
                variant=eff_variant,
                key_size=eff_bits,
                curve=eff_curve,
                role=eff_role,
                source_context=source_context,
            ))
        skip_leaf_children.update(consumed_keys)
        skip_leaf_children.add(target_key)

    if elem.text and elem.text.strip() and _SECURITY_KEY.search(elem_context):
        for alg, variant, bits, curve, role, tok in _xml_algorithm_matches(elem.text.strip(), elem_context):
            findings.append(_build_xml_finding(
                rel_path=rel_path,
                xml_path=elem_path,
                setting_key=tag,
                token=tok,
                algorithm=alg,
                variant=variant,
                key_size=bits,
                curve=curve,
                role=role,
                source_context=source_context,
            ))

    sibling_index: dict[str, int] = {}
    for child in elem:
        cname = _local_name(child.tag)
        if cname in skip_leaf_children and child is leaf_children.get(cname):
            continue
        sibling_index[cname] = sibling_index.get(cname, 0) + 1
        if sum(1 for c in elem if _local_name(c.tag) == cname) > 1:
            child_override_path = f"{elem_path}/{cname}[{sibling_index[cname]}]"
            findings.extend(_walk_xml_with_explicit_path(child, child_override_path, elem_context, rel_path, source_context))
        else:
            findings.extend(_walk_xml(child, elem_path, elem_context, rel_path, source_context))

    return findings


def _walk_xml_with_explicit_path(
    elem: ET.Element,
    explicit_path: str,
    inherited_context: str,
    rel_path: str,
    source_context: str,
) -> list[CryptoFinding]:
    """Walk an element whose indexed path was already computed by its parent."""
    tag = _local_name(elem.tag)
    parent_path = explicit_path.rsplit("/", 1)[0]
    results = _walk_xml(elem, parent_path, inherited_context, rel_path, source_context)
    default_prefix = f"{parent_path}/{tag}" if parent_path else f"/{tag}"
    for finding in results:
        for ev in finding.evidence:
            xp = ev.metadata.get("xml_path", "")
            if xp.startswith(default_prefix):
                ev.metadata["xml_path"] = explicit_path + xp[len(default_prefix):]
    return results


def scan_xml(text: str, rel_path: str) -> StageOutput:
    """Parse XML safely and report only recognizable cryptographic settings."""
    try:
        root = safe_parse_xml(text)
    except (ET.ParseError, ValueError) as exc:
        return StageOutput(ok=False, reason=f"invalid XML: {exc}")

    return StageOutput(findings=_walk_xml(root, "", "", rel_path, _source_context(rel_path)))
