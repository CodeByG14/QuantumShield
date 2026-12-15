"""
Source-code stage: AST / Tree-sitter discovery with conservative regex fallback.

Primary analysis uses Python's ``ast`` module and Tree-sitter parsers for Java,
JavaScript/JSX, and TypeScript/TSX with intra-file variable/constant propagation
and key-usage role inference. Compiled rules in ``patterns.yaml`` remain for
comment mentions, standalone keyword indicators, and syntax-error fallback.
"""

import re
import hashlib
from bisect import bisect_right
from dataclasses import dataclass

from quantumshield.common.models import (
    Confidence,
    CryptoFinding,
    CryptoRole,
    DetectionMethod,
    Evidence,
    EvidenceType,
    FindingStatus,
)
from quantumshield.discovery.ast_scanner import scan_source_ast
from quantumshield.discovery.curves import normalize_curve
from quantumshield.discovery.rules import CompiledRule, Language
from quantumshield.discovery.stage import StageOutput

LANGUAGE_BY_SUFFIX = {
    ".py": Language.PYTHON,
    ".java": Language.JAVA,
    ".js": Language.JAVASCRIPT,
    ".mjs": Language.JAVASCRIPT,
    ".cjs": Language.JAVASCRIPT,
    ".jsx": Language.JAVASCRIPT,
    ".ts": Language.TYPESCRIPT,
    ".mts": Language.TYPESCRIPT,
    ".cts": Language.TYPESCRIPT,
    ".tsx": Language.TYPESCRIPT,
}


# --------------------------------------------------------------------------
# Comment detection
# --------------------------------------------------------------------------


def _python_comment_spans(lines: list[str]) -> list[list[tuple[int, int]]]:
    spans: list[list[tuple[int, int]]] = []
    for line in lines:
        found: list[tuple[int, int]] = []
        in_str: str | None = None
        i = 0
        while i < len(line):
            ch = line[i]
            if in_str:
                if ch == "\\":
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
            elif ch in "\"'":
                in_str = ch
            elif ch == "#":
                found.append((i, len(line)))
                break
            i += 1
        spans.append(found)
    return spans


def _java_comment_spans(lines: list[str]) -> list[list[tuple[int, int]]]:
    spans: list[list[tuple[int, int]]] = []
    in_block = False
    for line in lines:
        found: list[tuple[int, int]] = []
        start = 0 if in_block else None
        in_str: str | None = None
        i, n = 0, len(line)
        while i < n:
            ch = line[i]
            if in_block:
                if line.startswith("*/", i):
                    found.append((start, i + 2))
                    in_block, start = False, None
                    i += 2
                    continue
                i += 1
                continue
            if in_str:
                if ch == "\\":
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
                i += 1
                continue
            if ch in "\"'":
                in_str = ch
            elif line.startswith("//", i):
                found.append((i, n))
                break
            elif line.startswith("/*", i):
                in_block, start = True, i
                i += 2
                continue
            i += 1
        if in_block and start is not None:
            found.append((start, n))
        spans.append(found)
    return spans


def _javascript_spans(
    lines: list[str],
) -> tuple[list[list[tuple[int, int]]], list[list[tuple[int, int]]]]:
    comments: list[list[tuple[int, int]]] = []
    strings: list[list[tuple[int, int]]] = []
    in_block = False
    quote: str | None = None
    for line in lines:
        comment_spans: list[tuple[int, int]] = []
        string_spans: list[tuple[int, int]] = []
        block_start: int | None = 0 if in_block else None
        string_start: int | None = 0 if quote is not None else None
        i = 0
        while i < len(line):
            if in_block:
                if line.startswith("*/", i):
                    comment_spans.append((block_start or 0, i + 2))
                    in_block = False
                    block_start = None
                    i += 2
                    continue
                i += 1
                continue
            if quote is not None:
                if line[i] == "\\":
                    i += 2
                    continue
                if line[i] == quote:
                    string_spans.append((string_start if string_start is not None else 0, i + 1))
                    quote = None
                    string_start = None
                i += 1
                continue
            if line.startswith("//", i):
                comment_spans.append((i, len(line)))
                break
            if line.startswith("/*", i):
                in_block = True
                block_start = i
                i += 2
                continue
            if line[i] in ("'", '"', "`"):
                quote = line[i]
                string_start = i
                i += 1
                continue
            i += 1
        if in_block:
            comment_spans.append((block_start or 0, len(line)))
        if quote is not None:
            string_spans.append((string_start or 0, len(line)))
        comments.append(comment_spans)
        strings.append(string_spans)
    return comments, strings


def _comment_spans(lines: list[str], language: Language):
    if language == Language.PYTHON:
        return _python_comment_spans(lines)
    if language in (Language.JAVASCRIPT, Language.TYPESCRIPT, Language.JSX, Language.TSX):
        return _javascript_spans(lines)[0]
    return _java_comment_spans(lines)


def _source_context(rel_path: str) -> str:
    parts = rel_path.replace("\\", "/").casefold().split("/")
    name = parts[-1]
    if any(part in {"test", "tests", "__tests__", "spec"} for part in parts) or name.startswith(("test_", "spec_")) or name.endswith(("_test.py", "_spec.py", ".test.js", ".test.ts", ".spec.js", ".spec.ts", ".test.jsx", ".test.tsx", ".spec.jsx", ".spec.tsx")):
        return "test"
    if any(part in {"dist", "build", "generated", "vendor"} for part in parts):
        return "generated"
    if any(part in {"scripts", "script", "tools", "tooling"} for part in parts) or name in {
        "gulpfile.js", "gruntfile.js", "webpack.config.js", "vite.config.js", "rollup.config.js",
    }:
        return "build-tooling"
    if parts[0] in {"src", "app", "lib", "server", "client"}:
        return "production"
    return "unknown"


# --------------------------------------------------------------------------
# Matching
# --------------------------------------------------------------------------


@dataclass
class _Hit:
    rule_id: str
    algorithm: str
    variant: str | None
    key_size: int | None
    curve: str | None
    role: CryptoRole
    evidence: Evidence
    from_call_rule: bool  # produced by an api-call rule (even if it sits in a comment)

    @property
    def is_call(self) -> bool:
        return self.evidence.evidence_type == EvidenceType.API_CALL


def _find_hits(
    text: str,
    rel_path: str,
    language: Language,
    rules: list[CompiledRule],
    *,
    ast_comments: list[list[tuple[int, int]]] | None = None,
    ast_strings: list[list[tuple[int, int]]] | None = None,
    skip_code_api_rules: bool = False,
) -> list[_Hit]:
    lines = text.split("\n")
    starts = [0]
    for line in lines[:-1]:
        starts.append(starts[-1] + len(line) + 1)
    spans = ast_comments if ast_comments is not None else _comment_spans(lines, language)
    js_strings = (
        ast_strings
        if ast_strings is not None
        else _javascript_spans(lines)[1]
        if language in (Language.JAVASCRIPT, Language.TYPESCRIPT, Language.JSX, Language.TSX)
        else None
    )
    source_context = _source_context(rel_path)
    private_key_spans = [
        match.span()
        for match in re.finditer(
            r"-----BEGIN (?:RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----",
            text,
        )
    ]

    hits: list[_Hit] = []
    for cr in rules:
        rule = cr.rule
        if rule.language not in (language, Language.ANY):
            continue
        for m in cr.pattern.finditer(text):
            if any(start < m.end() and end > m.start() for start, end in private_key_spans):
                continue
            matched = m.group(0)
            first = bisect_right(starts, m.start()) - 1
            last = bisect_right(starts, max(m.end() - 1, m.start())) - 1
            col = m.start() - starts[first]
            in_comment = any(s <= col < e for s, e in spans[first])
            if (
                skip_code_api_rules
                and not in_comment
                and rule.evidence_type in (EvidenceType.API_CALL, EvidenceType.CURVE_PARAMETER)
            ):
                continue
            if (
                js_strings is not None
                and rule.evidence_type == EvidenceType.API_CALL
                and any(s <= col < e for s, e in js_strings[first])
                and not in_comment
            ):
                continue

            size = None
            if cr.size_pattern and (sm := cr.size_pattern.search(matched)):
                size = int(sm.group(1))
            curve = rule.curve
            if cr.curve_pattern and (cm := cr.curve_pattern.search(matched)):
                curve = normalize_curve(cm.group(1))

            if rule.variant:
                variant = rule.variant
            elif size:
                variant = f"{rule.algorithm}-{size}"
            else:
                # Curves are parameters of an algorithm family, not algorithm
                # variants. Keep them in CryptoFinding.curve / CBOM properties.
                variant = None

            if in_comment:
                etype, conf = EvidenceType.COMMENT_MENTION, Confidence.LOW
            elif rule.evidence_type == EvidenceType.KEYWORD:
                etype, conf = EvidenceType.KEYWORD, Confidence.LOW
            elif rule.evidence_type == EvidenceType.CURVE_PARAMETER:
                # A named curve is evidence of a parameter/configuration, not
                # proof by itself that a cryptographic operation uses it.
                etype, conf = EvidenceType.CURVE_PARAMETER, Confidence.LOW
            else:
                resolved = (
                    rule.needs is None
                    or (rule.needs == "size" and size is not None)
                    or (rule.needs == "curve" and curve is not None)
                )
                etype = EvidenceType.API_CALL
                conf = Confidence.HIGH if resolved else Confidence.MEDIUM

            excerpt = matched
            if any(start < m.end() and end > m.start() for start, end in private_key_spans):
                excerpt = "[evidence overlaps embedded private-key material; redacted]"

            hits.append(
                _Hit(
                    rule_id=rule.id,
                    algorithm=rule.algorithm,
                    variant=variant,
                    key_size=size,
                    curve=curve,
                    role=rule.role,
                    from_call_rule=rule.evidence_type == EvidenceType.API_CALL,
                    evidence=Evidence(
                        file_path=rel_path,
                        line_start=first + 1,
                        line_end=last + 1,
                        evidence_type=etype,
                        detection_method=DetectionMethod.REGEX,
                        rule_id=rule.id,
                        excerpt=excerpt,
                        confidence=conf,
                        metadata={"source_context": source_context},
                    ),
                )
            )
    return hits


def scan_source(text: str, rel_path: str, language: Language, rules: list[CompiledRule]) -> StageOutput:
    source_context = _source_context(rel_path)
    ast_hits, ast_comments, ast_strings, parsed_ok = scan_source_ast(
        text, rel_path, language, source_context
    )
    hits: list[_Hit] = []
    dynamic_findings: list[CryptoFinding] = []
    for ah in ast_hits:
        if ah.evidence.evidence_type == EvidenceType.DYNAMIC_SELECTION:
            dynamic_findings.append(
                CryptoFinding(
                    algorithm="unknown",
                    role=CryptoRole.UNDETERMINED,
                    purpose="dynamic-algorithm-selection",
                    status=FindingStatus.POTENTIAL,
                    evidence=[ah.evidence],
                    assumptions=[
                        "Static AST analysis indicates algorithm selection may be dynamic; review data flow and allowed values."
                    ],
                )
            )
        else:
            hits.append(
                _Hit(
                    rule_id=ah.rule_id,
                    algorithm=ah.algorithm,
                    variant=ah.variant,
                    key_size=ah.key_size,
                    curve=ah.curve,
                    role=ah.role,
                    evidence=ah.evidence,
                    from_call_rule=ah.from_call_rule,
                )
            )

    regex_hits = _find_hits(
        text,
        rel_path,
        language,
        rules,
        ast_comments=ast_comments if parsed_ok else None,
        ast_strings=ast_strings if parsed_ok else None,
        skip_code_api_rules=parsed_ok,
    )
    hits.extend(regex_hits)
    lines = text.split("\n")
    starts = [0]
    for line in lines[:-1]:
        starts.append(starts[-1] + len(line) + 1)
    spans = ast_comments if parsed_ok else _comment_spans(lines, language)

    # A keyword hit on a line an api-call rule already matched (same algorithm)
    # adds nothing, whether or not that line is a comment.
    covered = {
        (h.algorithm, line)
        for h in hits
        if h.from_call_rule
        for line in range(h.evidence.line_start, h.evidence.line_end + 1)
    }
    hits = [h for h in hits if h.from_call_rule or (h.algorithm, h.evidence.line_start) not in covered]

    # Weak evidence is redundant where the same file already has a real call
    # for that algorithm.
    called = {h.algorithm for h in hits if h.is_call}
    hits = [
        h for h in hits
        if h.is_call
        or h.evidence.evidence_type == EvidenceType.CURVE_PARAMETER
        or h.algorithm not in called
    ]

    groups: dict[tuple, list[_Hit]] = {}
    for h in hits:
        groups.setdefault((h.algorithm, h.variant, h.curve, h.role), []).append(h)

    findings: list[CryptoFinding] = []
    for (algorithm, variant, curve, role), members in groups.items():
        seen: set[tuple[str, int | None]] = set()
        evidence: list[Evidence] = []
        for h in sorted(members, key=lambda x: (x.evidence.line_start, x.rule_id)):
            key = (h.rule_id, h.evidence.line_start)
            if key not in seen:  # one record per (rule, line)
                seen.add(key)
                evidence.append(h.evidence)
        strong = any(
            e.confidence == Confidence.HIGH and e.evidence_type != EvidenceType.COMMENT_MENTION
            for e in evidence
        )
        findings.append(
            CryptoFinding(
                algorithm=algorithm,
                variant=variant,
                key_size=next((h.key_size for h in members if h.key_size), None),
                curve=curve,
                role=role,
                status=FindingStatus.CONFIRMED if strong else FindingStatus.POTENTIAL,
                evidence=evidence,
            )
        )

    findings.extend(dynamic_findings)

    # Keep embedded private-key content out of all serialized evidence. A key
    # is linked to a signature operation only when both occur in the same file;
    # this remains a co-location heuristic, not data-flow proof.
    for key_match in re.finditer(
        r"-----BEGIN (RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----",
        text,
    ):
        key_text = key_match.group(0)
        key_label = key_match.group(1) or ""
        key_algorithm = "RSA" if key_label.strip() == "RSA" else "unknown"
        fingerprint = hashlib.sha256(key_text.encode("utf-8")).hexdigest()
        key_line = text.count("\n", 0, key_match.start()) + 1
        signature_findings = [
            finding
            for finding in findings
            if finding.algorithm == "RSA" and finding.role == CryptoRole.SIGNATURE
        ]
        key_evidence = Evidence(
            file_path=rel_path,
            line_start=key_line,
            evidence_type=EvidenceType.KEY_FILE,
            detection_method=DetectionMethod.REGEX,
            rule_id="JS-PEM-PRIVATE-KEY",
            excerpt="[embedded private-key material redacted]",
            confidence=Confidence.LOW,
            metadata={
                "asset_type": "private-key",
                "asset_fingerprint": fingerprint,
                "source_context": source_context,
            },
        )
        if signature_findings:
            signature_finding = signature_findings[0]
            key_evidence.metadata["relationship"] = "co-located-with-rsa-signature-operation; data-flow-unverified"
            for operation_evidence in signature_finding.evidence:
                operation_evidence.metadata["related_asset_fingerprint"] = fingerprint
            signature_finding.evidence.append(key_evidence)
        else:
            findings.append(CryptoFinding(
                algorithm=key_algorithm,
                role=CryptoRole.UNDETERMINED,
                status=FindingStatus.POTENTIAL,
                evidence=[key_evidence],
                evidence_gap_reason="Embedded private-key material was identified but its use and cryptographic parameters were not established.",
                assumptions=["The key is reported by fingerprint only; its contents are never included in the assessment."],
            ))
    # Detect algorithm selection delegated to variables/configuration rather than a
    # hard-coded literal. When AST/Tree-sitter parsed the file, only config-lookup
    # patterns not yet covered by AST run here.
    dynamic_patterns = [
        (r"\b(?:config|settings|configuration)\s*(?:\[\s*['\"][^'\"]*(?:algorithm|cipher|hash)[^'\"]*['\"]\s*\]|\.get\s*\(\s*['\"][^'\"]*(?:algorithm|cipher|hash)[^'\"]*['\"])", "dynamic-config-algorithm"),
    ]
    if not parsed_ok:
        dynamic_patterns.extend([
            (r"\bgetInstance\s*\(\s*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\)", "dynamic-java-getinstance"),
            (r"\bhashlib\.new\s*\(\s*([A-Za-z_][\w.]*)\s*\)", "dynamic-python-hashlib-new"),
            (r"\b(?:os\.getenv|os\.environ\.get|environ\.get)\s*\(\s*[^)]*(?:ALGORITHM|CIPHER|HASH|CRYPTO)[^)]*\)", "dynamic-env-algorithm"),
            (r"process\.env\.[A-Z0-9_]*(?:ALGORITHM|CIPHER|HASH|CRYPTO)[A-Z0-9_]*\b", "dynamic-js-env-algorithm"),
            (r"(?:crypto|subtle)\.subtle\.(?:importKey|generateKey|deriveKey|deriveBits)\s*\(\s*[A-Za-z_$][\w$]*", "dynamic-js-crypto-parameters"),
        ])
    existing_dynamic = {(e.file_path, e.line_start, e.rule_id) for f in findings for e in f.evidence}
    for pattern, rule_id in dynamic_patterns:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            line_index = text.count("\n", 0, match.start())
            col = match.start() - starts[min(line_index, len(starts) - 1)]
            if any(start <= col < end for start, end in spans[line_index]):
                continue
            line = text.count("\n", 0, match.start()) + 1
            excerpt = match.group(0)
            if (rel_path, line, rule_id) in existing_dynamic:
                continue
            evidence = Evidence(
                file_path=rel_path, line_start=line, line_end=line,
                evidence_type=EvidenceType.DYNAMIC_SELECTION,
                detection_method=DetectionMethod.REGEX, rule_id=rule_id,
                excerpt=excerpt[:200], confidence=Confidence.MEDIUM,
                metadata={
                    "heuristic": "true",
                    "selection_source": "variable-or-configuration",
                    "source_context": source_context,
                },
            )
            findings.append(CryptoFinding(
                algorithm="unknown", role=CryptoRole.UNDETERMINED, purpose="dynamic-algorithm-selection",
                status=FindingStatus.POTENTIAL, evidence=[evidence],
                assumptions=["Static pattern suggests algorithm selection may be dynamic; review data flow and allowed values."],
            ))
    return StageOutput(findings=findings)
