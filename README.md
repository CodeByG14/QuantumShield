# QuantumShield

QuantumShield is a research and demonstration framework for cryptographic discovery, post-quantum risk assessment, migration planning, and local algorithm benchmarking. It produces advisory outputs; it does not automatically change production cryptography or certify regulatory compliance.

## Current capabilities

- Static source and dependency-manifest discovery.
- X.509 certificate and key metadata analysis without recording private key material.
- Explicit, bounded TLS endpoint checks for supplied `host:port` values only.
- Versioned risk assessment and asset-context overrides.
- Migration recommendations and a JSON migration plan.
- Assessment comparison and a preliminary migration-readiness advisory.
- Post-quantum algorithm round-trip checks and micro-benchmarks through supported OpenSSL or optional `liboqs` backends.
- Optional local TLS 1.3 handshake timing through the OpenSSL backend. This measures command-level latency, including process startup, not pure in-process cryptographic latency.

## Requirements and installation

- Python 3.12 or newer.
- Dependencies declared in `pyproject.toml`.
- For real post-quantum operations, a compatible OpenSSL build (the tested backend requires OpenSSL 3.5 or newer) or an installed `liboqs` Python binding. The fake backend is for tests only and its output is explicitly labelled simulated.

```bash
uv sync
uv run pytest -q
```

## End-to-end commands

```bash
# Scan source and produce assessment.json
uv run quantumshield scan ./samples/test-repo -o assessment.json

# Build a migration plan from that assessment
uv run quantumshield plan assessment.json -o migration_plan.json

# Scan a ZIP project, then plan and assess compliance against those exact reports
uv run quantumshield scan-zip ./project.zip -o assessment-zip.json
uv run quantumshield plan assessment-zip.json --start-date 2026-10-29 --weekly-capacity 10 -o plan-zip.json
uv run quantumshield compliance assessment-zip.json --plan plan-zip.json --as-of 2026-10-29 -o compliance-zip.json

# Probe only explicitly supplied TLS endpoints (certificate verification is on by default)
uv run quantumshield tls --endpoints example.com:443 -o tls.json

# Disable certificate verification only for deliberate inspection of a test endpoint
uv run quantumshield tls --endpoints 127.0.0.1:8443 --no-verify-cert

# Compare assessments
uv run quantumshield diff baseline.json assessment.json -o diff.json

# Produce a preliminary migration-readiness advisory; this is not compliance certification
uv run quantumshield compliance assessment.json -o compliance_advisory.json

# Assess a supplied CycloneDX 1.x or SPDX 2.x SBOM without treating arbitrary JSON as a project scan
uv run quantumshield sbom ./path/to/sbom.json --context project-context.yaml -o assessment-sbom.json

# Build a migration plan from that assessment
uv run quantumshield plan assessment-sbom.json -o plan-sbom.json

# Evaluate compliance with the generated plan (generate it before compliance)
uv run quantumshield compliance assessment-sbom.json --plan plan-sbom.json -o compliance-sbom.json --markdown-output compliance-sbom.md

# Benchmark real backend if available; fake is useful for tests but not performance claims
uv run quantumshield benchmark --backend auto --iterations 100 --warmup 10 -o benchmark_results.json
uv run quantumshield benchmark --backend fake --iterations 2 --warmup 0 -o simulated_benchmark.json

# Include local TLS handshake measurements when OpenSSL supports the requested groups
uv run quantumshield benchmark --backend openssl --include-tls --iterations 10 -o benchmark_with_tls.json
```

The `scan --tls` option accepts repeatable explicit endpoints. A TLS observation that cannot be obtained reliably remains unknown; the scanner does not infer a TLS 1.3 key-exchange group from the cipher suite.

## Architecture

The canonical application package lives under `src/quantumshield/`:

- `common/`: shared validated data models.
- `discovery/`: source, manifest, X.509, TLS, and inventory pipeline.
- `scoring/`: policy, risk assessment, and migration planning.
- `transition/`: cryptographic backends and benchmarking.
- `monitor/`: assessment comparison.
- `compliance/`: explicitly preliminary migration-readiness advisory.
- `agility/`, `validation/`: reserved extension points; not all planned capabilities in these areas are implemented yet.

## Supported Scanning Scope and Limitations

QuantumShield is a static cryptographic inventory, risk-assessment and post-quantum migration-planning prototype. Source discovery is intentionally scoped to Python, Java, JavaScript and TypeScript, together with selected dependency manifests, cryptographic configuration files, and supported certificate/key artefacts. Other file types are classified as excluded or unsupported rather than being treated as analyzed. The engine does not execute scanned code and does not perform runtime or network-range scanning. Findings are based on static evidence and policy rules; potential findings require review. In-scope coverage measures processing of supported inputs and is not a guarantee that every cryptographic operation has been discovered.

The tested source extensions are `.py`, `.java`, `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.mts`, `.cts` and `.tsx`. JavaScript-family extensions, including `.jsx`, are counted as JavaScript; TypeScript-family extensions, including `.tsx`, are counted as TypeScript. Source analysis is lexical/pattern-based, not AST or data-flow analysis.

Supported dependency manifests are `requirements*.txt`, `pyproject.toml` and `package.json`. Other JSON documents are parsed as structured data and produce potential findings only for recognizable cryptographic algorithms/protocols under security-related keys; JSON is not executed and raw values/key material are not copied into evidence. The recognized-but-unsupported formats are `Pipfile`, `Pipfile.lock`, `poetry.lock`, `uv.lock`, `pom.xml`, `build.gradle`, `build.gradle.kts`, `gradle.lockfile` and `.lockfile` entries under `gradle/`, plus `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock` and `pnpm-lock.yaml`. They are reported as unsupported-in-scope, not analyzed. Nested `.zip` archives are likewise not unpacked and are reported as unsupported-in-scope. A dependency declaration indicates library presence, not algorithm use.

Configuration scanning routes known names such as `nginx.conf`, `httpd.conf`, `apache2.conf`, `sshd_config`, `openssl.cnf`, `openssl.conf` and `java.security`, as well as `.conf`/`.cnf` candidates. Findings are limited to tested directives: nginx TLS protocol/cipher/group settings; Apache protocol and cipher-suite settings; OpenSSH key-exchange, host-key, accepted-signature and cipher settings; OpenSSL protocol/cipher/group settings; and Java disabled-algorithm settings. A generic `.conf` file may be processed by the configuration rules, but unrelated directives do not produce cryptographic findings.

The X.509 parser supports parseable PEM/DER certificates and public/private keys routed by `.pem`, `.crt`, `.cer`, `.der` and `.key` extensions. It records key metadata, not private key material. `.p12`, `.pfx` and `.jks` files are relevant cryptographic containers but their contents are not parsed; they are reported as unsupported-in-scope with low-confidence potential-asset evidence.

By default, `.git`/other VCS internals, caches, virtual environments, `node_modules`, directories named `vendor`, and common root-level output directories (`dist`, `build`, `target`, `coverage`) are excluded. Common images, audio/video, office/PDF, compiled and unrelated binary formats, and otherwise unrecognized file formats are also intentionally excluded. Output-directory matching is limited to repository-root directories so a nested first-party path such as `src/build/` is not excluded by name alone. Test source is still scanned and findings retain a `test` context; source in scripts/tools retains build-tooling context. Root-level build outputs and vendored/dependency directories are excluded by policy. Context labels do not establish deployment or runtime use.

`file_coverage_percent` preserves the legacy formula `files_analyzed / files_discovered * 100`; excluded files remain in its denominator, so it is whole-repository processing context, not discovery completeness. `in_scope_coverage_percent` is `files_in_scope_analyzed / files_in_scope * 100`. Its denominator includes supported files and known relevant-but-unsupported inputs; skipped, failed, partial and unsupported inputs therefore do not count as successfully analyzed. Intentionally excluded files are outside this second denominator and appear in `files_excluded`, `excluded_by_category` and `excluded_by_reason`. Per-language and `scope_category_counts` break down the file records. Neither percentage proves that all cryptographic operations have been found.

## Important limitations

- Static discovery cannot prove that every cryptographic use has been found. “Not detected” is scope-limited.
- JavaScript, TypeScript, JSX, and TSX discovery is lexical and pattern-based, not AST or data-flow analysis. Package manifests indicate library presence, not runtime use. ZIP scanning is bounded; nested archives are reported as unsupported rather than unpacked.
- No general runtime scanning, port sweeping, or network-range discovery is performed.
- Migration advice is advisory and must be validated against application protocols, interoperability, key lifecycle, and applicable standards.
- Migration plan schema 1.1 assigns heuristic W1–W4 waves and capacity-based dates (default 10 person-days per week). Effort ranges and Mosca horizon checks are planning aids, not commitments or substitute inputs.
- Compliance output is not a legal, contractual, or formal NIST/CNSA compliance determination. Applicable requirements and deadlines require separate verification.
- Migration waves and timeline estimates are planning assumptions, not universal deadlines.
- TLS handshake benchmark latency includes launching an OpenSSL client process; do not compare it directly with in-process library benchmarks.
- The fake backend produces simulated test data and must not be used to make performance claims.

## Development

```bash
uv run pytest -q
uv run quantumshield --help
```

## Compliance assessment (Phase 5)

Compliance outputs are sourced planning guidance, not certification. NIST IR 8547 is labelled as draft guidance in the ruleset; CNSA/NSS rules are assessed only when `cnsa_scope_confirmed: true` is explicitly supplied with an applicable `system_category`. See `docs/PHASE_5B_COMPLIANCE.md` for rule provenance and limitations.
