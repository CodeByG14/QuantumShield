import json
import zipfile
from datetime import datetime, timezone
from uuid import UUID

from quantumshield.api import service
from quantumshield.api.app import create_app
from quantumshield.api.schemas import ComplianceRequest, PlanRequest
from quantumshield.engine import scan_zip as engine_scan_zip
from quantumshield.engine import sbom as engine_sbom
from quantumshield.storage_contracts import assessment_snapshot_for_storage
from quantumshield.scoring.migration_plan_writer import build_migration_plan
from quantumshield.compliance.checker import check_compliance


class Result:
    def __init__(self, row=None):
        self.row = row

    def fetchone(self):
        return self.row


class Connection:
    def __init__(self):
        self.statements = []

    def execute(self, query, params):
        self.statements.append((query, params))
        if "UPDATE scan_runs SET status = 'running'" in query:
            return Result({"scan_run_id": params[0]})
        return Result()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False


class Pool:
    def __init__(self):
        self.conn = Connection()

    def connection(self):
        return self.conn


class ArtifactConnection(Connection):
    def __init__(self, assessment_json):
        super().__init__()
        self.assessment_json = assessment_json
        self.plan_json = None
        self.plan_summary = None
        self.plan_id = None
        self.plan_generated_at = None
        self.report_json = None
        self.report_summary = None
        self.report_id = None
        self.report_assessment_id = None
        self.report_plan_id = None
        self.report_as_of = None
        self.report_generated_at = None

    def execute(self, query, params):
        self.statements.append((query, params))
        if "SELECT a.assessment_id" in query:
            return Result({
                "assessment_json": self.assessment_json,
                "assessment_id": self.assessment_json["assessment_id"],
            })
        if "FROM migration_plans" in query:
            if self.plan_json is None:
                return Result()
            return Result({
                "migration_plan_id": self.plan_id,
                "assessment_id": self.assessment_json["assessment_id"],
                "plan_json": self.plan_json,
                "summary_json": self.plan_summary,
                "generated_at": self.plan_generated_at,
            })
        if "FROM compliance_reports" in query:
            if self.report_json is None:
                return Result()
            return Result({
                "report_id": self.report_id,
                "assessment_id": self.report_assessment_id,
                "migration_plan_id": self.report_plan_id,
                "as_of": self.report_as_of,
                "report_json": self.report_json,
                "summary_json": self.report_summary,
                "generated_at": self.report_generated_at,
            })
        if "INSERT INTO migration_plans" in query:
            self.plan_json = params[3].obj
            self.plan_id = params[0]
            self.plan_summary = params[4].obj
            self.plan_generated_at = datetime.now(timezone.utc)
            return Result({"generated_at": self.plan_generated_at})
        if "SELECT mp.migration_plan_id, mp.plan_json" in query:
            return Result({
                "migration_plan_id": self.plan_id,
                "plan_json": self.plan_json,
            })
        if "INSERT INTO compliance_reports" in query:
            self.report_json = params[4].obj
            self.report_id = params[0]
            self.report_assessment_id = params[1]
            self.report_plan_id = params[2]
            self.report_as_of = params[3]
            self.report_summary = params[5].obj
            self.report_generated_at = datetime.now(timezone.utc)
            return Result({"generated_at": self.report_generated_at})
        return Result()


class ArtifactPool(Pool):
    def __init__(self, assessment_json):
        self.conn = ArtifactConnection(assessment_json)


def test_zip_scan_job_uses_shared_engine_and_persists_safe_assessment(tmp_path, monkeypatch):
    root = tmp_path / "workspaces"
    workspace_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    scan_id = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
    project_id = "cccccccc-cccc-cccc-cccc-cccccccccccc"
    workspace = root / workspace_id
    workspace.mkdir(parents=True)
    with zipfile.ZipFile(workspace / "upload.zip", "w") as archive:
        archive.writestr("project/src/app.js", "crypto.createHash('sha1');\n")
    monkeypatch.setattr(service, "workspace_root", lambda: root)
    calls = []

    def observed_scan_zip(target, **kwargs):
        calls.append((target, kwargs))
        return engine_scan_zip(target, **kwargs)

    monkeypatch.setattr("quantumshield.engine.scan_zip", observed_scan_zip)
    pool = Pool()

    service.run_scan_job(
        pool,
        scan_run_id=scan_id,
        project_id=project_id,
        workspace_id=workspace_id,
        input_kind="zip_archive",
        input_name="project.zip",
        source_reference=None,
        project_name="zip-project",
        context_data=None,
    )

    assert len(calls) == 1
    assert calls[0][0] == workspace / "upload.zip"
    assert calls[0][1]["project_name"] == "zip-project"
    assessment_insert = next(
        params for query, params in pool.conn.statements
        if "INSERT INTO assessments" in query
    )
    stored_assessment = json.loads(json.dumps(assessment_insert[4].obj))
    assert stored_assessment["target"] == f"project:{project_id}"
    assert stored_assessment["target"] != str(workspace)
    assert any(
        "UPDATE scan_runs SET status = 'completed'" in query
        for query, _ in pool.conn.statements
    )
    assert not workspace.exists()


def test_invalid_zip_scan_job_is_failed_and_workspace_is_cleaned(tmp_path, monkeypatch):
    root = tmp_path / "workspaces"
    workspace_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    workspace = root / workspace_id
    workspace.mkdir(parents=True)
    (workspace / "upload.zip").write_bytes(b"not a zip")
    monkeypatch.setattr(service, "workspace_root", lambda: root)
    pool = Pool()

    service.run_scan_job(
        pool,
        scan_run_id="bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
        project_id="cccccccc-cccc-cccc-cccc-cccccccccccc",
        workspace_id=workspace_id,
        input_kind="zip_archive",
        input_name="unsafe.zip",
        source_reference=None,
        project_name="zip-project",
        context_data=None,
    )

    assert not any("INSERT INTO assessments" in query for query, _ in pool.conn.statements)
    failure_update = next(
        params for query, params in pool.conn.statements
        if "SET status = 'failed'" in query
    )
    assert "valid ZIP archive" in failure_update[0]
    assert not workspace.exists()


def test_sbom_scan_job_uses_engine_parser_and_persists_inventory_metadata(tmp_path, monkeypatch):
    root = tmp_path / "workspaces"
    workspace_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    scan_id = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
    project_id = "cccccccc-cccc-cccc-cccc-cccccccccccc"
    workspace = root / workspace_id
    workspace.mkdir(parents=True)
    (workspace / "upload.bin").write_text(json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.2",
        "version": 1,
        "components": [{
            "type": "library",
            "bom-ref": "pkg:npm/crypto-js@4.2.0",
            "name": "crypto-js",
            "version": "4.2.0",
            "purl": "pkg:npm/crypto-js@4.2.0",
        }],
        "dependencies": [],
    }), encoding="utf-8")
    monkeypatch.setattr(service, "workspace_root", lambda: root)
    calls = []

    def observed_sbom(target, **kwargs):
        calls.append((target, kwargs))
        return engine_sbom(target, **kwargs)

    monkeypatch.setattr("quantumshield.engine.sbom", observed_sbom)
    pool = Pool()

    service.run_scan_job(
        pool,
        scan_run_id=scan_id,
        project_id=project_id,
        workspace_id=workspace_id,
        input_kind="sbom",
        input_name="dependencies.json",
        source_reference=None,
        project_name="sbom-project",
        context_data=None,
    )

    assert len(calls) == 1
    assert calls[0][0] == workspace / "upload.bin"
    assert calls[0][1]["input_name"] == "dependencies.json"
    assert calls[0][1]["project_name"] == "sbom-project"
    assessment_insert = next(
        params for query, params in pool.conn.statements
        if "INSERT INTO assessments" in query
    )
    stored_assessment = json.loads(json.dumps(assessment_insert[4].obj))
    stored_summary = json.loads(json.dumps(assessment_insert[5].obj))
    finding = stored_assessment["findings"][0]
    evidence = finding["evidence"][0]
    assert stored_assessment["target"] == f"project:{project_id}"
    assert finding["algorithm"] == "library:crypto-js"
    assert finding["status"] == "potential"
    assert evidence["file_path"] == "dependencies.json"
    assert evidence["metadata"]["purl"] == "pkg:npm/crypto-js@4.2.0"
    assert any("source code was not rescanned" in note for note in stored_assessment["limitations"])
    assert stored_summary["files_discovered"] == 1
    assert stored_summary["files_analyzed"] == 1
    assert stored_summary["file_coverage_percent"] == 100.0
    assert stored_summary["files_in_scope"] == 1
    assert stored_summary["in_scope_coverage_percent"] == 100.0
    assert stored_summary["stage_counts"] == {}
    assert not workspace.exists()

    assessment_model = service.AssessmentResult.model_validate(stored_assessment)
    plan = build_migration_plan(assessment_model, plan_id="sbom-plan", start_date="2026-10-29")
    report = check_compliance(
        assessment_model,
        migration_plan=plan,
        as_of="2026-10-29",
    )
    assert plan["source_assessment_id"] == stored_assessment["assessment_id"]
    assert report["assessment_id"] == stored_assessment["assessment_id"]
    assert report["migration_plan_id"] == "sbom-plan"
    assert report["as_of"] == "2026-10-29"


def test_invalid_sbom_scan_job_is_failed_without_assessment(tmp_path, monkeypatch):
    root = tmp_path / "workspaces"
    workspace_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    workspace = root / workspace_id
    workspace.mkdir(parents=True)
    (workspace / "upload.bin").write_text('{"not":"an SBOM"}', encoding="utf-8")
    monkeypatch.setattr(service, "workspace_root", lambda: root)
    pool = Pool()

    service.run_scan_job(
        pool,
        scan_run_id="bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
        project_id="cccccccc-cccc-cccc-cccc-cccccccccccc",
        workspace_id=workspace_id,
        input_kind="sbom",
        input_name="invalid.json",
        source_reference=None,
        project_name="sbom-project",
        context_data=None,
    )

    assert not any("INSERT INTO assessments" in query for query, _ in pool.conn.statements)
    failure_update = next(
        params for query, params in pool.conn.statements
        if "SET status = 'failed'" in query
    )
    assert "SBOM could not be parsed or assessed" in failure_update[0]
    assert not workspace.exists()


def test_sbom_assessment_drives_database_plan_and_compliance_routes(tmp_path):
    project_id = "cccccccc-cccc-cccc-cccc-cccccccccccc"
    sbom_path = tmp_path / "dependencies.json"
    sbom_path.write_text(json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [{
            "type": "library",
            "bom-ref": "pkg:npm/crypto-js@4.2.0",
            "name": "crypto-js",
            "version": "4.2.0",
            "purl": "pkg:npm/crypto-js@4.2.0",
        }],
        "dependencies": [],
    }), encoding="utf-8")
    assessment = engine_sbom(
        sbom_path,
        input_name="dependencies.json",
        project_name="sbom-project",
        context_loaded=False,
        assessment_id="sbom-route-assessment",
        scan_timestamp=datetime(2026, 10, 29, tzinfo=timezone.utc),
    )
    stored = assessment_snapshot_for_storage(assessment, project_id)
    pool = ArtifactPool(stored)
    session = {"session_id": UUID("dddddddd-dddd-dddd-dddd-dddddddddddd")}
    routes = {
        (route.path, method): route.endpoint
        for route in create_app().routes
        for method in getattr(route, "methods", set())
    }

    plan_response = routes[("/plan", "POST")](
        PlanRequest(assessment_id=assessment.assessment_id),
        pool,
        session,
    )
    compliance_response = routes[("/compliance", "POST")](
        ComplianceRequest(assessment_id=assessment.assessment_id),
        pool,
        session,
    )

    assert plan_response["plan"]["source_assessment_id"] == assessment.assessment_id
    assert pool.conn.plan_json["migration_plan_id"] == plan_response["migration_plan_id"]
    assert compliance_response["assessment_id"] == assessment.assessment_id
    assert compliance_response["migration_plan_id"] == plan_response["migration_plan_id"]
    assert compliance_response["report"]["assessment_id"] == assessment.assessment_id
    assert compliance_response["report"]["migration_plan_id"] == plan_response["migration_plan_id"]
    assert compliance_response["as_of"] == datetime.now(timezone.utc).date()
    assert compliance_response["report"]["as_of"] == compliance_response["as_of"].isoformat()
    assert pool.conn.report_json["migration_plan_id"] == plan_response["migration_plan_id"]
    assert pool.conn.report_as_of == compliance_response["as_of"]

    original_plan_id = plan_response["migration_plan_id"]
    original_report_id = compliance_response["report_id"]
    original_as_of = compliance_response["as_of"]
    repeated_plan = routes[("/plan", "POST")](
        PlanRequest(assessment_id=assessment.assessment_id),
        pool,
        session,
    )
    repeated_report = routes[("/compliance", "POST")](
        ComplianceRequest(assessment_id=assessment.assessment_id, as_of="2026-11-19"),
        pool,
        session,
    )
    assert repeated_plan["migration_plan_id"] == original_plan_id
    assert repeated_report["report_id"] == original_report_id
    assert repeated_report["as_of"] == original_as_of
    assert sum("INSERT INTO migration_plans" in query for query, _ in pool.conn.statements) == 1
    assert sum("INSERT INTO compliance_reports" in query for query, _ in pool.conn.statements) == 1

    saved_reports = routes[("/assessments/{assessment_id}/reports", "GET")](
        assessment.assessment_id,
        pool,
        session,
    )
    assert saved_reports["plan"]["migration_plan_id"] == original_plan_id
    assert saved_reports["compliance_report"]["report_id"] == original_report_id
    assert saved_reports["compliance_report"]["as_of"] == original_as_of


def test_zip_scan_job_with_confidentiality_years_triggers_mosca_and_wave1(tmp_path, monkeypatch):
    root = tmp_path / "workspaces"
    workspace_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    scan_id = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
    project_id = "cccccccc-cccc-cccc-cccc-cccccccccccc"
    workspace = root / workspace_id
    workspace.mkdir(parents=True)
    with zipfile.ZipFile(workspace / "upload.zip", "w") as archive:
        archive.writestr(
            "project/src/kex.py",
            "from cryptography.hazmat.primitives.asymmetric import dh\n"
            "params = dh.generate_parameters(generator=2, key_size=2048)\n",
        )
    monkeypatch.setattr(service, "workspace_root", lambda: root)
    pool = Pool()

    service.run_scan_job(
        pool,
        scan_run_id=scan_id,
        project_id=project_id,
        workspace_id=workspace_id,
        input_kind="zip_archive",
        input_name="project.zip",
        source_reference=None,
        project_name="mosca-project",
        context_data={"confidentiality_years": 10},
    )

    assessment_insert = next(
        params for query, params in pool.conn.statements
        if "INSERT INTO assessments" in query
    )
    stored_assessment = json.loads(json.dumps(assessment_insert[4].obj))
    risk = stored_assessment["risks"][0]
    assert risk["risk_kind"] == "hndl-confidentiality"
    assert risk["risk_level"] == "very-high"
    assert risk["risk_score"] >= 60.0
    assert "confidentiality_years" not in risk["missing_inputs"]
    assert any("Mosca escalation" in item for item in risk["escalations"])

    plan = build_migration_plan(
        service.AssessmentResult.model_validate(stored_assessment),
        plan_id="mosca-plan",
        start_date="2026-10-29",
    )
    task = plan["tasks"][0]
    assert task["wave"] == "W1"
    assert task["mosca_check"]["status"] == "exceeds-horizon"
    assert task["mosca_check"]["threat_horizon_year"] == 2035
    assert task["mosca_check"]["confidentiality_years"] == 10.0
