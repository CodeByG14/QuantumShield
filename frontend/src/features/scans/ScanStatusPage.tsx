import { useCallback, useEffect, useState, useRef } from "react";
import { useParams, useNavigate, Link } from "react-router-dom";
import { api } from "@/lib/api-client";
import { getErrorMessage } from "@/lib/api-errors";
import { formatDateTime, formatDuration } from "@/lib/formatters";
import type { ScanStatusOut } from "@/types/api";
import { PageHeader } from "@/components/layout/PageHeader";
import { Button } from "@/components/ui/Button";
import { Card, CardBody, CardHeader } from "@/components/ui/Card";
import { Loading, LoadingSpinner } from "@/components/ui/Loading";
import { ErrorMessage } from "@/components/ui/ErrorMessage";
import { Badge, StatusBadge } from "@/components/ui/Badge";

interface ScanAssessmentSummary {
  finding_count?: number;
  risk_count?: number;
  risk_levels?: Record<string, number>;
  files_discovered?: number;
  files_eligible?: number;
  files_analyzed?: number;
  files_partial?: number;
  files_failed?: number;
  files_unsupported?: number;
  files_skipped?: number;
  files_in_scope?: number;
  files_in_scope_analyzed?: number;
  files_in_scope_partial?: number;
  files_in_scope_failed?: number;
  files_in_scope_skipped?: number;
  files_unsupported_in_scope?: number;
  files_excluded?: number;
  file_coverage_percent?: number;
  in_scope_coverage_percent?: number;
  scope_category_counts?: Record<string, number>;
  excluded_by_category?: Record<string, number>;
  excluded_by_reason?: Record<string, number>;
  unsupported_extensions?: Record<string, number>;
  stage_counts?: Record<string, Record<string, number>>;
  language_counts?: Record<string, Record<string, number>>;
}

function formatSummaryLabel(value: string) {
  return value
    .replace(/[-_]/g, " ")
    .replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function SummaryCountGrid({
  values,
  formatLabel = formatSummaryLabel,
}: {
  values?: Record<string, number>;
  formatLabel?: (value: string) => string;
}) {
  if (!values || Object.keys(values).length === 0) return null;

  return (
    <dl className="grid grid-cols-2 sm:grid-cols-3 gap-3">
      {Object.entries(values)
        .sort(([labelA], [labelB]) => labelA.localeCompare(labelB))
        .map(([label, count]) => (
          <div
            key={label}
            className="rounded border border-dark-tertiary bg-dark-primary p-3"
          >
            <dt className="text-xs text-text-3">{formatLabel(label)}</dt>
            <dd className="mt-1 text-lg font-semibold text-text-0">{count}</dd>
          </div>
        ))}
    </dl>
  );
}

function NestedSummaryCountGrid({
  values,
}: {
  values?: Record<string, Record<string, number>>;
}) {
  if (!values || Object.keys(values).length === 0) return null;

  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
      {Object.entries(values)
        .sort(([labelA], [labelB]) => labelA.localeCompare(labelB))
        .map(([label, counts]) => (
          <div
            key={label}
            className="rounded border border-dark-tertiary bg-dark-primary p-3"
          >
            <h4 className="text-sm font-medium text-text-1">
              {formatSummaryLabel(label)}
            </h4>
            <dl className="mt-2 grid grid-cols-2 gap-2">
              {Object.entries(counts)
                .sort(([countA], [countB]) => countA.localeCompare(countB))
                .map(([countLabel, count]) => (
                  <div
                    key={countLabel}
                    className="flex items-center justify-between gap-2 text-xs"
                  >
                    <dt className="text-text-3">
                      {formatSummaryLabel(countLabel)}
                    </dt>
                    <dd className="font-semibold text-text-0">{count}</dd>
                  </div>
                ))}
            </dl>
          </div>
        ))}
    </div>
  );
}

function CoverageMetric({ label, value }: { label: string; value?: number }) {
  const percent = Math.max(0, Math.min(100, value ?? 0));

  return (
    <div>
      <div className="flex items-center justify-between gap-3">
        <span className="text-sm text-text-2">{label}</span>
        <span className="font-semibold text-text-0">{percent}%</span>
      </div>
      <div
        className="mt-2 h-2 overflow-hidden rounded-full bg-dark-tertiary"
        role="progressbar"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={percent}
      >
        <div
          className="h-full rounded-full bg-dark-accent"
          style={{ width: `${percent}%` }}
        />
      </div>
    </div>
  );
}

function riskBadgeVariant(
  level: string,
): "default" | "success" | "warning" | "error" | "info" {
  switch (level.toLowerCase()) {
    case "critical":
    case "very-high":
    case "high":
      return "error";
    case "moderate":
    case "medium":
      return "warning";
    case "low":
      return "success";
    case "not-scored":
      return "info";
    default:
      return "default";
  }
}

const POLL_INTERVAL_MS = 3000; // 3 seconds
const MAX_POLL_ATTEMPTS = 200; // 10 minutes maximum

export function ScanStatusPage() {
  const { scanId } = useParams<{ scanId: string }>();
  const navigate = useNavigate();
  const [scan, setScan] = useState<ScanStatusOut | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [polling, setPolling] = useState(false);
  const [checking, setChecking] = useState(false);
  const pollCountRef = useRef(0);
  const pollTimeoutRef = useRef<number | null>(null);
  const loadScanStatusRef = useRef<() => void>(() => undefined);

  const scheduleNextPoll = useCallback(() => {
    if (pollCountRef.current >= MAX_POLL_ATTEMPTS) {
      setPolling(false);
      return;
    }

    setPolling(true);
    pollCountRef.current += 1;

    pollTimeoutRef.current = window.setTimeout(() => {
      loadScanStatusRef.current();
    }, POLL_INTERVAL_MS);
  }, []);

  const loadScanStatus = useCallback(async () => {
    if (!scanId) return;

    try {
      setChecking(true);
      setError(null);
      const data = await api.getScanStatus(scanId);
      setScan(data);
      setLoading(false);

      if (data.status === "queued" || data.status === "running") {
        scheduleNextPoll();
      } else {
        setPolling(false);
      }
    } catch (err) {
      setError(getErrorMessage(err));
      setLoading(false);
      setPolling(false);
    } finally {
      setChecking(false);
    }
  }, [scanId, scheduleNextPoll]);
  loadScanStatusRef.current = () => {
    void loadScanStatus();
  };

  useEffect(() => {
    if (!scanId) {
      setError("No scan ID provided");
      setLoading(false);
      return;
    }

    void loadScanStatus();

    // Cleanup polling on unmount
    return () => {
      if (pollTimeoutRef.current) {
        clearTimeout(pollTimeoutRef.current);
      }
    };
  }, [scanId, loadScanStatus]);

  function handleRefresh() {
    if (pollTimeoutRef.current !== null) {
      clearTimeout(pollTimeoutRef.current);
      pollTimeoutRef.current = null;
    }
    pollCountRef.current = 0;
    setPolling(false);
    void loadScanStatus();
  }

  if (loading) {
    return <Loading fullScreen text="Loading scan status..." />;
  }

  if (error || !scan) {
    return (
      <ErrorMessage
        title="Failed to Load Scan"
        message={error || "Scan not found"}
        onRetry={handleRefresh}
        fullScreen
      />
    );
  }

  const isTerminal = ["completed", "failed", "cancelled"].includes(scan.status);
  const showAssessmentLink = scan.status === "completed" && scan.assessment_id;
  const pollProgressPercent = Math.min(
    Math.floor((pollCountRef.current / MAX_POLL_ATTEMPTS) * 100),
    100,
  );
  const assessmentSummary =
    scan.assessment_summary as ScanAssessmentSummary | null;
  const summaryBreakdowns: Array<{
    title: string;
    values?: Record<string, number>;
    formatLabel?: (value: string) => string;
  }> = assessmentSummary
    ? [
        {
          title: "Findings by scope category",
          values: assessmentSummary.scope_category_counts,
        },
        {
          title: "Excluded by category",
          values: assessmentSummary.excluded_by_category,
        },
        {
          title: "Excluded by reason",
          values: assessmentSummary.excluded_by_reason,
        },
        {
          title: "Unsupported file extensions",
          values: assessmentSummary.unsupported_extensions,
          formatLabel: (value) => value.toLowerCase(),
        },
      ]
    : [];
  const nestedSummaryBreakdowns: Array<{
    title: string;
    values?: Record<string, Record<string, number>>;
  }> = assessmentSummary
    ? [
        { title: "Analysis stages", values: assessmentSummary.stage_counts },
        { title: "Languages", values: assessmentSummary.language_counts },
      ]
    : [];

  return (
    <div>
      <PageHeader
        title="Scan Status"
        description={
          scan.input_name
            ? `Tracking scan: ${scan.input_name}`
            : "Tracking scan status"
        }
        backAction={
          <Button variant="ghost" onClick={() => navigate(-1)}>
            ← Back
          </Button>
        }
        action={
          (!isTerminal || showAssessmentLink) && (
            <div className="flex gap-3">
              {!isTerminal && (
                <Button
                  variant="outline"
                  onClick={handleRefresh}
                  disabled={checking}
                >
                  {checking ? (
                    <>
                      <LoadingSpinner className="h-4 w-4 mr-2" />
                      Checking...
                    </>
                  ) : (
                    <>
                      <svg
                        className="h-4 w-4 mr-2"
                        fill="none"
                        stroke="currentColor"
                        viewBox="0 0 24 24"
                      >
                        <path
                          strokeLinecap="round"
                          strokeLinejoin="round"
                          strokeWidth={2}
                          d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15"
                        />
                      </svg>
                      Refresh
                    </>
                  )}
                </Button>
              )}
              {showAssessmentLink && (
                <Button
                  variant="primary"
                  onClick={() => navigate(`/scans/${scan.scan_run_id}/results`)}
                >
                  View Results →
                </Button>
              )}
            </div>
          )
        }
      />

      <div className="space-y-6 max-w-4xl">
        {/* Status Card */}
        <Card>
          <CardHeader>
            <div className="flex items-center justify-between">
              <h2 className="text-lg font-semibold text-text-0">Scan Status</h2>
              <StatusBadge status={scan.status} />
            </div>
          </CardHeader>
          <CardBody>
            <dl className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <dt className="text-sm text-text-3 mb-1">Source Type</dt>
                <dd className="text-sm text-text-0">{scan.input_kind}</dd>
              </div>
              <div>
                <dt className="text-sm text-text-3 mb-1">Source Name</dt>
                <dd className="text-sm text-text-0">
                  {scan.input_name || "N/A"}
                </dd>
              </div>
              {scan.source_revision && (
                <div>
                  <dt className="text-sm text-text-3 mb-1">Revision</dt>
                  <dd className="text-sm font-mono text-text-0">
                    {scan.source_revision}
                  </dd>
                </div>
              )}
              <div>
                <dt className="text-sm text-text-3 mb-1">Started At</dt>
                <dd className="text-sm text-text-0">
                  {formatDateTime(scan.started_at)}
                </dd>
              </div>
              {scan.completed_at && (
                <>
                  <div>
                    <dt className="text-sm text-text-3 mb-1">Completed At</dt>
                    <dd className="text-sm text-text-0">
                      {formatDateTime(scan.completed_at)}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-sm text-text-3 mb-1">Duration</dt>
                    <dd className="text-sm text-text-0">
                      {formatDuration(scan.started_at, scan.completed_at)}
                    </dd>
                  </div>
                </>
              )}
            </dl>
          </CardBody>
        </Card>

        {/* Progress Indicator */}
        {!isTerminal && (
          <Card>
            <CardBody>
              <div className="flex items-center gap-4">
                <LoadingSpinner className="h-8 w-8 text-brand-accent" />
                <div className="flex-1">
                  <p className="text-text-0 font-medium">
                    {scan.status === "queued"
                      ? "Scan is queued..."
                      : "Scan is running..."}
                  </p>
                  <p className="text-sm text-text-3 mt-1">
                    {polling
                      ? `Checking status... (${pollProgressPercent}% of wait limit)`
                      : "Stopped polling"}
                  </p>
                </div>
              </div>
            </CardBody>
          </Card>
        )}

        {/* Error Message */}
        {scan.status === "failed" && scan.error_message && (
          <Card>
            <CardBody>
              <div className="flex items-start gap-3">
                <svg
                  className="h-6 w-6 text-brand-primary flex-shrink-0 mt-0.5"
                  fill="none"
                  stroke="currentColor"
                  viewBox="0 0 24 24"
                >
                  <path
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    strokeWidth={2}
                    d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"
                  />
                </svg>
                <div>
                  <h3 className="font-semibold text-text-0 mb-1">
                    Scan Failed
                  </h3>
                  <p className="text-sm text-text-2">{scan.error_message}</p>
                </div>
              </div>
            </CardBody>
          </Card>
        )}

        {/* Assessment Summary */}
        {assessmentSummary && (
          <Card>
            <CardHeader>
              <h2 className="text-lg font-semibold text-text-0">
                Assessment Overview
              </h2>
            </CardHeader>
            <CardBody className="space-y-6">
              <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
                {[
                  ["Findings detected", assessmentSummary.finding_count],
                  ["Risks assessed", assessmentSummary.risk_count],
                  ["Files discovered", assessmentSummary.files_discovered],
                  ["Files analyzed", assessmentSummary.files_analyzed],
                ].map(([label, value]) => (
                  <div
                    key={String(label)}
                    className="rounded-lg border border-dark-tertiary bg-dark-primary p-4"
                  >
                    <p className="text-sm text-text-3">{label}</p>
                    <p className="mt-2 text-2xl font-semibold text-text-0">
                      {value ?? 0}
                    </p>
                  </div>
                ))}
              </div>

              {assessmentSummary.risk_levels &&
                Object.keys(assessmentSummary.risk_levels).length > 0 && (
                  <section aria-labelledby="scan-risk-breakdown">
                    <h3
                      id="scan-risk-breakdown"
                      className="mb-2 text-sm font-medium text-text-1"
                    >
                      Risk levels
                    </h3>
                    <div className="flex flex-wrap gap-2">
                      {Object.entries(assessmentSummary.risk_levels)
                        .sort(([levelA], [levelB]) =>
                          levelA.localeCompare(levelB),
                        )
                        .map(([level, count]) => (
                          <Badge key={level} variant={riskBadgeVariant(level)}>
                            {formatSummaryLabel(level)}: {count}
                          </Badge>
                        ))}
                    </div>
                  </section>
                )}

              <section
                aria-labelledby="scan-coverage-heading"
                className="space-y-4"
              >
                <h3
                  id="scan-coverage-heading"
                  className="text-sm font-medium text-text-1"
                >
                  Scan coverage
                </h3>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
                  <CoverageMetric
                    label="Overall file coverage"
                    value={assessmentSummary.file_coverage_percent}
                  />
                  <CoverageMetric
                    label="In-scope file coverage"
                    value={assessmentSummary.in_scope_coverage_percent}
                  />
                </div>
                <dl className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-5 gap-3">
                  {[
                    ["Eligible", assessmentSummary.files_eligible],
                    ["In scope", assessmentSummary.files_in_scope],
                    [
                      "In-scope analyzed",
                      assessmentSummary.files_in_scope_analyzed,
                    ],
                    ["Partial", assessmentSummary.files_partial],
                    ["Failed", assessmentSummary.files_failed],
                    ["Unsupported", assessmentSummary.files_unsupported],
                    ["Skipped", assessmentSummary.files_skipped],
                    ["Excluded", assessmentSummary.files_excluded],
                  ].map(([label, value]) => (
                    <div
                      key={String(label)}
                      className="rounded border border-dark-tertiary p-3"
                    >
                      <dt className="text-xs text-text-3">{label}</dt>
                      <dd className="mt-1 font-semibold text-text-0">
                        {value ?? 0}
                      </dd>
                    </div>
                  ))}
                </dl>
              </section>

              {summaryBreakdowns
                .filter(
                  ({ values }) => values && Object.keys(values).length > 0,
                )
                .map(({ title, values, formatLabel }) => (
                  <section key={title} className="space-y-3">
                    <h3 className="text-sm font-medium text-text-1">{title}</h3>
                    <SummaryCountGrid
                      values={values}
                      formatLabel={formatLabel}
                    />
                  </section>
                ))}
            </CardBody>
          </Card>
        )}
      </div>
    </div>
  );
}
