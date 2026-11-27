import { useCallback, useEffect, useState } from 'react'
import { useParams, useNavigate, Link } from 'react-router-dom'
import { api } from '@/lib/api-client'
import { getErrorMessage } from '@/lib/api-errors'
import { formatDateTime } from '@/lib/formatters'
import type { ComplianceOut } from '@/types/api'
import { PageHeader } from '@/components/layout/PageHeader'
import { Button } from '@/components/ui/Button'
import { Card, CardBody, CardHeader } from '@/components/ui/Card'
import { Loading } from '@/components/ui/Loading'
import { ErrorMessage } from '@/components/ui/ErrorMessage'
import { Badge } from '@/components/ui/Badge'

interface ComplianceSource {
  id?: string
  title?: string
  url?: string
  publication_status?: string
}

interface ComplianceResult {
  finding_id?: string
  algorithm?: string
  variant?: string | null
  curve?: string | null
  key_size?: string | number | null
  role?: string
  framework?: string
  system_category?: string | null
  cnsa_scope_confirmed?: boolean | null
  rule_id?: string | null
  status?: string
  deadline_year?: number | null
  deadline_effective_date?: string | null
  deprecated_effective_date?: string | null
  warning_start_date?: string | null
  security_strength_bits?: number | null
  status_note?: string | null
  reason?: string | null
  plan_completion_date?: string | null
  plan_finishes_before_deadline?: boolean | null
  plan_comparison_note?: string | null
  files?: string[]
  sources?: ComplianceSource[]
}

interface ComplianceReportData {
  results?: ComplianceResult[]
  warnings?: string[]
  ruleset_version?: string
  ruleset_updated_on?: string
}

const complianceStatuses = [
  { value: 'compliant', label: 'No transition warning', variant: 'success' as const },
  { value: 'deprecated-soon', label: 'Transition warning', variant: 'warning' as const },
  { value: 'past-deadline', label: 'Past transition deadline', variant: 'error' as const },
  { value: 'not assessed', label: 'Not assessed', variant: 'info' as const },
]

function formatRole(role?: string) {
  return role?.replace(/-/g, ' ') || 'Role not specified'
}

function formatScope(value: boolean | null | undefined) {
  if (value === true) return 'Confirmed'
  if (value === false) return 'Not applicable'
  return 'Not confirmed'
}

export function CompliancePage() {
  const { reportId } = useParams<{ reportId: string }>()
  const navigate = useNavigate()
  const [report, setReport] = useState<ComplianceOut | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const loadReport = useCallback(async () => {
    if (!reportId) {
      setError('No report ID provided')
      setLoading(false)
      return
    }

    try {
      setLoading(true)
      setError(null)
      const data = await api.getCompliance(reportId)
      setReport(data)
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }, [reportId])

  useEffect(() => {
    void loadReport()
  }, [loadReport])

  if (loading) {
    return <Loading fullScreen text="Loading compliance report..." />
  }

  if (error || !report) {
    return (
      <ErrorMessage
        title="Failed to Load Report"
        message={error || 'Report not found'}
        onRetry={loadReport}
        fullScreen
      />
    )
  }

  const reportData = report.report as ComplianceReportData
  const results = Array.isArray(reportData.results) ? reportData.results : []
  const resultsByFramework = Array.from(new Set(results.map((result) => result.framework || 'Other')))
  const statusCounts = report.summary.by_status as Record<string, number> | undefined

  return (
    <div>
      <PageHeader
        title="Compliance Report"
        description="Post-quantum cryptography transition assessment"
        backAction={
          <Button variant="ghost" onClick={() => navigate(-1)}>
            ← Back
          </Button>
        }
        action={
          <Button
            variant="outline"
            onClick={() => {
              const blob = new Blob([JSON.stringify(report.report, null, 2)], {
                type: 'application/json',
              })
              const url = URL.createObjectURL(blob)
              const a = document.createElement('a')
              a.href = url
              a.download = `compliance-${report.report_id}.json`
              a.click()
              URL.revokeObjectURL(url)
            }}
          >
            Download JSON
          </Button>
        }
      />

      <div className="space-y-6 max-w-6xl">
        <Card>
          <CardHeader>
            <h2 className="text-lg font-semibold text-text-0">Report Details</h2>
          </CardHeader>
          <CardBody>
            <dl className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <dt className="text-sm text-text-3 mb-1">Migration Plan</dt>
                <dd className="text-sm text-text-0">
                  {report.migration_plan_id ? (
                    <Link to={`/plans/${report.migration_plan_id}`} className="text-brand-accent hover:underline">
                      View migration plan →
                    </Link>
                  ) : 'No plan linked'}
                </dd>
              </div>
              <div>
                <dt className="text-sm text-text-3 mb-1">Generated</dt>
                <dd className="text-sm text-text-0">{formatDateTime(report.generated_at)}</dd>
              </div>
              {report.as_of && (
                <div>
                  <dt className="text-sm text-text-3 mb-1">As-of Date</dt>
                  <dd className="text-sm text-text-0">{report.as_of}</dd>
                </div>
              )}
            </dl>
          </CardBody>
        </Card>

        <section aria-labelledby="compliance-summary-heading">
          <div className="mb-3">
            <h2 id="compliance-summary-heading" className="text-lg font-semibold text-text-0">
              Assessment Overview
            </h2>
            <p className="mt-1 text-sm text-text-3">
              Findings are assessed against each framework separately. “No transition warning” does not certify overall compliance.
            </p>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
            {complianceStatuses.map((status) => (
              <Card key={status.value}>
                <CardBody>
                  <p className="text-sm text-text-3">{status.label}</p>
                  <p className="mt-2 text-2xl font-semibold text-text-0">
                    {statusCounts?.[status.value] ?? 0}
                  </p>
                  <Badge variant={status.variant} className="mt-2">{status.value}</Badge>
                </CardBody>
              </Card>
            ))}
          </div>
          <p className="mt-3 text-sm text-text-3">
            {report.summary.result_count ?? results.length} total framework assessments across {new Set(results.map((result) => result.finding_id)).size} findings
            {reportData.ruleset_version ? ` · Ruleset ${reportData.ruleset_version}` : ''}
            {reportData.ruleset_updated_on ? ` · Updated ${reportData.ruleset_updated_on}` : ''}
          </p>
        </section>

        <section className="space-y-4" aria-labelledby="compliance-results-heading">
          <div>
            <h2 id="compliance-results-heading" className="text-lg font-semibold text-text-0">
              Framework Results
            </h2>
            <p className="mt-1 text-sm text-text-3">
              Review the matched rule, transition dates, migration estimate, and evidence for each finding.
            </p>
          </div>
          {results.length === 0 ? (
            <Card>
              <CardBody>
                <p className="text-sm text-text-2">No findings were available for compliance assessment.</p>
              </CardBody>
            </Card>
          ) : resultsByFramework.map((framework) => {
            const frameworkResults = results.filter((result) => (result.framework || 'Other') === framework)
            return (
              <Card key={framework}>
                <CardHeader>
                  <div className="flex items-center justify-between gap-3">
                    <h3 className="font-semibold text-text-0">{framework}</h3>
                    <span className="text-sm text-text-3">{frameworkResults.length} results</span>
                  </div>
                </CardHeader>
                <CardBody className="space-y-4">
                  {frameworkResults.map((result, index) => {
                    const status = result.status || 'unknown'
                    const statusPresentation = complianceStatuses.find((item) => item.value === status)
                    const algorithmDetails = [
                      result.variant,
                      result.curve,
                      result.key_size != null ? `Key size ${result.key_size}` : null,
                    ].filter(Boolean)

                    return (
                      <article
                        key={`${result.finding_id || 'finding'}-${framework}-${index}`}
                        className="rounded-lg border border-dark-tertiary bg-dark-primary p-4"
                      >
                        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                          <div>
                            <p className="text-xs text-text-3">Cryptographic finding</p>
                            <h4 className="mt-1 font-semibold text-text-0">
                              {result.algorithm || 'Unknown algorithm'}
                            </h4>
                            <p className="mt-1 text-sm capitalize text-text-2">
                              {formatRole(result.role)}
                              {algorithmDetails.length > 0 ? ` · ${algorithmDetails.join(' · ')}` : ''}
                            </p>
                          </div>
                          <Badge variant={statusPresentation?.variant ?? 'default'}>
                            {statusPresentation?.label ?? status}
                          </Badge>
                        </div>

                        <dl className="mt-4 grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3 text-sm">
                          {result.rule_id && (
                            <div>
                              <dt className="text-text-3">Matched rule</dt>
                              <dd className="mt-1 font-mono text-text-1">{result.rule_id}</dd>
                            </div>
                          )}
                          {result.security_strength_bits != null && (
                            <div>
                              <dt className="text-text-3">Estimated security strength</dt>
                              <dd className="mt-1 text-text-1">{result.security_strength_bits} bits</dd>
                            </div>
                          )}
                          {result.deadline_effective_date && (
                            <div>
                              <dt className="text-text-3">Transition deadline</dt>
                              <dd className="mt-1 text-text-1">
                                {result.deadline_effective_date}
                                {result.deadline_year ? ` (year ${result.deadline_year})` : ''}
                              </dd>
                            </div>
                          )}
                          {result.warning_start_date && (
                            <div>
                              <dt className="text-text-3">Warning starts</dt>
                              <dd className="mt-1 text-text-1">{result.warning_start_date}</dd>
                            </div>
                          )}
                          {result.deprecated_effective_date && (
                            <div>
                              <dt className="text-text-3">Deprecation date</dt>
                              <dd className="mt-1 text-text-1">{result.deprecated_effective_date}</dd>
                            </div>
                          )}
                          {result.system_category && (
                            <div>
                              <dt className="text-text-3">System category</dt>
                              <dd className="mt-1 text-text-1">{result.system_category}</dd>
                            </div>
                          )}
                          {framework.includes('CNSA') && (
                            <div>
                              <dt className="text-text-3">CNSA/NSS scope</dt>
                              <dd className="mt-1 text-text-1">{formatScope(result.cnsa_scope_confirmed)}</dd>
                            </div>
                          )}
                        </dl>

                        {(result.status_note || result.reason) && (
                          <p className="mt-4 text-sm text-text-2">
                            {result.reason || result.status_note}
                          </p>
                        )}

                        {result.plan_completion_date && (
                          <div className="mt-4 rounded border border-dark-tertiary p-3">
                            <p className="text-sm font-medium text-text-1">
                              Estimated migration completion: {result.plan_completion_date}
                              {result.plan_finishes_before_deadline === true && ' · Before deadline'}
                              {result.plan_finishes_before_deadline === false && ' · After deadline'}
                            </p>
                            {result.plan_comparison_note && (
                              <p className="mt-1 text-xs text-text-3">{result.plan_comparison_note}</p>
                            )}
                          </div>
                        )}

                        {result.files && result.files.length > 0 && (
                          <div className="mt-4">
                            <p className="text-xs font-medium text-text-3">Evidence locations</p>
                            <ul className="mt-1 space-y-1">
                              {result.files.map((file) => (
                                <li key={file} className="break-all font-mono text-xs text-text-2">{file}</li>
                              ))}
                            </ul>
                          </div>
                        )}

                        {result.sources && result.sources.length > 0 && (
                          <div className="mt-4">
                            <p className="text-xs font-medium text-text-3">Sources</p>
                            <ul className="mt-1 space-y-1">
                              {result.sources.map((source) => (
                                <li key={source.id || source.url} className="text-sm">
                                  {source.url ? (
                                    <a
                                      href={source.url}
                                      target="_blank"
                                      rel="noreferrer"
                                      className="text-brand-accent hover:underline"
                                    >
                                      {source.title || source.id || source.url}
                                    </a>
                                  ) : (
                                    <span className="text-text-1">{source.title || source.id || 'Reference'}</span>
                                  )}
                                  {source.publication_status && (
                                    <span className="ml-2 text-xs text-text-3">
                                      {source.publication_status}
                                    </span>
                                  )}
                                </li>
                              ))}
                            </ul>
                          </div>
                        )}
                      </article>
                    )
                  })}
                </CardBody>
              </Card>
            )
          })}
        </section>

        {reportData.warnings && reportData.warnings.length > 0 && (
          <Card>
            <CardHeader>
              <h2 className="text-lg font-semibold text-text-0">Important Notes</h2>
            </CardHeader>
            <CardBody>
              <ul className="list-disc space-y-2 pl-5 text-sm text-text-2">
                {reportData.warnings.map((warning) => <li key={warning}>{warning}</li>)}
              </ul>
            </CardBody>
          </Card>
        )}

      </div>
    </div>
  )
}
