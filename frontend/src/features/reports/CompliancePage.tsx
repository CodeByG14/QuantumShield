import { useCallback, useEffect, useRef, useState } from 'react'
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
  headline?: string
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
  { value: 'not applicable', label: 'Not applicable', variant: 'default' as const },
]

function formatRole(role?: string) {
  return role?.replace(/-/g, ' ') || 'Role not specified'
}

function formatScope(value: boolean | null | undefined) {
  if (value === true) return 'Confirmed'
  if (value === false) return 'Not applicable'
  return 'Not confirmed'
}

const COLLAPSED_ID_LIMIT = 5

function FindingIdList({ ids }: { ids: string[] }) {
  const [expanded, setExpanded] = useState(false)
  const listRef = useRef<HTMLDivElement>(null)
  const shown = expanded ? ids : ids.slice(0, COLLAPSED_ID_LIMIT)
  const hidden = ids.length - COLLAPSED_ID_LIMIT

  return (
    <div className="mt-2" ref={listRef}>
      <p className="text-xs text-text-3">
        Same result for <span className="font-semibold text-text-1">{ids.length}</span> finding{ids.length !== 1 ? 's' : ''}
      </p>
      <div className="mt-1 flex flex-wrap gap-1">
        {shown.map((id) => (
          <span
            key={id}
            className="inline-block rounded bg-dark-tertiary px-1.5 py-0.5 font-mono text-xs text-text-2 break-all"
          >
            {id}
          </span>
        ))}
        {!expanded && hidden > 0 && (
          <button
            onClick={() => setExpanded(true)}
            className="inline-flex items-center rounded bg-dark-tertiary px-1.5 py-0.5 text-xs text-text-3 hover:text-text-1 transition-colors"
          >
            +{hidden} more
          </button>
        )}
        {expanded && ids.length > COLLAPSED_ID_LIMIT && (
          <button
            onClick={() => {
              setExpanded(false)
              listRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
            }}
            className="inline-flex items-center rounded bg-dark-tertiary px-1.5 py-0.5 text-xs text-text-3 hover:text-text-1 transition-colors"
          >
            Show less
          </button>
        )}
      </div>
    </div>
  )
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
  const groupedResults = new Map<string, ComplianceResult[]>()
  for (const result of results) {
    const key = JSON.stringify([
      result.algorithm?.toLocaleLowerCase() || 'unknown',
      result.role?.toLocaleLowerCase() || 'unknown',
      result.variant?.toLocaleLowerCase() || null,
      result.curve?.toLocaleLowerCase() || null,
      result.key_size == null ? null : String(result.key_size),
    ])
    groupedResults.set(key, [...(groupedResults.get(key) || []), result])
  }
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
          {reportData.headline && (
            <p className="mb-3 rounded-lg border border-dark-tertiary bg-dark-primary p-4 text-text-0">
              {reportData.headline}
            </p>
          )}
          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 gap-3">
            {complianceStatuses.map((status) => (
              <Card key={status.value}>
                <CardBody className="flex flex-col">
                  <p className="text-xs text-text-3 uppercase tracking-wide min-h-[2.5rem] leading-tight">
                    {status.label}
                  </p>
                  <p className="mt-2 text-3xl font-bold tabular-nums text-text-0">
                    {statusCounts?.[status.value] ?? 0}
                  </p>
                  <Badge variant={status.variant} className="mt-2 self-start">{status.value}</Badge>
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
              Results by Algorithm
            </h2>
            <p className="mt-1 text-sm text-text-3">
              Matching findings are grouped by algorithm and parameters; evidence locations and framework-specific results remain available.
            </p>
          </div>
          {results.length === 0 ? (
            <Card>
              <CardBody>
                <p className="text-sm text-text-2">No findings were available for compliance assessment.</p>
              </CardBody>
            </Card>
          ) : Array.from(groupedResults.entries()).map(([groupKey, findingResults]) => {
            const primary = findingResults[0]
            const findingIds = Array.from(new Set(
              findingResults.map((result) => result.finding_id).filter((id): id is string => Boolean(id)),
            ))
            const algorithmDetails = [
              primary.variant,
              primary.curve,
              primary.key_size != null ? `Key size ${primary.key_size}` : null,
            ].filter(Boolean)
            const files = Array.from(new Set(findingResults.flatMap((result) => result.files || [])))
            const sources = Array.from(new Map(
              findingResults
                .flatMap((result) => result.sources || [])
                .map((source) => [source.id || source.url || source.title || 'source', source]),
            ).values())
            const frameworkGroups = new Map<string, ComplianceResult[]>()
            for (const result of findingResults) {
              const resultKey = JSON.stringify([
                result.framework,
                result.status,
                result.rule_id,
                result.deadline_year,
                result.deadline_effective_date,
                result.deprecated_effective_date,
                result.warning_start_date,
                result.security_strength_bits,
                result.plan_completion_date,
                result.plan_finishes_before_deadline,
                result.plan_comparison_note,
                result.system_category,
                result.cnsa_scope_confirmed,
                result.status_note,
                result.reason,
              ])
              frameworkGroups.set(resultKey, [...(frameworkGroups.get(resultKey) || []), result])
            }
            return (
              <Card key={groupKey}>
                <CardHeader>
                  <h3 className="mt-1 font-semibold text-text-0">{primary.algorithm || 'Unknown algorithm'}</h3>
                  <p className="mt-1 text-sm capitalize text-text-2">
                    {formatRole(primary.role)}
                    {algorithmDetails.length > 0 ? ` · ${algorithmDetails.join(' · ')}` : ''}
                    {` · ${findingIds.length} finding${findingIds.length === 1 ? '' : 's'}`}
                  </p>
                </CardHeader>
                <CardBody className="space-y-4">
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                  {Array.from(frameworkGroups.entries()).map(([resultKey, duplicateResults]) => {
                    const result = duplicateResults[0]
                    const status = result.status || 'unknown'
                    const statusPresentation = complianceStatuses.find((item) => item.value === status)
                    const framework = result.framework || 'Other'

                    return (
                      <article
                        key={resultKey}
                        className="rounded-lg border border-dark-tertiary bg-dark-primary p-4"
                      >
                        <div className="flex items-start justify-between gap-3">
                          <div className="min-w-0">
                            <h4 className="font-semibold text-text-1 break-words">{framework}</h4>
                          </div>
                          <Badge variant={statusPresentation?.variant ?? 'default'}>
                            {statusPresentation?.label ?? status}
                          </Badge>
                        </div>
                        {duplicateResults.length > 1 && (
                          <FindingIdList ids={Array.from(new Set(duplicateResults.map((item) => item.finding_id).filter((id): id is string => Boolean(id))))} />
                        )}

                        <dl className="mt-4 grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3 text-sm">
                          {result.rule_id && (
                            <div>
                              <dt className="text-text-3">Matched rule</dt>
                              <dd className="mt-1 font-mono text-text-1 break-all">{result.rule_id}</dd>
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

                      </article>
                    )
                  })}
                  </div>
                  {files.length > 0 && (
                    <div>
                      <p className="text-xs font-medium text-text-3">Evidence locations</p>
                      <ul className="mt-1 space-y-1">
                        {files.map((file) => (
                          <li key={file} className="break-all font-mono text-xs text-text-2">{file}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                  {sources.length > 0 && (
                    <div>
                      <p className="text-xs font-medium text-text-3">Sources</p>
                      <ul className="mt-1 space-y-1">
                        {sources.map((source) => (
                          <li key={source.id || source.url} className="text-sm break-all">
                            {source.url ? (
                              <a
                                href={source.url}
                                target="_blank"
                                rel="noreferrer"
                                className="text-brand-accent hover:underline break-all"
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
