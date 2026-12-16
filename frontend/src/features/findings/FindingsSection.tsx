import { useCallback, useEffect, useRef, useState } from 'react'
import { api } from '@/lib/api-client'
import { getErrorMessage } from '@/lib/api-errors'
import type { FindingFilterOptions, FindingsOut } from '@/types/api'
import { Button } from '@/components/ui/Button'
import { Card, CardBody, CardHeader } from '@/components/ui/Card'
import { Loading } from '@/components/ui/Loading'
import { ErrorMessage } from '@/components/ui/ErrorMessage'
import { EmptyState } from '@/components/ui/EmptyState'
import { Badge } from '@/components/ui/Badge'
import { RiskDetailsVisual } from './RiskDetailsVisual'

interface FindingsFilters {
  algorithm?: string
  role?: string
  status?: string
  risk_level?: string
}

interface EvidenceItem {
  file_path?: string
  line_start?: number
  excerpt?: string
  metadata?: {
    source_context?: string
    relationship?: string
  }
}

interface FindingsSectionProps {
  assessmentId: string
  showHeading?: boolean
  fullScreenStates?: boolean
  onCountChange?: (count: number) => void
}

const ITEMS_PER_PAGE = 20

// ─── Grouping ────────────────────────────────────────────────────────────────

type FindingItem = FindingsOut['items'][number]

/** Key that identifies visually identical findings safe to group. */
function findingGroupKey(f: FindingItem): string {
  return [
    f.algorithm ?? '',
    f.role ?? '',
    f.status ?? '',
    f.confidence ?? '',
    f.risk?.risk_level ?? f.risk?.level ?? '',
    f.risk?.risk_kind ?? '',
    // findings with a real risk score are unique enough to show individually
    typeof f.risk?.risk_score === 'number' ? String(f.risk.risk_score) : '',
  ].join('|')
}

interface FindingGroup {
  key: string
  representative: FindingItem
  items: FindingItem[]
}

function groupFindings(items: FindingItem[]): FindingGroup[] {
  const map = new Map<string, FindingGroup>()
  for (const item of items) {
    const key = findingGroupKey(item)
    const existing = map.get(key)
    if (existing) {
      existing.items.push(item)
    } else {
      map.set(key, { key, representative: item, items: [item] })
    }
  }
  return Array.from(map.values())
}

// ─── Single finding group card ───────────────────────────────────────────────

function FindingGroupCard({ group }: { group: FindingGroup }) {
  const [evidenceOpen, setEvidenceOpen] = useState(false)
  const [riskOpen, setRiskOpen] = useState(false)

  const f = group.representative
  const count = group.items.length
  const isGrouped = count > 1

  // Collect all unique file paths across the group
  const allLocations = Array.from(new Set(
    group.items.flatMap((item) =>
      Array.isArray(item.evidence)
        ? (item.evidence as Array<string | EvidenceItem>).map((ev) =>
            typeof ev === 'string' ? ev : [ev.file_path, ev.line_start ? `:${ev.line_start}` : ''].filter(Boolean).join('')
          )
        : []
    )
  )).filter(Boolean)

  // For non-grouped findings, keep the full evidence detail view
  const singleEvidence = !isGrouped && Array.isArray(f.evidence) ? f.evidence as Array<string | EvidenceItem> : []

  return (
    <Card>
      <CardBody>
        {/* Header */}
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between mb-3">
          <div className="flex-1 min-w-0">
            <div className="flex flex-wrap items-center gap-2 mb-1">
              {isGrouped && (
                <span className="inline-flex items-center justify-center rounded bg-dark-tertiary px-2 py-0.5 text-xs font-bold tabular-nums text-text-1 flex-shrink-0">
                  ×{count}
                </span>
              )}
              {f.algorithm && <Badge variant="info">{f.algorithm}</Badge>}
              {f.role && <Badge variant="default">{f.role}</Badge>}
              {f.status && (
                <Badge variant={f.status === 'confirmed' ? 'success' : f.status === 'unable-to-analyze' ? 'info' : 'warning'}>
                  {f.status}
                </Badge>
              )}
              {f.confidence && (
                <Badge variant="default">{f.confidence} confidence</Badge>
              )}
            </div>
            {f.description && (
              <p className="text-sm text-text-1">{f.description}</p>
            )}
          </div>

          {f.risk && (f.risk.risk_level || f.risk.level || f.risk.risk_kind) && (
            <div className="flex flex-wrap items-start gap-2 sm:justify-end sm:flex-shrink-0">
              {(f.risk.risk_level || f.risk.level) && (
                <Badge
                  variant={
                    ['critical', 'very-high', 'high'].includes(String(f.risk.risk_level || f.risk.level).toLowerCase())
                      ? 'error'
                      : ['moderate', 'medium'].includes(String(f.risk.risk_level || f.risk.level).toLowerCase())
                      ? 'warning'
                      : 'success'
                  }
                >
                  Risk: {String(f.risk.risk_level || f.risk.level)}
                  {typeof f.risk.risk_score === 'number' ? ` (${f.risk.risk_score.toFixed(1)})` : ''}
                </Badge>
              )}
              {Array.isArray(f.risk.escalations) && f.risk.escalations.length > 0 && (
                <Badge variant="error">Mosca Escalated</Badge>
              )}
            </div>
          )}
        </div>

        {/* Escalation banner */}
        {Array.isArray(f.risk?.escalations) && f.risk.escalations.length > 0 && (
          <div className="mb-3 rounded border border-red-800 bg-red-950/30 px-3 py-2 text-xs text-red-200">
            {f.risk.escalations.map((escalation: string, i: number) => (
              <p key={i}>{escalation}</p>
            ))}
          </div>
        )}

        {f.location && (
          <div className="text-xs font-mono text-text-1 bg-dark-primary p-2 rounded mb-2 border border-dark-tertiary break-all">
            {f.location}
          </div>
        )}

        {f.evidence_gap_reason && (
          <p className="text-sm text-text-2 mb-2">Analysis limitation: {f.evidence_gap_reason}</p>
        )}

        {/* Evidence */}
        {isGrouped ? (
          // Grouped: show flat location list, expandable
          allLocations.length > 0 && (
            <div className="mt-2">
              <button
                className="text-sm font-medium text-text-2 hover:text-text-0 transition-colors"
                onClick={() => setEvidenceOpen((v) => !v)}
              >
                {count} occurrences across {allLocations.length} location{allLocations.length !== 1 ? 's' : ''} {evidenceOpen ? '▲' : '▼'}
              </button>
              {evidenceOpen && (
                <ul className="mt-2 pl-4 border-l-2 border-dark-tertiary space-y-0.5">
                  {allLocations.map((loc) => (
                    <li key={loc} className="font-mono text-xs text-text-3 truncate max-w-prose" title={loc}>
                      {loc}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )
        ) : (
          // Single: full evidence detail
          singleEvidence.length > 0 && (
            <details className="mt-3" open={evidenceOpen} onToggle={(e) => setEvidenceOpen((e.target as HTMLDetailsElement).open)}>
              <summary className="text-sm font-medium text-text-2 cursor-pointer hover:text-text-0">
                Evidence ({singleEvidence.length})
              </summary>
              <div className="mt-2 pl-4 border-l-2 border-dark-tertiary space-y-1">
                {singleEvidence.map((ev, i) => (
                  <div key={i} className="text-xs text-text-3">
                    {typeof ev === 'string' ? ev : (
                      <>
                        <div className="font-mono break-all">
                          {ev.file_path || 'Unknown file'}
                          {ev.line_start ? `:${ev.line_start}` : ''}
                          {ev.metadata?.source_context ? ` · ${ev.metadata.source_context}` : ''}
                        </div>
                        {ev.excerpt && <div className="mt-1 break-all">{ev.excerpt}</div>}
                        {ev.metadata?.relationship && <div className="mt-1">{ev.metadata.relationship}</div>}
                      </>
                    )}
                  </div>
                ))}
              </div>
            </details>
          )
        )}

        {/* Risk details */}
        {f.risk && (
          <details className="mt-3" open={riskOpen} onToggle={(e) => setRiskOpen((e.target as HTMLDetailsElement).open)}>
            <summary className="text-sm font-medium text-text-2 cursor-pointer hover:text-text-0">
              Risk Details
            </summary>
            <RiskDetailsVisual risk={f.risk} />
          </details>
        )}
      </CardBody>
    </Card>
  )
}

// ─── Main section ─────────────────────────────────────────────────────────────

export function FindingsSection({
  assessmentId,
  showHeading = false,
  fullScreenStates = false,
  onCountChange,
}: FindingsSectionProps) {
  const [findings, setFindings] = useState<FindingsOut | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [currentPage, setCurrentPage] = useState(1)
  const [filters, setFilters] = useState<FindingsFilters>({})
  const [showFilters, setShowFilters] = useState(false)
  const [filterOptions, setFilterOptions] = useState<FindingFilterOptions>({
    algorithms: [],
    roles: [],
    statuses: [],
    risk_levels: [],
  })
  const [filterOptionsError, setFilterOptionsError] = useState<string | null>(null)

  const onCountChangeRef = useRef(onCountChange)
  onCountChangeRef.current = onCountChange

  useEffect(() => {
    setCurrentPage(1)
    setFilters({})
    setFindings(null)
  }, [assessmentId])

  const loadFindings = useCallback(async () => {
    try {
      setLoading(true)
      setError(null)
      const offset = (currentPage - 1) * ITEMS_PER_PAGE
      const data = await api.getFindings(assessmentId, {
        ...filters,
        limit: ITEMS_PER_PAGE,
        offset,
      })
      setFindings(data)
      onCountChangeRef.current?.(data.count)
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }, [assessmentId, currentPage, filters])

  useEffect(() => {
    loadFindings()
  }, [loadFindings])

  useEffect(() => {
    setFilterOptionsError(null)
    api.getFindingFilterOptions(assessmentId)
      .then(setFilterOptions)
      .catch((err) => setFilterOptionsError(getErrorMessage(err)))
  }, [assessmentId])

  function handleFilterChange(key: keyof FindingsFilters, value: string) {
    setFilters((prev) => ({ ...prev, [key]: value || undefined }))
    setCurrentPage(1)
  }

  function clearFilters() {
    setFilters({})
    setCurrentPage(1)
  }

  if (loading && !findings) {
    if (fullScreenStates) return <Loading fullScreen text="Loading findings..." />
    return (
      <Card>
        {showHeading && <CardHeader><h2 className="text-lg font-semibold text-text-0">Findings</h2></CardHeader>}
        <CardBody><div className="py-8 flex justify-center"><Loading text="Loading findings..." /></div></CardBody>
      </Card>
    )
  }

  if (error && !findings) {
    if (fullScreenStates) {
      return <ErrorMessage title="Failed to Load Findings" message={error} onRetry={loadFindings} fullScreen />
    }
    return (
      <Card>
        {showHeading && <CardHeader><h2 className="text-lg font-semibold text-text-0">Findings</h2></CardHeader>}
        <CardBody>
          <div className="text-center py-6">
            <h3 className="text-lg font-semibold text-text-0 mb-2">Failed to Load Findings</h3>
            <p className="text-text-2 mb-4">{error}</p>
            <Button onClick={loadFindings} variant="primary">Try Again</Button>
          </div>
        </CardBody>
      </Card>
    )
  }

  if (!findings) return null

  const totalPages = Math.ceil(findings.count / ITEMS_PER_PAGE)
  const hasFilters = Object.values(filters).some((v) => v !== undefined)
  const groups = groupFindings(findings.items)
  const groupedAway = findings.items.length - groups.length

  return (
    <div className="space-y-6">
      {showHeading && (
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="text-xl font-semibold text-text-0">Findings</h2>
          <span className="text-sm text-text-2">
            {findings.count} finding{findings.count !== 1 ? 's' : ''} in this assessment
          </span>
        </div>
      )}

      {/* Filters */}
      <Card>
        <CardHeader>
          <div className="flex items-start justify-between">
            <h3 className="text-lg font-semibold text-text-0">Filters</h3>
            <div className="flex flex-wrap justify-end gap-2">
              {hasFilters && (
                <Button variant="ghost" size="sm" onClick={clearFilters}>Clear All</Button>
              )}
              <Button variant="outline" size="sm" onClick={() => setShowFilters(!showFilters)}>
                {showFilters ? 'Hide' : 'Show'} Filters
              </Button>
            </div>
          </div>
        </CardHeader>
        {showFilters && (
          <CardBody>
            {filterOptionsError && (
              <p className="mb-4 text-sm text-brand-primary" role="alert">
                Could not load filter choices: {filterOptionsError}
              </p>
            )}
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
              {(
                [
                  { key: 'algorithm', label: 'Algorithm', options: filterOptions.algorithms, placeholder: 'All algorithms' },
                  { key: 'role', label: 'Role', options: filterOptions.roles, placeholder: 'All roles' },
                  { key: 'status', label: 'Status', options: filterOptions.statuses, placeholder: 'All statuses' },
                  { key: 'risk_level', label: 'Risk Level', options: filterOptions.risk_levels, placeholder: 'All risk levels' },
                ] as const
              ).map(({ key, label, options, placeholder }) => (
                <label key={key} className="block text-sm font-medium text-text-0">
                  {label}
                  <select
                    className="mt-1 w-full px-3 py-2 text-text-0 bg-dark-primary border border-dark-tertiary rounded-md focus:outline-none focus:ring-2 focus:ring-brand-accent"
                    value={filters[key] || ''}
                    onChange={(e) => handleFilterChange(key, e.target.value)}
                  >
                    <option value="">{placeholder}</option>
                    {options.map((opt) => <option key={opt} value={opt}>{opt}</option>)}
                  </select>
                </label>
              ))}
            </div>
          </CardBody>
        )}
      </Card>

      {/* Findings list */}
      {findings.items.length === 0 ? (
        <Card>
          <CardBody>
            <EmptyState
              title="No Findings"
              description={
                hasFilters
                  ? 'No findings match your current filters. Try adjusting or clearing them.'
                  : 'No cryptographic findings were detected in this assessment. This does not guarantee the absence of cryptography or security vulnerabilities.'
              }
              action={hasFilters ? { label: 'Clear Filters', onClick: clearFilters } : undefined}
            />
          </CardBody>
        </Card>
      ) : (
        <div className="space-y-3">
          {groupedAway > 0 && (
            <p className="text-xs text-text-3 px-1">
              {groupedAway} identical finding{groupedAway !== 1 ? 's' : ''} grouped — showing {groups.length} card{groups.length !== 1 ? 's' : ''} for this page.
            </p>
          )}
          {groups.map((group) => (
            <FindingGroupCard key={group.key} group={group} />
          ))}
        </div>
      )}

      {/* Pagination */}
      {totalPages > 1 && (
        <Card>
          <CardBody>
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="text-sm text-text-2">
                Showing {findings.offset + 1}–{Math.min(findings.offset + findings.limit, findings.count)} of {findings.count}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  variant="outline" size="sm"
                  onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                  disabled={currentPage === 1 || loading}
                >
                  ← Previous
                </Button>
                <span className="flex items-center px-3 text-sm text-text-1">
                  Page {currentPage} of {totalPages}
                </span>
                <Button
                  variant="outline" size="sm"
                  onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                  disabled={currentPage === totalPages || loading}
                >
                  Next →
                </Button>
              </div>
            </div>
          </CardBody>
        </Card>
      )}
    </div>
  )
}

interface FindingsFilters {
  algorithm?: string
  role?: string
  status?: string
  risk_level?: string
}

