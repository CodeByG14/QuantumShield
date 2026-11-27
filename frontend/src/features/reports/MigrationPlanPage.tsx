import { useCallback, useEffect, useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { api } from '@/lib/api-client'
import { getErrorMessage } from '@/lib/api-errors'
import { formatDateTime } from '@/lib/formatters'
import type { PlanOut } from '@/types/api'
import { PageHeader } from '@/components/layout/PageHeader'
import { Button } from '@/components/ui/Button'
import { Card, CardBody, CardHeader } from '@/components/ui/Card'
import { Loading } from '@/components/ui/Loading'
import { ErrorMessage } from '@/components/ui/ErrorMessage'
import { Badge } from '@/components/ui/Badge'

interface MigrationWaveView {
  wave: string
  task_count: number
  start_date: string
  end_date: string
  effort_person_days?: { minimum?: number; maximum?: number }
  informational_no_action_count?: number
}

interface MigrationTaskView {
  task_id?: string
  wave?: string
  action_type?: string
  category?: string
  confidence?: string
  start_date?: string
  end_date?: string
  source?: {
    algorithm?: string
    role?: string
    context?: string
    locations?: string[]
  }
  recommendation?: { rationale?: string }
  effort_person_days?: { minimum?: number; maximum?: number }
  mosca_check?: { status?: string; margin_years?: number | null }
}

interface EffortEstimateView {
  minimum?: number
  maximum?: number
  no_action_excluded?: number
}

interface MigrationPlanSummaryView {
  total_tasks?: number
  by_priority?: Record<string, number>
  by_action?: Record<string, number>
  by_effort?: Record<string, number>
  by_confidence?: Record<string, number>
  by_category?: Record<string, number>
  estimated_person_days?: EffortEstimateView
}

interface BreakdownItem {
  label: string
  count: number
}

function getBreakdownItems(values?: Record<string, number>): BreakdownItem[] {
  if (!values) return []

  return Object.entries(values)
    .filter((entry): entry is [string, number] => typeof entry[1] === 'number')
    .sort(([labelA], [labelB]) => labelA.localeCompare(labelB))
    .map(([label, count]) => ({ label, count }))
}

function formatLabel(value: string) {
  return value
    .replace(/[-_]/g, ' ')
    .replace(/\b\w/g, (letter) => letter.toUpperCase())
}

function SummaryBreakdown({ title, items }: { title: string; items: BreakdownItem[] }) {
  if (items.length === 0) return null

  const maximum = Math.max(...items.map((item) => item.count), 1)

  return (
    <div className="rounded-lg border border-dark-tertiary bg-dark-primary p-4">
      <h3 className="font-medium text-text-0">{title}</h3>
      <ul className="mt-3 space-y-3">
        {items.map((item) => (
          <li key={item.label}>
            <div className="flex items-center justify-between gap-3 text-sm">
              <span className="text-text-2">{formatLabel(item.label)}</span>
              <span className="font-medium text-text-0">{item.count}</span>
            </div>
            <div className="mt-1 h-1.5 rounded-full bg-dark-tertiary">
              <div
                className="h-full rounded-full bg-dark-accent"
                style={{ width: `${(item.count / maximum) * 100}%` }}
              />
            </div>
          </li>
        ))}
      </ul>
    </div>
  )
}

export function MigrationPlanPage() {
  const { planId } = useParams<{ planId: string }>()
  const navigate = useNavigate()
  const [plan, setPlan] = useState<PlanOut | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const loadPlan = useCallback(async () => {
    if (!planId) {
      setError('No plan ID provided')
      setLoading(false)
      return
    }

    try {
      setLoading(true)
      setError(null)
      const data = await api.getPlan(planId)
      setPlan(data)
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }, [planId])

  useEffect(() => {
    void loadPlan()
  }, [loadPlan])

  if (loading) {
    return <Loading fullScreen text="Loading migration plan..." />
  }

  if (error || !plan) {
    return (
      <ErrorMessage
        title="Failed to Load Plan"
        message={error || 'Plan not found'}
        onRetry={loadPlan}
        fullScreen
      />
    )
  }

  const tasks = (plan.plan.tasks || []) as MigrationTaskView[]
  const waves = (Array.isArray(plan.plan.waves) ? plan.plan.waves : []) as MigrationWaveView[]
  const summary = plan.summary as MigrationPlanSummaryView
  const effort = summary.estimated_person_days

  return (
    <div>
      <PageHeader
        title="Migration Plan"
        description="Recommended steps, effort, and schedule for the migration"
        backAction={
          <Button variant="ghost" onClick={() => navigate(-1)}>
            ← Back
          </Button>
        }
        action={
          <Button
            variant="outline"
            onClick={() => {
              const blob = new Blob([JSON.stringify(plan.plan, null, 2)], {
                type: 'application/json',
              })
              const url = URL.createObjectURL(blob)
              const a = document.createElement('a')
              a.href = url
              a.download = `plan-${plan.migration_plan_id}.json`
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
            <h2 className="text-lg font-semibold text-text-0">Plan Details</h2>
          </CardHeader>
          <CardBody>
            <dl className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <dt className="text-sm text-text-3 mb-1">Generated</dt>
                <dd className="text-sm text-text-0">{formatDateTime(plan.generated_at)}</dd>
              </div>
            </dl>
          </CardBody>
        </Card>

        {plan.summary && Object.keys(plan.summary).length > 0 && (
          <section className="space-y-4" aria-labelledby="plan-summary-heading">
            <div>
              <h2 id="plan-summary-heading" className="text-lg font-semibold text-text-0">Plan Summary</h2>
              <p className="mt-1 text-sm text-text-3">
                Workload, priority, effort, and confidence estimates for the recommended migration tasks.
              </p>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <Card>
                <CardBody>
                  <p className="text-sm text-text-3">Total tasks</p>
                  <p className="mt-2 text-2xl font-semibold text-text-0">
                    {summary.total_tasks ?? tasks.length}
                  </p>
                </CardBody>
              </Card>
              <Card>
                <CardBody>
                  <p className="text-sm text-text-3">Estimated effort</p>
                  <p className="mt-2 text-2xl font-semibold text-text-0">
                    {effort?.minimum ?? 0}–{effort?.maximum ?? 0}
                  </p>
                  <p className="mt-1 text-xs text-text-3">person-days</p>
                </CardBody>
              </Card>
              <Card>
                <CardBody>
                  <p className="text-sm text-text-3">No-action records</p>
                  <p className="mt-2 text-2xl font-semibold text-text-0">
                    {effort?.no_action_excluded ?? 0}
                  </p>
                  <p className="mt-1 text-xs text-text-3">Excluded from effort estimates</p>
                </CardBody>
              </Card>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
              <SummaryBreakdown title="Priority" items={getBreakdownItems(summary.by_priority)} />
              <SummaryBreakdown title="Recommended action" items={getBreakdownItems(summary.by_action)} />
              <SummaryBreakdown title="Effort band" items={getBreakdownItems(summary.by_effort)} />
              <SummaryBreakdown title="Confidence" items={getBreakdownItems(summary.by_confidence)} />
              <SummaryBreakdown title="Task category" items={getBreakdownItems(summary.by_category)} />
            </div>
          </section>
        )}

        {waves.length > 0 && (
          <Card>
            <CardHeader>
              <h2 className="text-lg font-semibold text-text-0">Migration Waves</h2>
            </CardHeader>
            <CardBody>
              <div className="grid gap-3 md:grid-cols-2">
                {waves.map((wave) => (
                  <div key={wave.wave} className="rounded border border-dark-tertiary bg-dark-primary p-4">
                    <div className="flex items-center justify-between">
                      <h3 className="font-semibold text-text-0">{wave.wave}</h3>
                      <span className="text-xs text-text-3">{wave.task_count} tasks</span>
                    </div>
                    <p className="mt-2 text-sm text-text-2">
                      {wave.start_date} – {wave.end_date}
                    </p>
                    <p className="text-sm text-text-2">
                      {wave.effort_person_days?.minimum ?? 0}–{wave.effort_person_days?.maximum ?? 0} person-days
                    </p>
                    {(wave.informational_no_action_count ?? 0) > 0 && (
                      <p className="mt-1 text-xs text-text-3">
                        {wave.informational_no_action_count} informational no-action records (zero estimated effort)
                      </p>
                    )}
                  </div>
                ))}
              </div>
            </CardBody>
          </Card>
        )}

        {tasks.length > 0 && (
          <Card>
            <CardHeader>
              <h2 className="text-lg font-semibold text-text-0">
                Migration Tasks ({tasks.length})
              </h2>
            </CardHeader>
            <CardBody className="p-0">
              <div className="divide-y divide-dark-tertiary">
                {tasks.map((task, index) => {
                  const sourceLocations = task.source?.locations ?? []
                  return (
                    <div key={index} className="p-6">
                      <div className="flex items-start justify-between mb-3">
                        <div>
                          <h3 className="font-semibold text-text-0">
                            {task.task_id || `Task ${index + 1}`}
                          </h3>
                          <p className="mt-1 text-xs text-text-3">
                            {task.source?.algorithm || 'Unknown algorithm'} · {task.source?.role || 'undetermined'} · {task.source?.context || 'unknown context'}
                          </p>
                        </div>
                        <div className="flex flex-wrap justify-end gap-2">
                          {task.wave && <Badge variant="info">{task.wave}</Badge>}
                          {task.action_type && (
                            <Badge variant={task.action_type === 'no-action-needed' ? 'default' : 'warning'}>
                              {task.action_type}
                            </Badge>
                          )}
                          {task.category && <Badge>{task.category}</Badge>}
                        </div>
                      </div>
                      <p className="text-sm text-text-2 mb-2">
                        {task.recommendation?.rationale || 'Review the evidence and recommendation details.'}
                      </p>
                      <div className="flex flex-wrap gap-x-5 gap-y-1 text-xs text-text-3">
                        <span>
                          Effort: {task.effort_person_days?.minimum ?? 0}–{task.effort_person_days?.maximum ?? 0} person-days
                        </span>
                        <span>
                          Schedule: {task.start_date || 'unscheduled'} – {task.end_date || 'unscheduled'}
                        </span>
                        <span>Confidence: {task.confidence || 'unknown'}</span>
                      </div>
                      {sourceLocations.length > 0 && (
                        <p className="mt-2 text-xs font-mono text-text-3">
                          Evidence locations: {sourceLocations.join(', ')}
                        </p>
                      )}
                      {task.mosca_check?.status && (
                        <p className="mt-2 text-xs text-text-3">
                          Mosca check: {task.mosca_check.status}
                          {task.mosca_check.margin_years != null ? ` (${task.mosca_check.margin_years} years)` : ''}
                        </p>
                      )}
                    </div>
                  )
                })}
              </div>
            </CardBody>
          </Card>
        )}

      </div>
    </div>
  )
}
