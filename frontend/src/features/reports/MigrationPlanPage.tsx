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

// ─── Types ────────────────────────────────────────────────────────────────────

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

// ─── Grouping logic ───────────────────────────────────────────────────────────

/**
 * A "group key" for tasks that are visually identical and safe to collapse.
 * Only no-action-needed tasks are grouped; every actionable task renders individually.
 */
function noActionGroupKey(task: MigrationTaskView): string | null {
  if (task.action_type !== 'no-action-needed') return null
  const algo = task.source?.algorithm ?? 'unknown'
  const role = task.source?.role ?? 'undetermined'
  const ctx = task.source?.context ?? 'unknown'
  // Also group by rationale text so different messages don't collapse together
  const rationale = task.recommendation?.rationale ?? ''
  return `${algo}|${role}|${ctx}|${rationale}`
}

interface TaskGroup {
  /** true = many identical no-action tasks collapsed into one row */
  collapsed: boolean
  tasks: MigrationTaskView[]
  /** Representative task for display */
  representative: MigrationTaskView
}

function groupTasks(tasks: MigrationTaskView[]): TaskGroup[] {
  const groups: TaskGroup[] = []
  // Map from group key → index in groups[] so we can append to existing groups
  const keyIndex = new Map<string, number>()

  for (const task of tasks) {
    const key = noActionGroupKey(task)
    if (key !== null) {
      const existing = keyIndex.get(key)
      if (existing !== undefined) {
        groups[existing].tasks.push(task)
      } else {
        keyIndex.set(key, groups.length)
        groups.push({ collapsed: true, tasks: [task], representative: task })
      }
    } else {
      groups.push({ collapsed: false, tasks: [task], representative: task })
    }
  }

  return groups
}

// ─── Small helpers ────────────────────────────────────────────────────────────

function formatLabel(value: string) {
  return value.replace(/[-_]/g, ' ').replace(/\b\w/g, (l) => l.toUpperCase())
}

function actionVariant(actionType?: string): 'default' | 'warning' | 'info' | 'error' | 'success' {
  if (!actionType) return 'default'
  if (actionType === 'no-action-needed') return 'default'
  if (actionType === 'migrate') return 'warning'
  if (actionType === 'manual-review') return 'info'
  return 'default'
}

function moscaVariant(status?: string): 'default' | 'error' | 'warning' | 'success' {
  if (status === 'exceeds-horizon') return 'error'
  if (status === 'within-horizon') return 'success'
  if (status === 'insufficient-inputs') return 'warning'
  return 'default'
}

// ─── Sub-components ───────────────────────────────────────────────────────────

interface BreakdownItem {
  label: string
  count: number
}

function getBreakdownItems(values?: Record<string, number>): BreakdownItem[] {
  if (!values) return []
  return Object.entries(values)
    .filter((entry): entry is [string, number] => typeof entry[1] === 'number')
    .sort(([, a], [, b]) => b - a)
    .map(([label, count]) => ({ label, count }))
}

// Palette for stacked segments — intentionally distinct, works on dark bg
const SEGMENT_COLORS = [
  '#6366f1', // indigo
  '#f59e0b', // amber
  '#10b981', // emerald
  '#ef4444', // red
  '#8b5cf6', // violet
  '#06b6d4', // cyan
  '#f97316', // orange
]

/**
 * A single stacked-bar chart card with the same hover mechanic as CoveragePieCharts:
 * hovering a bar segment or its legend row cross-highlights both.
 */
function StackedBarChart({ title, items }: { title: string; items: BreakdownItem[] }) {
  const [hoveredIndex, setHoveredIndex] = useState<number | null>(null)

  if (items.length === 0) return null

  const nonZero = items.filter((item) => item.count > 0)
  const total = items.reduce((s, item) => s + item.count, 0)
  if (total === 0) return null

  const segments = nonZero.map((item, i) => ({
    ...item,
    pct: (item.count / total) * 100,
    color: SEGMENT_COLORS[i % SEGMENT_COLORS.length],
  }))

  const hoveredSeg = hoveredIndex !== null ? segments[hoveredIndex] ?? null : null

  return (
    <div className="rounded-lg border border-dark-tertiary bg-dark-primary p-4">
      <h3 className="text-sm font-medium text-text-2 uppercase tracking-wide">{title}</h3>

      {/* Tooltip */}
      <div className="relative mt-3">
        {hoveredSeg && (
          <div className="pointer-events-none absolute -top-2 left-1/2 z-20 -translate-x-1/2 -translate-y-full whitespace-nowrap rounded-md border border-dark-tertiary bg-dark-primary px-3 py-1.5 text-xs shadow-lg">
            <div className="flex items-center gap-2 font-medium text-text-0">
              <span
                className="inline-block h-2.5 w-2.5 rounded-full"
                style={{ backgroundColor: hoveredSeg.color }}
              />
              {formatLabel(hoveredSeg.label)}
            </div>
            <div className="mt-0.5 text-text-2">
              {hoveredSeg.count.toLocaleString()} · {hoveredSeg.pct.toFixed(1)}%
            </div>
          </div>
        )}

        {/* Stacked bar */}
        <div className="flex h-6 w-full overflow-hidden rounded-full bg-dark-tertiary">
          {segments.map((seg, idx) => {
            const isHovered = hoveredIndex === idx
            return (
              <div
                key={seg.label}
                style={{
                  width: `${seg.pct}%`,
                  backgroundColor: seg.color,
                  opacity: hoveredIndex !== null && !isHovered ? 0.45 : 1,
                  transform: isHovered ? 'scaleY(1.18)' : 'scaleY(1)',
                }}
                className="h-full cursor-pointer transition-all duration-150 first:rounded-l-full last:rounded-r-full"
                onMouseEnter={() => setHoveredIndex(idx)}
                onMouseLeave={() => setHoveredIndex(null)}
              />
            )
          })}
        </div>
      </div>

      {/* Legend — hovering a row highlights the matching bar segment too */}
      <ul className="mt-3 space-y-1">
        {segments.map((seg, idx) => {
          const isHovered = hoveredIndex === idx
          return (
            <li
              key={seg.label}
              className={`flex cursor-default items-center gap-2 rounded px-1.5 py-0.5 transition-colors ${
                isHovered ? 'bg-dark-tertiary/60 text-text-0' : 'text-text-2'
              }`}
              onMouseEnter={() => setHoveredIndex(idx)}
              onMouseLeave={() => setHoveredIndex(null)}
            >
              <span
                className="h-2.5 w-2.5 flex-shrink-0 rounded-sm transition-transform duration-150"
                style={{
                  backgroundColor: seg.color,
                  transform: isHovered ? 'scale(1.3)' : 'scale(1)',
                }}
              />
              <span className="flex-1 truncate text-xs" title={formatLabel(seg.label)}>
                {formatLabel(seg.label)}
              </span>
              <span className="tabular-nums text-xs font-semibold text-text-1">
                {seg.count.toLocaleString()}
              </span>
              <span className="w-10 text-right tabular-nums text-xs text-text-3">
                {seg.pct < 1 ? '<1' : seg.pct.toFixed(0)}%
              </span>
            </li>
          )
        })}
      </ul>
    </div>
  )
}

/** A single expanded, actionable task row */
function TaskRow({ task, index }: { task: MigrationTaskView; index: number }) {
  const sourceLocations = task.source?.locations ?? []
  const moscaStatus = task.mosca_check?.status

  return (
    <div className="p-5">
      {/* Header row */}
      <div className="flex items-start justify-between gap-3 mb-2">
        <div className="min-w-0">
          <span className="text-xs font-mono text-text-3 select-all break-all">
            {task.task_id || `Task ${index + 1}`}
          </span>
          <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-xs text-text-3">
            <span className="font-semibold text-text-1">
              {task.source?.algorithm || 'Unknown'}
            </span>
            <span>·</span>
            <span>{task.source?.role || 'undetermined'}</span>
            {task.source?.context && task.source.context !== 'unknown' && (
              <>
                <span>·</span>
                <span>{task.source.context}</span>
              </>
            )}
          </div>
        </div>
        <div className="flex flex-wrap flex-shrink-0 justify-end gap-1.5">
          {task.wave && <Badge variant="info">{task.wave}</Badge>}
          {task.action_type && (
            <Badge variant={actionVariant(task.action_type)}>
              {formatLabel(task.action_type)}
            </Badge>
          )}
          {task.category && (
            <Badge variant="default">{formatLabel(task.category)}</Badge>
          )}
        </div>
      </div>

      {/* Rationale */}
      <p className="text-sm text-text-2 mb-3">
        {task.recommendation?.rationale || 'Review the evidence and recommendation details.'}
      </p>

      {/* Metadata strip */}
      <div className="flex flex-wrap gap-x-5 gap-y-1 text-xs text-text-3">
        <span>
          Effort:{' '}
          <span className="text-text-1">
            {task.effort_person_days?.minimum ?? 0}–{task.effort_person_days?.maximum ?? 0} person-days
          </span>
        </span>
        <span>
          Schedule:{' '}
          <span className="text-text-1">
            {task.start_date || 'unscheduled'} – {task.end_date || 'unscheduled'}
          </span>
        </span>
        <span>
          Confidence:{' '}
          <span className="text-text-1">{task.confidence || 'unknown'}</span>
        </span>
        {moscaStatus && moscaStatus !== 'not-applicable' && (
          <span>
            Mosca:{' '}
            <Badge variant={moscaVariant(moscaStatus)} className="ml-0.5">
              {formatLabel(moscaStatus)}
              {task.mosca_check?.margin_years != null
                ? ` (${task.mosca_check.margin_years}y)`
                : ''}
            </Badge>
          </span>
        )}
      </div>

      {/* Evidence locations */}
      {sourceLocations.length > 0 && (
        <div className="mt-2 text-xs font-mono text-text-3 leading-relaxed">
          {sourceLocations.length === 1 ? (
            <span className="break-all">{sourceLocations[0]}</span>
          ) : (
            <ul className="list-none space-y-0.5">
              {sourceLocations.map((loc) => (
                <li key={loc} className="truncate max-w-prose" title={loc}>
                  {loc}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  )
}

/** A collapsed row for a batch of identical no-action tasks */
function CollapsedGroupRow({
  group,
  onExpand,
}: {
  group: TaskGroup
  onExpand: () => void
}) {
  const rep = group.representative
  const count = group.tasks.length

  // Collect unique source files across all tasks in the group
  const allLocations = Array.from(
    new Set(group.tasks.flatMap((t) => t.source?.locations ?? []))
  )

  return (
    <div className="px-5 py-3.5 flex items-center justify-between gap-4 bg-dark-primary/40">
      <div className="min-w-0 flex items-center gap-3">
        <span className="inline-flex items-center justify-center rounded bg-dark-tertiary px-2 py-0.5 text-xs font-semibold text-text-2 tabular-nums flex-shrink-0">
          ×{count}
        </span>
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-1.5 text-xs text-text-2">
            <span className="font-semibold text-text-1">
              {rep.source?.algorithm || 'Unknown'}
            </span>
            <span>·</span>
            <span>{rep.source?.role || 'undetermined'}</span>
            <span>·</span>
            <span>{rep.source?.context || 'unknown'}</span>
          </div>
          <p className="mt-0.5 text-xs text-text-3 truncate max-w-prose">
            {rep.recommendation?.rationale || 'No action required.'}
          </p>
          {allLocations.length > 0 && (
            <p className="mt-0.5 text-xs font-mono text-text-3 truncate max-w-prose">
              {allLocations.length === 1
                ? allLocations[0]
                : `${allLocations[0]} +${allLocations.length - 1} more`}
            </p>
          )}
        </div>
      </div>
      <div className="flex flex-shrink-0 flex-wrap items-center gap-2">
        <Badge variant="default">{formatLabel(rep.action_type ?? 'no-action-needed')}</Badge>
        <button
          onClick={onExpand}
          className="text-xs text-text-3 hover:text-text-1 underline underline-offset-2 whitespace-nowrap transition-colors"
        >
          Show all
        </button>
      </div>
    </div>
  )
}

// ─── Main page ────────────────────────────────────────────────────────────────

export function MigrationPlanPage() {
  const { planId } = useParams<{ planId: string }>()
  const navigate = useNavigate()
  const [plan, setPlan] = useState<PlanOut | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  // Set of group indices that the user has explicitly expanded
  const [expandedGroups, setExpandedGroups] = useState<Set<number>>(new Set())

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

  useEffect(() => { void loadPlan() }, [loadPlan])

  if (loading) return <Loading fullScreen text="Loading migration plan..." />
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

  const groups = groupTasks(tasks)
  const collapsedCount = groups.filter((g) => g.collapsed && !expandedGroups.has(groups.indexOf(g))).reduce(
    (sum, g) => sum + g.tasks.length - 1,
    0
  )
  const visibleRowCount = groups.reduce(
    (sum, g, i) =>
      g.collapsed && !expandedGroups.has(i) ? sum + 1 : sum + g.tasks.length,
    0
  )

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
        {/* Plan meta */}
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

        {/* Summary */}
        {plan.summary && Object.keys(plan.summary).length > 0 && (
          <section className="space-y-4" aria-labelledby="plan-summary-heading">
            <div>
              <h2 id="plan-summary-heading" className="text-lg font-semibold text-text-0">
                Plan Summary
              </h2>
              <p className="mt-1 text-sm text-text-3">
                Workload, priority, effort, and confidence estimates for the recommended migration tasks.
              </p>
            </div>

            {/* Top stat strip */}
            <div className="grid grid-cols-3 gap-3">
              <Card>
                <CardBody>
                  <p className="text-xs text-text-3 uppercase tracking-wide">Total tasks</p>
                  <p className="mt-2 text-3xl font-bold text-text-0 tabular-nums">
                    {summary.total_tasks ?? tasks.length}
                  </p>
                </CardBody>
              </Card>
              <Card>
                <CardBody>
                  <p className="text-xs text-text-3 uppercase tracking-wide">Estimated effort</p>
                  <p className="mt-2 text-3xl font-bold text-text-0 tabular-nums">
                    {effort?.minimum ?? 0}
                    <span className="text-xl text-text-3">–{effort?.maximum ?? 0}</span>
                  </p>
                  <p className="mt-0.5 text-xs text-text-3">person-days</p>
                </CardBody>
              </Card>
              <Card>
                <CardBody>
                  <p className="text-xs text-text-3 uppercase tracking-wide">No-action</p>
                  <p className="mt-2 text-3xl font-bold text-text-0 tabular-nums">
                    {effort?.no_action_excluded ?? 0}
                  </p>
                  <p className="mt-0.5 text-xs text-text-3">excluded from effort</p>
                </CardBody>
              </Card>
            </div>

            {/* Stacked bar charts grid */}
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
              <StackedBarChart title="Action type" items={getBreakdownItems(summary.by_action)} />
              <StackedBarChart title="Task category" items={getBreakdownItems(summary.by_category)} />
              <StackedBarChart title="Confidence" items={getBreakdownItems(summary.by_confidence)} />
              <StackedBarChart title="Priority" items={getBreakdownItems(summary.by_priority)} />
              <StackedBarChart title="Effort band" items={getBreakdownItems(summary.by_effort)} />
            </div>
          </section>
        )}

        {/* Waves */}
        {waves.length > 0 && (
          <Card>
            <CardHeader>
              <h2 className="text-lg font-semibold text-text-0">Migration Waves</h2>
            </CardHeader>
            <CardBody>
              <div className="grid gap-3 md:grid-cols-2">
                {waves.map((wave) => (
                  <div
                    key={wave.wave}
                    className="rounded border border-dark-tertiary bg-dark-primary p-4"
                  >
                    <div className="flex items-center justify-between">
                      <h3 className="font-semibold text-text-0">{wave.wave}</h3>
                      <span className="text-xs text-text-3">{wave.task_count} tasks</span>
                    </div>
                    <p className="mt-2 text-sm text-text-2">
                      {wave.start_date} – {wave.end_date}
                    </p>
                    <p className="text-sm text-text-2">
                      {wave.effort_person_days?.minimum ?? 0}–
                      {wave.effort_person_days?.maximum ?? 0} person-days
                    </p>
                    {(wave.informational_no_action_count ?? 0) > 0 && (
                      <p className="mt-1 text-xs text-text-3">
                        {wave.informational_no_action_count} informational no-action records
                        (zero estimated effort)
                      </p>
                    )}
                  </div>
                ))}
              </div>
            </CardBody>
          </Card>
        )}

        {/* Task list */}
        {tasks.length > 0 && (
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between gap-3">
                <div>
                  <h2 className="text-lg font-semibold text-text-0">
                    Migration Tasks ({tasks.length})
                  </h2>
                  {collapsedCount > 0 && (
                    <p className="mt-0.5 text-xs text-text-3">
                      Showing {visibleRowCount} rows — {collapsedCount} identical no-action tasks
                      grouped.{' '}
                      <button
                        onClick={() => {
                          const all = new Set(
                            groups
                              .map((g, i) => (g.collapsed ? i : -1))
                              .filter((i) => i !== -1)
                          )
                          setExpandedGroups(all)
                        }}
                        className="text-text-3 hover:text-text-1 underline underline-offset-2 transition-colors"
                      >
                        Expand all
                      </button>
                    </p>
                  )}
                </div>
              </div>
            </CardHeader>
            <CardBody className="p-0">
              <div className="divide-y divide-dark-tertiary">
                {groups.map((group, groupIndex) => {
                  if (group.collapsed && !expandedGroups.has(groupIndex)) {
                    return (
                      <CollapsedGroupRow
                        key={groupIndex}
                        group={group}
                        onExpand={() =>
                          setExpandedGroups((prev) => new Set([...prev, groupIndex]))
                        }
                      />
                    )
                  }

                  // Expanded: render every task in the group
                  return group.tasks.map((task, taskIndex) => {
                    // Calculate the absolute task index for display numbering
                    const absoluteIndex =
                      groups
                        .slice(0, groupIndex)
                        .reduce((sum, g) => sum + g.tasks.length, 0) + taskIndex
                    return (
                      <div key={`${groupIndex}-${taskIndex}`} className="divide-y divide-dark-tertiary/50">
                        <TaskRow task={task} index={absoluteIndex} />
                      </div>
                    )
                  })
                })}
              </div>
            </CardBody>
          </Card>
        )}
      </div>
    </div>
  )
}
