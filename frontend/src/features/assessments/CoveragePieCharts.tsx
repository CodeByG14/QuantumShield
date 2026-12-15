import { useState } from 'react'

export interface CoverageData {
  file_coverage_percent?: number
  in_scope_coverage_percent?: number
  files_discovered?: number
  files_analyzed?: number
  files_in_scope?: number
  files_in_scope_analyzed?: number
  files_excluded?: number
  files_partial?: number
  files_failed?: number
  files_unsupported?: number
  files_skipped?: number
}

interface PieSlice {
  label: string
  value: number
  color: string
  hint?: string
}

interface DonutChartCardProps {
  title: string
  centerValue: string
  centerSublabel?: string
  slices: PieSlice[]
  emptyLabel?: string
}

function polarToCartesian(cx: number, cy: number, r: number, angleDeg: number) {
  const rad = ((angleDeg - 90) * Math.PI) / 180
  return {
    x: cx + r * Math.cos(rad),
    y: cy + r * Math.sin(rad),
  }
}

function describeDonutArc(
  cx: number,
  cy: number,
  outerR: number,
  innerR: number,
  startAngle: number,
  endAngle: number
) {
  const startOuter = polarToCartesian(cx, cy, outerR, endAngle)
  const endOuter = polarToCartesian(cx, cy, outerR, startAngle)
  const startInner = polarToCartesian(cx, cy, innerR, endAngle)
  const endInner = polarToCartesian(cx, cy, innerR, startAngle)
  const largeArc = endAngle - startAngle > 180 ? 1 : 0

  return [
    `M ${startOuter.x} ${startOuter.y}`,
    `A ${outerR} ${outerR} 0 ${largeArc} 0 ${endOuter.x} ${endOuter.y}`,
    `L ${endInner.x} ${endInner.y}`,
    `A ${innerR} ${innerR} 0 ${largeArc} 1 ${startInner.x} ${startInner.y}`,
    'Z',
  ].join(' ')
}

function DonutChartCard({
  title,
  centerValue,
  centerSublabel,
  slices,
  emptyLabel = 'No files recorded',
}: DonutChartCardProps) {
  const [hoveredIndex, setHoveredIndex] = useState<number | null>(null)

  const nonZeroSlices = slices.filter((s) => s.value > 0)
  const total = nonZeroSlices.reduce((sum, s) => sum + s.value, 0)
  const hoveredSlice = hoveredIndex !== null ? nonZeroSlices[hoveredIndex] ?? null : null

  const size = 148
  const cx = size / 2
  const cy = size / 2
  const outerR = 60
  const innerR = 40

  let cumulativeAngle = 0
  const segments = nonZeroSlices.map((slice) => {
    const fraction = total > 0 ? slice.value / total : 0
    const sweep = fraction * 360
    const startAngle = cumulativeAngle
    const endAngle = cumulativeAngle + sweep
    cumulativeAngle = endAngle
    return {
      slice,
      fraction,
      startAngle,
      endAngle,
    }
  })

  return (
    <div className="relative flex flex-col items-center rounded-lg border border-dark-tertiary bg-dark-primary/70 p-4">
      <h3 className="text-sm font-medium text-text-1 mb-3 text-center">{title}</h3>

      <div className="relative flex items-center justify-center">
        {hoveredSlice && (
          <div
            role="status"
            className="pointer-events-none absolute -top-2 left-1/2 z-20 -translate-x-1/2 -translate-y-full whitespace-nowrap rounded-md border border-dark-tertiary bg-dark-primary px-3 py-1.5 text-xs shadow-lg"
          >
            <div className="flex items-center gap-2 font-medium text-text-0">
              <span
                className="inline-block h-2.5 w-2.5 rounded-full"
                style={{ backgroundColor: hoveredSlice.color }}
              />
              <span>{hoveredSlice.label}</span>
            </div>
            <div className="mt-0.5 text-text-2">
              {hoveredSlice.value.toLocaleString()} ({total > 0 ? ((hoveredSlice.value / total) * 100).toFixed(1) : '0.0'}%)
              {hoveredSlice.hint ? ` · ${hoveredSlice.hint}` : ''}
            </div>
          </div>
        )}

        <svg
          width={size}
          height={size}
          viewBox={`0 0 ${size} ${size}`}
          className="overflow-visible"
          role="img"
          aria-label={`${title}: ${centerValue}${centerSublabel ? ` (${centerSublabel})` : ''}`}
        >
          {total === 0 ? (
            <circle
              cx={cx}
              cy={cy}
              r={(outerR + innerR) / 2}
              fill="none"
              stroke="#22396F"
              strokeWidth={outerR - innerR}
            />
          ) : segments.length === 1 ? (
            <circle
              cx={cx}
              cy={cy}
              r={(outerR + innerR) / 2}
              fill="none"
              stroke={segments[0].slice.color}
              strokeWidth={hoveredIndex === 0 ? outerR - innerR + 4 : outerR - innerR}
              className="cursor-pointer transition-all duration-150"
              onMouseEnter={() => setHoveredIndex(0)}
              onMouseLeave={() => setHoveredIndex(null)}
            />
          ) : (
            segments.map((seg, idx) => {
              const isHovered = hoveredIndex === idx
              const activeOuterR = isHovered ? outerR + 4 : outerR
              return (
                <path
                  key={seg.slice.label}
                  d={describeDonutArc(cx, cy, activeOuterR, innerR, seg.startAngle, seg.endAngle)}
                  fill={seg.slice.color}
                  stroke="#010736"
                  strokeWidth={1.5}
                  className="cursor-pointer transition-all duration-150"
                  opacity={hoveredIndex !== null && !isHovered ? 0.65 : 1}
                  onMouseEnter={() => setHoveredIndex(idx)}
                  onMouseLeave={() => setHoveredIndex(null)}
                />
              )
            })
          )}
        </svg>

        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center text-center px-4">
          <span className="text-lg font-bold text-text-0 leading-tight">{centerValue}</span>
          {centerSublabel && (
            <span className="text-[11px] text-text-3 leading-tight mt-0.5">{centerSublabel}</span>
          )}
        </div>
      </div>

      <div className="mt-3 w-full space-y-1.5 text-xs">
        {total === 0 ? (
          <p className="text-center text-text-3">{emptyLabel}</p>
        ) : (
          nonZeroSlices.map((slice, idx) => {
            const pct = ((slice.value / total) * 100).toFixed(1)
            const isHovered = hoveredIndex === idx
            return (
              <div
                key={slice.label}
                className={`flex items-center justify-between gap-2 rounded px-1.5 py-0.5 transition-colors cursor-default ${
                  isHovered ? 'bg-dark-tertiary/60 text-text-0' : 'text-text-2'
                }`}
                onMouseEnter={() => setHoveredIndex(idx)}
                onMouseLeave={() => setHoveredIndex(null)}
              >
                <span className="flex items-center gap-1.5 truncate">
                  <span
                    className="inline-block h-2.5 w-2.5 flex-shrink-0 rounded-full"
                    style={{ backgroundColor: slice.color }}
                  />
                  <span className="truncate">{slice.label}</span>
                </span>
                <span className="whitespace-nowrap font-medium text-text-1 tabular-nums">
                  {slice.value.toLocaleString()} ({pct}%)
                </span>
              </div>
            )
          })
        )}
      </div>
    </div>
  )
}

export function CoveragePieCharts({ coverage }: { coverage: CoverageData }) {
  const fileCoveragePct = coverage.file_coverage_percent ?? 0
  const inScopeCoveragePct = coverage.in_scope_coverage_percent ?? 0

  const analyzed = coverage.files_analyzed ?? 0
  const hasDiscovered = typeof coverage.files_discovered === 'number'
  const discovered = coverage.files_discovered ?? 0
  const hasInScope = typeof coverage.files_in_scope === 'number'
  const inScope = coverage.files_in_scope ?? 0
  const inScopeAnalyzed = coverage.files_in_scope_analyzed ?? analyzed
  const excluded = coverage.files_excluded ?? 0
  const failed = coverage.files_failed ?? 0

  // Remaining discovered files not counted as fully analyzed
  const notAnalyzed = Math.max(discovered - analyzed, 0)
  const inScopeRemaining = Math.max(inScope - inScopeAnalyzed, 0)

  // Breakdown for Analyzed chart relative to total discovered (or in-scope if discovered absent)
  const analyzedTotal = hasDiscovered ? discovered : hasInScope ? inScope : analyzed
  const analyzedOther = Math.max(analyzedTotal - analyzed - excluded - failed, 0)

  // Base for Failed chart: prefer in-scope total when present, else discovered
  const failedBase = hasInScope ? inScope : hasDiscovered ? discovered : failed
  const failedBaseLabel = hasInScope ? 'in scope' : 'discovered'
  const notFailed = Math.max(failedBase - failed, 0)

  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
      <DonutChartCard
        title="File Coverage"
        centerValue={`${fileCoveragePct}%`}
        centerSublabel={hasDiscovered ? `${analyzed} / ${discovered}` : undefined}
        slices={[
          {
            label: 'Analyzed',
            value: analyzed,
            color: '#34d399',
            hint: 'Fully analyzed files',
          },
          {
            label: 'Not analyzed',
            value: notAnalyzed,
            color: '#334a7e',
            hint: 'Excluded, failed, or skipped',
          },
        ]}
      />

      <DonutChartCard
        title="In-Scope Coverage"
        centerValue={`${inScopeCoveragePct}%`}
        centerSublabel={hasInScope ? `${inScopeAnalyzed} / ${inScope}` : undefined}
        slices={[
          {
            label: 'In-scope analyzed',
            value: inScopeAnalyzed,
            color: '#8470ff',
            hint: 'Target files analyzed',
          },
          {
            label: 'Remaining in scope',
            value: inScopeRemaining,
            color: '#334a7e',
            hint: 'Failed, partial, or skipped in scope',
          },
        ]}
      />

      <DonutChartCard
        title="Analyzed"
        centerValue={
          hasDiscovered
            ? `${analyzed} / ${discovered}`
            : hasInScope
            ? `${analyzed} / ${inScope}`
            : `${analyzed}`
        }
        centerSublabel={
          hasDiscovered
            ? 'of discovered'
            : hasInScope
            ? 'of in-scope'
            : 'files analyzed'
        }
        slices={[
          {
            label: 'Analyzed',
            value: analyzed,
            color: '#34d399',
            hint: 'Successfully analyzed',
          },
          {
            label: 'Excluded',
            value: excluded,
            color: '#64748b',
            hint: 'Out-of-scope files',
          },
          {
            label: 'Failed',
            value: failed,
            color: '#ef4444',
            hint: 'Analysis failed',
          },
          {
            label: 'Other',
            value: analyzedOther,
            color: '#fbbf24',
            hint: 'Partial, unsupported, or skipped',
          },
        ]}
      />

      <DonutChartCard
        title="Failed"
        centerValue={`${failed}`}
        centerSublabel={
          failedBase > 0 ? `of ${failedBase} ${failedBaseLabel}` : 'files failed'
        }
        slices={[
          {
            label: 'Failed',
            value: failed,
            color: '#ef4444',
            hint: 'Files where analysis failed',
          },
          {
            label: 'Other files',
            value: notFailed,
            color: '#334a7e',
            hint: `Non-failed ${failedBaseLabel} files`,
          },
        ]}
      />
    </div>
  )
}
