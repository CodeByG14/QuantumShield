import { useState } from 'react'
import { Badge } from '@/components/ui/Badge'

export interface RiskFactorData {
  factor: string
  score: number
  weight: number
  contribution: number
  basis: string
  assumed?: boolean
  context_source?: string | null
}

export interface RiskData {
  finding_id?: string
  risk_kind?: string
  risk_score?: number | null
  risk_level?: string | null
  level?: string | null
  factors?: RiskFactorData[]
  escalations?: string[]
  explanation?: string[]
  missing_inputs?: string[]
  provisional?: boolean
  confidence?: string
  policy_version?: string
  context_provenance?: Record<string, string>
}

const FACTOR_COLORS = [
  '#8470ff', // indigo
  '#38bdf8', // sky
  '#34d399', // emerald
  '#fbbf24', // amber
  '#f472b6', // pink
  '#fb7185', // rose
]

function formatLabel(value: string): string {
  return value
    .replace(/[_-]+/g, ' ')
    .replace(/\b\w/g, (ch) => ch.toUpperCase())
}

function getRiskAccentColor(level?: string | null, score?: number | null): string {
  const normalized = (level || '').toLowerCase()
  if (normalized === 'critical') return '#ef4444'
  if (normalized === 'very-high' || normalized === 'very high') return '#f97316'
  if (normalized === 'high') return '#fb923c'
  if (normalized === 'moderate' || normalized === 'medium') return '#fbbf24'
  if (normalized === 'low') return '#34d399'
  if (typeof score === 'number') {
    if (score >= 80) return '#ef4444'
    if (score >= 60) return '#f97316'
    if (score >= 40) return '#fb923c'
    if (score >= 20) return '#fbbf24'
    return '#34d399'
  }
  return '#64748b'
}

function getRiskKindDescription(kind?: string): string {
  switch (kind) {
    case 'hndl-confidentiality':
      return 'Harvest Now, Decrypt Later risk for asymmetric key exchange or encryption.'
    case 'signature-transition':
      return 'Post-quantum signature migration priority (integrity and authenticity).'
    case 'classical-weakness':
      return 'Known classical cryptographic weakness independent of quantum computers.'
    case 'not-assessed':
      return 'Could not be scored automatically due to missing or unreadable evidence.'
    default:
      return 'Risk classification assigned by the assessment scoring engine.'
  }
}

function getRiskBandLabel(score: number): string {
  if (score >= 80) return 'Critical band (80–100)'
  if (score >= 60) return 'Very High band (60–79.9)'
  if (score >= 40) return 'High band (40–59.9)'
  if (score >= 20) return 'Moderate band (20–39.9)'
  return 'Low band (0–19.9)'
}

function polarToCartesian(cx: number, cy: number, r: number, angleDeg: number) {
  const rad = (angleDeg * Math.PI) / 180
  return {
    x: cx + r * Math.cos(rad),
    y: cy + r * Math.sin(rad),
  }
}

function describeSemiArc(cx: number, cy: number, r: number, startAngle: number, endAngle: number) {
  const start = polarToCartesian(cx, cy, r, startAngle)
  const end = polarToCartesian(cx, cy, r, endAngle)
  const largeArc = endAngle - startAngle > 180 ? 1 : 0
  return `M ${start.x} ${start.y} A ${r} ${r} 0 ${largeArc} 1 ${end.x} ${end.y}`
}

export function RiskDetailsVisual({ risk }: { risk: RiskData }) {
  const [hoveredFactorIdx, setHoveredFactorIdx] = useState<number | null>(null)
  const [hoverGauge, setHoverGauge] = useState(false)
  const [hoverMeta, setHoverMeta] = useState<string | null>(null)

  const factors = Array.isArray(risk.factors) ? risk.factors : []
  const hasScore = typeof risk.risk_score === 'number'
  const score = hasScore ? Math.max(0, Math.min(100, risk.risk_score as number)) : 0
  const riskLevel = risk.risk_level || risk.level || null
  const accentColor = getRiskAccentColor(riskLevel, risk.risk_score)
  const totalContribution = factors.reduce((sum, f) => sum + (f.contribution || 0), 0)
  const hoveredFactor = hoveredFactorIdx !== null ? factors[hoveredFactorIdx] ?? null : null

  // Semi-circle gauge geometry (-180 deg left to 0 deg right)
  const gaugeWidth = 144
  const gaugeHeight = 84
  const cx = gaugeWidth / 2
  const cy = 72
  const r = 52
  const valueAngle = -180 + (score / 100) * 180

  return (
    <div className="mt-3 rounded-lg border border-dark-tertiary bg-dark-primary p-4 space-y-4">
      {/* Top Row: Score Gauge + Classification & Context Chips */}
      <div className="flex flex-col sm:flex-row sm:items-center gap-4">
        {hasScore ? (
          <div
            className="relative flex flex-col items-center justify-center rounded-md border border-dark-tertiary bg-dark-secondary/60 px-4 py-2 cursor-default"
            onMouseEnter={() => setHoverGauge(true)}
            onMouseLeave={() => setHoverGauge(false)}
          >
            {hoverGauge && (
              <div
                role="status"
                className="pointer-events-none absolute -top-2 left-1/2 z-20 -translate-x-1/2 -translate-y-full whitespace-nowrap rounded-md border border-dark-tertiary bg-dark-primary px-3 py-1.5 text-xs shadow-lg"
              >
                <div className="font-semibold text-text-0">
                  Risk Score: {score.toFixed(1)} / 100
                </div>
                <div className="text-text-2 mt-0.5">{getRiskBandLabel(score)}</div>
                {totalContribution > 0 && Math.abs(score - totalContribution) > 0.2 && (
                  <div className="text-amber-300 mt-0.5">
                    Base factor sum: {totalContribution.toFixed(1)} (adjusted by escalation floor)
                  </div>
                )}
              </div>
            )}

            <svg
              width={gaugeWidth}
              height={gaugeHeight}
              viewBox={`0 0 ${gaugeWidth} ${gaugeHeight}`}
              role="img"
              aria-label={`Risk score ${score.toFixed(1)} out of 100`}
            >
              <path
                d={describeSemiArc(cx, cy, r, -180, 0)}
                fill="none"
                stroke="#22396F"
                strokeWidth={11}
                strokeLinecap="round"
              />
              {score > 0 && (
                <path
                  d={describeSemiArc(cx, cy, r, -180, valueAngle)}
                  fill="none"
                  stroke={accentColor}
                  strokeWidth={hoverGauge ? 13 : 11}
                  strokeLinecap="round"
                  className="transition-all duration-150"
                />
              )}
              <text
                x={cx}
                y={cy - 14}
                textAnchor="middle"
                className="fill-text-0 text-xl font-bold"
              >
                {score.toFixed(1)}
              </text>
              <text
                x={cx}
                y={cy + 2}
                textAnchor="middle"
                className="fill-text-3 text-[11px]"
              >
                / 100 {riskLevel ? `· ${formatLabel(riskLevel)}` : ''}
              </text>
            </svg>
          </div>
        ) : (
          <div className="flex flex-col items-center justify-center rounded-md border border-dark-tertiary bg-dark-secondary/60 px-4 py-3 text-center">
            <span className="text-sm font-semibold text-text-1">Not Scored</span>
            <span className="text-xs text-text-3 mt-0.5">
              {risk.risk_kind ? formatLabel(risk.risk_kind) : 'No score assigned'}
            </span>
          </div>
        )}

        <div className="flex-1 space-y-2.5">
          <div className="flex flex-wrap items-center gap-2">
            {risk.risk_kind && (
              <div
                className="relative"
                onMouseEnter={() => setHoverMeta('kind')}
                onMouseLeave={() => setHoverMeta(null)}
              >
                <Badge variant="info">{formatLabel(risk.risk_kind)}</Badge>
                {hoverMeta === 'kind' && (
                  <div className="pointer-events-none absolute bottom-full left-0 z-20 mb-1.5 w-64 rounded-md border border-dark-tertiary bg-dark-secondary px-3 py-2 text-xs text-text-1 shadow-lg">
                    {getRiskKindDescription(risk.risk_kind)}
                  </div>
                )}
              </div>
            )}

            {risk.confidence && (
              <div
                className="relative"
                onMouseEnter={() => setHoverMeta('confidence')}
                onMouseLeave={() => setHoverMeta(null)}
              >
                <Badge variant="default">Confidence: {risk.confidence}</Badge>
                {hoverMeta === 'confidence' && (
                  <div className="pointer-events-none absolute bottom-full left-0 z-20 mb-1.5 w-60 rounded-md border border-dark-tertiary bg-dark-secondary px-3 py-2 text-xs text-text-1 shadow-lg">
                    Confidence reflects evidence quality and is reported alongside the risk score, not inside it.
                  </div>
                )}
              </div>
            )}

            {risk.provisional && (
              <div
                className="relative"
                onMouseEnter={() => setHoverMeta('provisional')}
                onMouseLeave={() => setHoverMeta(null)}
              >
                <Badge variant="warning">Provisional</Badge>
                {hoverMeta === 'provisional' && (
                  <div className="pointer-events-none absolute bottom-full left-0 z-20 mb-1.5 w-64 rounded-md border border-dark-tertiary bg-dark-secondary px-3 py-2 text-xs text-text-1 shadow-lg">
                    Uses conservative defaults where asset/project context or algorithm details were missing.
                  </div>
                )}
              </div>
            )}
          </div>

          {Array.isArray(risk.escalations) && risk.escalations.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {risk.escalations.map((esc, idx) => (
                <span
                  key={`${idx}-${esc}`}
                  className="inline-flex items-center rounded border border-amber-700/70 bg-amber-900/20 px-2 py-0.5 text-xs text-amber-200"
                >
                  Escalation: {esc}
                </span>
              ))}
            </div>
          )}

          {Array.isArray(risk.missing_inputs) && risk.missing_inputs.length > 0 && (
            <div
              className="relative inline-block"
              onMouseEnter={() => setHoverMeta('missing')}
              onMouseLeave={() => setHoverMeta(null)}
            >
              <p className="text-xs text-text-3 cursor-help">
                Assumed defaults used for:{' '}
                <span className="text-text-2">
                  {risk.missing_inputs.map(formatLabel).join(', ')}
                </span>
              </p>
              {hoverMeta === 'missing' && (
                <div className="pointer-events-none absolute bottom-full left-0 z-20 mb-1.5 w-64 rounded-md border border-dark-tertiary bg-dark-secondary px-3 py-2 text-xs text-text-1 shadow-lg">
                  These context inputs were not supplied, so policy default values were used provisionally.
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Factor Breakdown Visualization */}
      {factors.length > 0 && (
        <div className="space-y-3 border-t border-dark-tertiary pt-3">
          <div className="flex items-center justify-between text-xs">
            <span className="font-medium text-text-1">Risk Factor Contributions</span>
            <span className="text-text-3">
              Weighted sum: {totalContribution.toFixed(1)} / 100
            </span>
          </div>

          {/* Stacked contribution bar */}
          <div className="relative">
            {hoveredFactor && hoveredFactorIdx !== null && (
              <div
                role="status"
                className="pointer-events-none absolute -top-2 left-1/2 z-20 -translate-x-1/2 -translate-y-full whitespace-nowrap rounded-md border border-dark-tertiary bg-dark-secondary px-3 py-2 text-xs shadow-lg"
              >
                <div className="flex items-center gap-2 font-semibold text-text-0">
                  <span
                    className="inline-block h-2.5 w-2.5 rounded-full"
                    style={{
                      backgroundColor: FACTOR_COLORS[hoveredFactorIdx % FACTOR_COLORS.length],
                    }}
                  />
                  <span>{formatLabel(hoveredFactor.factor)}</span>
                </div>
                <div className="mt-1 text-text-2">
                  Rating: {hoveredFactor.score}/5 · Weight: {(hoveredFactor.weight * 100).toFixed(0)}% · Contribution: +{hoveredFactor.contribution.toFixed(1)} pts
                </div>
                <div className="mt-0.5 text-text-3">
                  Basis: {formatLabel(hoveredFactor.basis)}
                  {hoveredFactor.context_source
                    ? ` (${formatLabel(hoveredFactor.context_source)})`
                    : ''}
                </div>
              </div>
            )}

            <div className="flex h-3 w-full overflow-hidden rounded-full bg-dark-secondary border border-dark-tertiary">
              {factors.map((factor, idx) => {
                const widthPct = Math.max(0, Math.min(100, factor.contribution))
                const color = FACTOR_COLORS[idx % FACTOR_COLORS.length]
                const isHovered = hoveredFactorIdx === idx
                return (
                  <div
                    key={factor.factor}
                    style={{
                      width: `${widthPct}%`,
                      backgroundColor: color,
                      opacity: hoveredFactorIdx !== null && !isHovered ? 0.5 : 1,
                    }}
                    className="h-full cursor-pointer transition-opacity duration-150"
                    onMouseEnter={() => setHoveredFactorIdx(idx)}
                    onMouseLeave={() => setHoveredFactorIdx(null)}
                    aria-label={`${formatLabel(factor.factor)}: +${factor.contribution.toFixed(1)} points`}
                  />
                )
              })}
            </div>
          </div>

          {/* Per-factor meters */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
            {factors.map((factor, idx) => {
              const color = FACTOR_COLORS[idx % FACTOR_COLORS.length]
              const scorePct = Math.max(0, Math.min(100, (factor.score / 5) * 100))
              const isHovered = hoveredFactorIdx === idx
              const sourceLabel = factor.context_source
                ? formatLabel(factor.context_source)
                : formatLabel(factor.basis)

              return (
                <div
                  key={factor.factor}
                  className={`rounded border px-2.5 py-2 transition-colors cursor-default ${
                    isHovered
                      ? 'border-brand-accent/60 bg-dark-secondary'
                      : 'border-dark-tertiary/80 bg-dark-secondary/40'
                  }`}
                  onMouseEnter={() => setHoveredFactorIdx(idx)}
                  onMouseLeave={() => setHoveredFactorIdx(null)}
                >
                  <div className="flex items-center justify-between gap-2 text-xs mb-1.5">
                    <span className="flex items-center gap-1.5 font-medium text-text-1 truncate">
                      <span
                        className="inline-block h-2 w-2 flex-shrink-0 rounded-full"
                        style={{ backgroundColor: color }}
                      />
                      <span className="truncate">{formatLabel(factor.factor)}</span>
                    </span>
                    <span className="whitespace-nowrap text-text-2 tabular-nums">
                      {factor.score}/5 · +{factor.contribution.toFixed(1)} pts
                    </span>
                  </div>

                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-dark-primary">
                    <div
                      className="h-full rounded-full transition-all duration-150"
                      style={{ width: `${scorePct}%`, backgroundColor: color }}
                    />
                  </div>

                  <div className="mt-1 flex items-center justify-between text-[11px] text-text-3">
                    <span>Weight {(factor.weight * 100).toFixed(0)}%</span>
                    <span>
                      {factor.assumed ? 'Assumed' : formatLabel(factor.basis)} · {sourceLabel}
                    </span>
                  </div>
                </div>
              )
            })}
          </div>
        </div>
      )}

      {/* Explanation Notes */}
      {Array.isArray(risk.explanation) && risk.explanation.length > 0 && (
        <div className="border-t border-dark-tertiary pt-3">
          <div className="text-xs font-medium text-text-2 mb-1.5">Scoring Rationale</div>
          <ul className="list-disc list-inside space-y-1 text-xs text-text-3">
            {risk.explanation.map((line, idx) => (
              <li key={`${idx}-${line}`}>{line}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}
