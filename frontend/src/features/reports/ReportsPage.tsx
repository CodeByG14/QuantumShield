import { useCallback, useEffect, useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { api } from '@/lib/api-client'
import { getErrorMessage } from '@/lib/api-errors'
import type { GeneratedReportsOut } from '@/types/api'
import { formatDateTime } from '@/lib/formatters'
import { PageHeader } from '@/components/layout/PageHeader'
import { Button } from '@/components/ui/Button'
import { Card, CardBody, CardHeader } from '@/components/ui/Card'
import { Loading } from '@/components/ui/Loading'
import { ErrorMessage } from '@/components/ui/ErrorMessage'

export function ReportsPage() {
  const { assessmentId } = useParams<{ assessmentId: string }>()
  const navigate = useNavigate()
  const [generating, setGenerating] = useState<'plan' | 'compliance' | null>(null)
  const [reports, setReports] = useState<GeneratedReportsOut | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const loadReports = useCallback(async () => {
    if (!assessmentId) {
      setError('No assessment ID provided')
      setLoading(false)
      return
    }

    try {
      setLoading(true)
      setError(null)
      const savedReports = await api.getGeneratedReports(assessmentId)
      setReports(savedReports)
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }, [assessmentId])

  useEffect(() => {
    void loadReports()
  }, [loadReports])

  async function generateMigrationPlan() {
    if (!assessmentId) return

    try {
      setGenerating('plan')
      setError(null)
      const plan = await api.createPlan({ assessment_id: assessmentId })
      navigate(`/plans/${plan.migration_plan_id}`)
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setGenerating(null)
    }
  }

  async function generateComplianceReport() {
    if (!assessmentId) return

    try {
      setGenerating('compliance')
      setError(null)
      const report = await api.createCompliance({ assessment_id: assessmentId })
      navigate(`/compliance/${report.report_id}`)
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setGenerating(null)
    }
  }

  if (loading) {
    return <Loading fullScreen text="Checking saved reports..." />
  }

  if (!reports) {
    return (
      <ErrorMessage
        title="Failed to Load Reports"
        message={error || 'Reports could not be loaded.'}
        onRetry={loadReports}
        fullScreen
      />
    )
  }

  return (
    <div>
      <PageHeader
        title="Reports"
        description="View saved reports or generate them for this assessment"
        backAction={
          <Button variant="ghost" onClick={() => navigate(-1)}>
            ← Back
          </Button>
        }
      />

      <div className="space-y-6 max-w-4xl">
        {error && (
          <div className="p-4 bg-red-900 bg-opacity-20 border border-brand-primary rounded-md text-sm text-brand-primary" role="alert">
            {error}
          </div>
        )}

        <Card>
          <CardHeader>
            <h2 className="text-lg font-semibold text-text-0">Migration Plan</h2>
          </CardHeader>
          <CardBody>
            <p className="text-sm text-text-2 mb-4">
              {reports.plan
                ? `Saved on ${formatDateTime(reports.plan.generated_at)}. Your generated plan is kept intact.`
                : 'Generate a detailed migration plan with post-quantum algorithm recommendations.'}
            </p>
            <Button
              variant={reports.plan ? 'outline' : 'primary'}
              onClick={() => reports.plan
                ? navigate(`/plans/${reports.plan.migration_plan_id}`)
                : generateMigrationPlan()}
              isLoading={generating === 'plan'}
              disabled={generating !== null}
            >
              {reports.plan ? 'View Migration Plan' : 'Generate Migration Plan'}
            </Button>
          </CardBody>
        </Card>

        <Card>
          <CardHeader>
            <h2 className="text-lg font-semibold text-text-0">Compliance Report</h2>
          </CardHeader>
          <CardBody>
            <p className="text-sm text-text-2 mb-4">
              {reports.compliance_report
                ? `Saved on ${formatDateTime(reports.compliance_report.generated_at)}. The as-of date is set automatically when the report is first generated.`
                : 'Generate a compliance report using the date and applicable guidance in effect today.'}
            </p>
            <Button
              variant={reports.compliance_report ? 'outline' : 'primary'}
              onClick={() => reports.compliance_report
                ? navigate(`/compliance/${reports.compliance_report.report_id}`)
                : generateComplianceReport()}
              isLoading={generating === 'compliance'}
              disabled={generating !== null}
            >
              {reports.compliance_report ? 'View Compliance Report' : 'Generate Compliance Report'}
            </Button>
          </CardBody>
        </Card>
      </div>
    </div>
  )
}
