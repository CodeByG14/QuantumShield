import { useEffect, useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { api } from '@/lib/api-client'
import { getErrorMessage } from '@/lib/api-errors'
import { PageHeader } from '@/components/layout/PageHeader'
import { Button } from '@/components/ui/Button'
import { Card, CardBody, CardHeader } from '@/components/ui/Card'
import { Loading } from '@/components/ui/Loading'
import { ErrorMessage } from '@/components/ui/ErrorMessage'
import { FindingsSection } from '@/features/findings/FindingsSection'
import { CoveragePieCharts } from './CoveragePieCharts'

export function AssessmentResultsPage() {
  const { scanId } = useParams<{ scanId: string }>()
  const navigate = useNavigate()
  const [assessment, setAssessment] = useState<Record<string, any> | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!scanId) {
      setError('No scan ID provided')
      setLoading(false)
      return
    }

    loadAssessment()
  }, [scanId])

  async function loadAssessment() {
    if (!scanId) return

    try {
      setLoading(true)
      setError(null)
      const data = await api.getScanAssessment(scanId)
      setAssessment(data)
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }

  if (loading) {
    return <Loading fullScreen text="Loading assessment..." />
  }

  if (error || !assessment) {
    return (
      <ErrorMessage
        title="Failed to Load Assessment"
        message={error || 'Assessment not found'}
        onRetry={loadAssessment}
        fullScreen
      />
    )
  }

  const assessmentId = assessment.assessment_id || 'unknown'

  return (
    <div>
      <PageHeader
        title="Assessment Results"
        description="Assessment coverage, findings, and analysis details"
        backAction={
          <Button variant="ghost" onClick={() => navigate(-1)}>
            ← Back
          </Button>
        }
        action={
          assessment.assessment_id ? (
            <Button
              variant="primary"
              onClick={() => navigate(`/assessments/${assessmentId}/reports`)}
            >
              Generate Reports
            </Button>
          ) : undefined
        }
      />

      <div className="space-y-6 max-w-6xl">
        {assessment.coverage && (
          <Card>
            <CardHeader>
              <h2 className="text-lg font-semibold text-text-0">Scan Coverage</h2>
            </CardHeader>
            <CardBody>
              <CoveragePieCharts coverage={assessment.coverage} />
            </CardBody>
          </Card>
        )}

        {assessment.project_context && (
          <Card>
            <CardHeader>
              <h2 className="text-lg font-semibold text-text-0">Risk &amp; Compliance Context</h2>
            </CardHeader>
            <CardBody>
              <dl className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-4">
                <div>
                  <dt className="text-sm text-text-3 mb-1">Confidentiality Lifetime</dt>
                  <dd className="text-base font-semibold text-text-0">
                    {assessment.project_context.confidentiality_years != null
                      ? `${assessment.project_context.confidentiality_years} year(s)`
                      : 'Not supplied (3/5 default)'}
                  </dd>
                </div>
                <div>
                  <dt className="text-sm text-text-3 mb-1">Data Sensitivity</dt>
                  <dd className="text-base font-semibold text-text-0">
                    {assessment.project_context.data_sensitivity != null
                      ? `${assessment.project_context.data_sensitivity} / 5`
                      : 'Policy default (3 / 5)'}
                  </dd>
                </div>
                <div>
                  <dt className="text-sm text-text-3 mb-1">Network Exposure</dt>
                  <dd className="text-base font-semibold text-text-0">
                    {assessment.project_context.exposure != null
                      ? `${assessment.project_context.exposure} / 5`
                      : 'Policy default (3 / 5)'}
                  </dd>
                </div>
                <div>
                  <dt className="text-sm text-text-3 mb-1">System Criticality</dt>
                  <dd className="text-base font-semibold text-text-0">
                    {assessment.project_context.system_criticality != null
                      ? `${assessment.project_context.system_criticality} / 5`
                      : 'Policy default (3 / 5)'}
                  </dd>
                </div>
                <div>
                  <dt className="text-sm text-text-3 mb-1">Migration Time</dt>
                  <dd className="text-base font-semibold text-text-0">
                    {assessment.project_context.migration_years != null
                      ? `${assessment.project_context.migration_years} year(s)`
                      : 'Policy default (3 yrs)'}
                  </dd>
                </div>
                <div>
                  <dt className="text-sm text-text-3 mb-1">Threat Horizon Year</dt>
                  <dd className="text-base font-semibold text-text-0">
                    {assessment.project_context.threat_horizon_year ?? 'Policy default (2035)'}
                  </dd>
                </div>
                <div>
                  <dt className="text-sm text-text-3 mb-1">System Category</dt>
                  <dd className="text-base font-semibold text-text-0">
                    {assessment.project_context.system_category ?? 'Not specified'}
                  </dd>
                </div>
                <div>
                  <dt className="text-sm text-text-3 mb-1">CNSA 2.0 / NSS Scope</dt>
                  <dd className="text-base font-semibold text-text-0">
                    {assessment.project_context.cnsa_scope_confirmed === true
                      ? 'Confirmed'
                      : assessment.project_context.cnsa_scope_confirmed === false
                      ? 'Not applicable'
                      : 'Not confirmed'}
                  </dd>
                </div>
              </dl>
            </CardBody>
          </Card>
        )}

        {Array.isArray(assessment.limitations) && assessment.limitations.length > 0 && (
          <Card>
            <CardHeader>
              <h2 className="text-lg font-semibold text-text-0">Assessment Limitations</h2>
            </CardHeader>
            <CardBody>
              <ul className="list-disc list-inside space-y-1 text-sm text-text-2">
                {assessment.limitations.map((limitation: string, index: number) => (
                  <li key={`${index}-${limitation}`}>{limitation}</li>
                ))}
              </ul>
            </CardBody>
          </Card>
        )}

        {/* Summary */}
        {assessment.summary && (
          <Card>
            <CardHeader>
              <h2 className="text-lg font-semibold text-text-0">Summary</h2>
            </CardHeader>
            <CardBody>
              <pre className="text-sm text-text-0 bg-dark-primary p-4 rounded overflow-x-auto max-h-96 border border-dark-tertiary">
                {JSON.stringify(assessment.summary, null, 2)}
              </pre>
            </CardBody>
          </Card>
        )}

        {/* Findings */}
        {assessment.assessment_id ? (
          <FindingsSection assessmentId={assessment.assessment_id} showHeading />
        ) : (
          <Card>
            <CardHeader>
              <h2 className="text-lg font-semibold text-text-0">Findings</h2>
            </CardHeader>
            <CardBody>
              <p className="text-sm text-text-2">
                Findings are unavailable because this assessment does not include an assessment ID.
              </p>
            </CardBody>
          </Card>
        )}

      </div>
    </div>
  )
}
