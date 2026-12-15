import { useState } from 'react'
import { useParams, useNavigate, Link } from 'react-router-dom'
import { PageHeader } from '@/components/layout/PageHeader'
import { Button } from '@/components/ui/Button'
import { ErrorMessage } from '@/components/ui/ErrorMessage'
import { FindingsSection } from './FindingsSection'

export function FindingsPage() {
  const { assessmentId } = useParams<{ assessmentId: string }>()
  const navigate = useNavigate()
  const [findingsCount, setFindingsCount] = useState<number | null>(null)

  if (!assessmentId) {
    return (
      <ErrorMessage
        title="Failed to Load Findings"
        message="No assessment ID provided"
        fullScreen
      />
    )
  }

  return (
    <div>
      <PageHeader
        title="Findings"
        description={
          findingsCount !== null
            ? `${findingsCount} finding${findingsCount !== 1 ? 's' : ''} in this assessment`
            : 'Findings in this assessment'
        }
        backAction={
          <Button variant="ghost" onClick={() => navigate(-1)}>
            ← Back
          </Button>
        }
        action={
          <Link to={`/assessments/${assessmentId}/reports`}>
            <Button variant="primary">Generate Reports</Button>
          </Link>
        }
      />

      <FindingsSection
        assessmentId={assessmentId}
        onCountChange={setFindingsCount}
      />
    </div>
  )
}
