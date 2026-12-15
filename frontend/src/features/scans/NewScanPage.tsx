import { useEffect, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { api } from '@/lib/api-client'
import { getErrorMessage, isValidationError } from '@/lib/api-errors'
import type {
  ProjectContextInput,
  ProjectOut,
  ScanFormData,
  ScanInputKind,
  SystemCategory,
} from '@/types/api'
import { PageHeader } from '@/components/layout/PageHeader'
import { Button } from '@/components/ui/Button'
import { Card, CardBody } from '@/components/ui/Card'
import { Input } from '@/components/ui/Input'
import { Textarea } from '@/components/ui/Textarea'
import { FileUpload } from '@/components/ui/FileUpload'
import { InlineError } from '@/components/ui/ErrorMessage'

type SourceType = ScanInputKind
type ConfidentialityPreset = 'skip' | '1' | '3' | '7' | '10' | '20' | 'custom'

const CONFIDENTIALITY_PRESETS: Array<{
  value: ConfidentialityPreset
  label: string
  yearsLabel: string
  description: string
}> = [
  {
    value: 'skip',
    label: 'Not sure / Skip',
    yearsLabel: 'Policy default',
    description: 'Uses provisional 3/5 default; skips Mosca timing escalation',
  },
  {
    value: '1',
    label: 'Ephemeral / Session',
    yearsLabel: '1 year',
    description: 'Auth tokens, TLS session tickets, temporary cache',
  },
  {
    value: '3',
    label: 'Operational / SaaS',
    yearsLabel: '3 years',
    description: 'Standard commercial apps, internal tools, short-term logs',
  },
  {
    value: '7',
    label: 'Financial / Legal',
    yearsLabel: '7 years',
    description: 'Payments, banking, tax, contracts, compliance records',
  },
  {
    value: '10',
    label: 'Healthcare / Identity / IP',
    yearsLabel: '10 years',
    description: 'Medical records, PII/KYC, intellectual property',
  },
  {
    value: '20',
    label: 'Archive / Critical',
    yearsLabel: '20 years',
    description: 'Defense, critical infrastructure, long-term archives',
  },
  {
    value: 'custom',
    label: 'Custom duration',
    yearsLabel: 'Custom',
    description: 'Enter a specific confidentiality lifetime in years',
  },
]

interface ScanFormState {
  sourceType: SourceType
  projectName: string
  description: string
  // GitHub
  repositoryUrl: string
  // ZIP / SBOM / CBOM
  file: File | null
  // Risk & compliance context
  confidentialityPreset: ConfidentialityPreset
  customConfidentialityYears: string
  dataSensitivity: string
  exposure: string
  systemCriticality: string
  migrationYears: string
  threatHorizonYear: string
  systemCategory: '' | SystemCategory
  cnsaScopeConfirmed: '' | 'true' | 'false'
}

export function NewScanPage() {
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const projectId = searchParams.get('projectId')
  const [linkedProject, setLinkedProject] = useState<ProjectOut | null>(null)
  const [loadingProject, setLoadingProject] = useState(Boolean(projectId))
  const [projectLoadError, setProjectLoadError] = useState<string | null>(null)
  const [formState, setFormState] = useState<ScanFormState>({
    sourceType: 'github_repository',
    projectName: '',
    description: '',
    repositoryUrl: '',
    file: null,
    confidentialityPreset: 'skip',
    customConfidentialityYears: '',
    dataSensitivity: '',
    exposure: '',
    systemCriticality: '',
    migrationYears: '',
    threatHorizonYear: '',
    systemCategory: '',
    cnsaScopeConfirmed: '',
  })
  const [showAdvancedContext, setShowAdvancedContext] = useState(false)
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [submitting, setSubmitting] = useState(false)
  const [generalError, setGeneralError] = useState<string | null>(null)

  useEffect(() => {
    if (!projectId) {
      setLinkedProject(null)
      setLoadingProject(false)
      setProjectLoadError(null)
      return
    }

    let cancelled = false
    setLinkedProject(null)
    setLoadingProject(true)
    setProjectLoadError(null)

    api.getProject(projectId)
      .then((project) => {
        if (!cancelled) setLinkedProject(project)
      })
      .catch((err) => {
        if (!cancelled) setProjectLoadError(getErrorMessage(err))
      })
      .finally(() => {
        if (!cancelled) setLoadingProject(false)
      })

    return () => {
      cancelled = true
    }
  }, [projectId])

  function updateField<K extends keyof ScanFormState>(
    field: K,
    value: ScanFormState[K]
  ) {
    setFormState((prev) => ({ ...prev, [field]: value }))
    // Clear error for this field when user makes changes
    if (errors[field]) {
      setErrors((prev) => {
        const newErrors = { ...prev }
        delete newErrors[field]
        return newErrors
      })
    }
  }

  function validateForm(): boolean {
    const newErrors: Record<string, string> = {}

    // Project name is optional but if provided must be valid
    if (formState.projectName.trim() && formState.projectName.length > 255) {
      newErrors.projectName = 'Project name must not exceed 255 characters'
    }

    // Source-specific validation
    if (formState.sourceType === 'github_repository') {
      const url = formState.repositoryUrl.trim()
      if (!url) {
        newErrors.repositoryUrl = 'GitHub repository URL is required'
      } else {
        // Basic GitHub URL validation
        try {
          const parsed = new URL(url)
          if (parsed.hostname !== 'github.com') {
            newErrors.repositoryUrl = 'Only github.com URLs are supported'
          }
          if (parsed.search || parsed.hash) {
            newErrors.repositoryUrl = 'URL must not contain query strings or fragments'
          }
          // Check for credentials in URL
          if (parsed.username || parsed.password) {
            newErrors.repositoryUrl = 'URL must not contain credentials'
          }
        } catch {
          newErrors.repositoryUrl = 'Invalid URL format'
        }
      }
    } else {
      // ZIP, SBOM, or CBOM - file required
      if (!formState.file) {
        newErrors.file = 'Please select a file to upload'
      } else {
        const fileName = formState.file.name.toLowerCase()
        
        if (formState.sourceType === 'zip_archive') {
          if (!fileName.endsWith('.zip')) {
            newErrors.file = 'ZIP archive must have a .zip extension'
          }
        } else if (formState.sourceType === 'sbom' || formState.sourceType === 'cbom') {
          if (!fileName.endsWith('.json')) {
            newErrors.file = 'SBOM/CBOM file must have a .json extension'
          }
        }
      }
    }

    // Context validation
    if (formState.confidentialityPreset === 'custom') {
      const raw = formState.customConfidentialityYears.trim()
      const parsed = Number(raw)
      if (!raw || !Number.isFinite(parsed) || parsed < 0) {
        newErrors.customConfidentialityYears = 'Enter a valid non-negative number of years'
      }
    }

    if (formState.migrationYears.trim()) {
      const parsed = Number(formState.migrationYears.trim())
      if (!Number.isFinite(parsed) || parsed < 0) {
        newErrors.migrationYears = 'Migration time must be 0 or greater'
      }
    }

    if (formState.threatHorizonYear.trim()) {
      const raw = formState.threatHorizonYear.trim()
      const parsed = Number(raw)
      if (!Number.isInteger(parsed) || parsed < 2000 || parsed > 2100) {
        newErrors.threatHorizonYear = 'Enter a whole year between 2000 and 2100'
      }
    }

    setErrors(newErrors)
    return Object.keys(newErrors).length === 0
  }

  function buildContextPayload(): ProjectContextInput | null {
    const context: ProjectContextInput = {}

    if (formState.confidentialityPreset === 'custom') {
      context.confidentiality_years = Number(formState.customConfidentialityYears.trim())
    } else if (formState.confidentialityPreset !== 'skip') {
      context.confidentiality_years = Number(formState.confidentialityPreset)
    }

    if (formState.dataSensitivity !== '') {
      context.data_sensitivity = Number(formState.dataSensitivity)
    }
    if (formState.exposure !== '') {
      context.exposure = Number(formState.exposure)
    }
    if (formState.systemCriticality !== '') {
      context.system_criticality = Number(formState.systemCriticality)
    }
    if (formState.migrationYears.trim() !== '') {
      context.migration_years = Number(formState.migrationYears.trim())
    }
    if (formState.threatHorizonYear.trim() !== '') {
      context.threat_horizon_year = Number(formState.threatHorizonYear.trim())
    }
    if (formState.systemCategory !== '') {
      context.system_category = formState.systemCategory
    }
    if (formState.cnsaScopeConfirmed !== '') {
      context.cnsa_scope_confirmed = formState.cnsaScopeConfirmed === 'true'
    }

    return Object.keys(context).length > 0 ? context : null
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    setGeneralError(null)

    if (projectId && !linkedProject) {
      setGeneralError('Could not load the selected project. Return to the project page and try again.')
      return
    }

    if (!validateForm()) {
      return
    }

    try {
      setSubmitting(true)

      const scanData: ScanFormData = {
        source_type: formState.sourceType,
        project_id: linkedProject?.project_id,
        project_name: formState.projectName.trim() || undefined,
        description: formState.description.trim() || undefined,
      }

      const contextPayload = buildContextPayload()
      if (contextPayload) {
        scanData.context_json = JSON.stringify(contextPayload)
      }

      if (formState.sourceType === 'github_repository') {
        scanData.repository_url = formState.repositoryUrl.trim()
      } else {
        scanData.file = formState.file!
      }

      const result = await api.startScan(scanData)
      
      // Navigate to scan status page
      navigate(`/scans/${result.scan_run_id}`)
    } catch (err) {
      if (isValidationError(err)) {
        setGeneralError(getErrorMessage(err))
      } else {
        setGeneralError(getErrorMessage(err))
      }
    } finally {
      setSubmitting(false)
    }
  }

  const sourceTypes: Array<{ value: SourceType; label: string; description: string }> = [
    {
      value: 'github_repository',
      label: 'GitHub Repository',
      description: 'Clone and scan a public GitHub repository',
    },
    {
      value: 'zip_archive',
      label: 'ZIP Archive',
      description: 'Upload a compressed source code archive',
    },
    {
      value: 'sbom',
      label: 'SBOM (Software Bill of Materials)',
      description: 'Import CycloneDX 1.x or SPDX 2.x JSON',
    },
    {
      value: 'cbom',
      label: 'CBOM (Cryptography Bill of Materials)',
      description: 'Import CycloneDX CBOM JSON',
    },
  ]

  return (
    <div>
      <PageHeader
        title="New Scan"
        description="Start a cryptographic analysis by selecting your source type"
      />

      <form onSubmit={handleSubmit}>
        <div className="space-y-6 max-w-4xl">
          {/* Project Information */}
          <Card>
            <CardBody>
              <h3 className="text-lg font-semibold text-text-0 mb-4">
                Project Information
              </h3>
              {linkedProject ? (
                <div className="rounded-md border border-dark-tertiary bg-dark-primary p-4">
                  <p className="font-medium text-text-0">{linkedProject.project_name}</p>
                  <p className="mt-1 text-sm text-text-2">
                    {linkedProject.description || 'No description provided'}
                  </p>
                  <p className="mt-3 text-xs text-text-3">
                    This scan will be added to this project.
                  </p>
                </div>
              ) : projectId ? (
                <div className="text-sm text-text-2" role={projectLoadError ? 'alert' : undefined}>
                  {projectLoadError
                    ? `Unable to load project: ${projectLoadError}`
                    : 'Loading project...'}
                </div>
              ) : (
                <div className="space-y-4">
                  <Input
                    label="Project Name"
                    value={formState.projectName}
                    onChange={(e) => updateField('projectName', e.target.value)}
                    error={errors.projectName}
                    placeholder="Leave empty to create from source name"
                    maxLength={255}
                  />
                  <Textarea
                    label="Description"
                    value={formState.description}
                    onChange={(e) => updateField('description', e.target.value)}
                    placeholder="Optional project description..."
                    maxLength={5000}
                  />
                </div>
              )}
            </CardBody>
          </Card>

          {/* Source Type Selection */}
          <Card>
            <CardBody>
              <h3 className="text-lg font-semibold text-text-0 mb-4">
                Select Source Type
              </h3>
              
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-6">
                {sourceTypes.map((type) => (
                  <button
                    key={type.value}
                    type="button"
                    aria-pressed={formState.sourceType === type.value}
                    onClick={() => {
                      updateField('sourceType', type.value)
                      // Clear source-specific fields
                      updateField('repositoryUrl', '')
                      updateField('file', null)
                      setErrors({})
                    }}
                    className={`
                      text-left p-4 rounded-lg border-2 transition-all duration-150
                      focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-accent
                      ${
                        formState.sourceType === type.value
                          ? 'border-brand-accent bg-dark-tertiary text-text-0'
                          : 'border-dark-tertiary bg-dark-secondary text-text-0 hover:border-text-3'
                      }
                    `}
                  >
                    <div className="flex items-start gap-3">
                      <div
                        className={`
                          mt-1 w-5 h-5 rounded-full border-2 flex items-center justify-center
                          ${
                            formState.sourceType === type.value
                              ? 'border-brand-accent'
                              : 'border-text-3'
                          }
                        `}
                      >
                        {formState.sourceType === type.value && (
                          <div className="w-3 h-3 rounded-full bg-brand-accent" />
                        )}
                      </div>
                      <div className="flex-1">
                        <p className="font-medium text-text-0">{type.label}</p>
                        <p className="text-sm text-text-3 mt-1">{type.description}</p>
                      </div>
                    </div>
                  </button>
                ))}
              </div>

              {/* Source-Specific Input */}
              <div className="mt-6 p-6 bg-dark-primary rounded-lg border border-dark-tertiary">
                {formState.sourceType === 'github_repository' && (
                  <div>
                    <Input
                      label="GitHub Repository URL"
                      value={formState.repositoryUrl}
                      onChange={(e) => updateField('repositoryUrl', e.target.value)}
                      error={errors.repositoryUrl}
                      placeholder="https://github.com/owner/repository"
                      helperText="Enter a public GitHub repository URL"
                      required
                    />
                  </div>
                )}

                {formState.sourceType === 'zip_archive' && (
                  <FileUpload
                    label="ZIP Archive"
                    accept=".zip"
                    maxSizeMB={50}
                    selectedFile={formState.file}
                    onFileSelect={(file) => updateField('file', file)}
                    error={errors.file}
                    helperText="Maximum 50 MB. Only .zip files are accepted."
                  />
                )}

                {formState.sourceType === 'sbom' && (
                  <FileUpload
                    label="SBOM File"
                    accept=".json"
                    maxSizeMB={50}
                    selectedFile={formState.file}
                    onFileSelect={(file) => updateField('file', file)}
                    error={errors.file}
                    helperText="CycloneDX 1.x or SPDX 2.x JSON format. Maximum 50 MB."
                  />
                )}

                {formState.sourceType === 'cbom' && (
                  <FileUpload
                    label="CBOM File"
                    accept=".json"
                    maxSizeMB={50}
                    selectedFile={formState.file}
                    onFileSelect={(file) => updateField('file', file)}
                    error={errors.file}
                    helperText="CycloneDX CBOM JSON format. Maximum 50 MB."
                  />
                )}
              </div>
            </CardBody>
          </Card>

          {/* Data & Risk Context */}
          <Card>
            <CardBody>
              <div className="flex flex-wrap items-start justify-between gap-2 mb-4">
                <div>
                  <h3 className="text-lg font-semibold text-text-0">
                    Data Confidentiality &amp; Risk Context
                  </h3>
                  <p className="text-sm text-text-2 mt-1">
                    If encrypted data or traffic from this project were stolen today, how many years
                    would it need to remain secret? Choosing a preset activates Mosca timing checks
                    and Wave 1 migration prioritization.
                  </p>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                {CONFIDENTIALITY_PRESETS.map((preset) => {
                  const selected = formState.confidentialityPreset === preset.value
                  return (
                    <button
                      key={preset.value}
                      type="button"
                      aria-pressed={selected}
                      onClick={() => {
                        updateField('confidentialityPreset', preset.value)
                        if (preset.value !== 'custom' && errors.customConfidentialityYears) {
                          updateField('customConfidentialityYears', '')
                        }
                      }}
                      className={`
                        text-left p-3.5 rounded-lg border-2 transition-all duration-150
                        focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-accent
                        ${
                          selected
                            ? 'border-brand-accent bg-dark-tertiary text-text-0'
                            : 'border-dark-tertiary bg-dark-secondary text-text-0 hover:border-text-3'
                        }
                      `}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-sm text-text-0">{preset.label}</span>
                        <span className="text-xs px-2 py-0.5 rounded bg-dark-primary text-text-2 border border-dark-tertiary">
                          {preset.yearsLabel}
                        </span>
                      </div>
                      <p className="text-xs text-text-3 mt-1.5">{preset.description}</p>
                    </button>
                  )
                })}
              </div>

              {formState.confidentialityPreset === 'custom' && (
                <div className="mt-4 max-w-xs">
                  <Input
                    label="Confidentiality Lifetime (Years)"
                    type="number"
                    min="0"
                    step="0.5"
                    value={formState.customConfidentialityYears}
                    onChange={(e) => updateField('customConfidentialityYears', e.target.value)}
                    error={errors.customConfidentialityYears}
                    placeholder="e.g., 12"
                    helperText="Number of years encrypted data must stay confidential"
                    required
                  />
                </div>
              )}

              <div className="mt-5 pt-4 border-t border-dark-tertiary">
                <button
                  type="button"
                  onClick={() => setShowAdvancedContext((prev) => !prev)}
                  className="text-sm font-medium text-brand-accent hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-accent rounded"
                >
                  {showAdvancedContext
                    ? '− Hide advanced risk & compliance context'
                    : '+ Configure advanced risk & compliance context (optional)'}
                </button>

                {showAdvancedContext && (
                  <div className="mt-4 grid grid-cols-1 md:grid-cols-2 gap-4">
                    <label className="block text-sm font-medium text-text-0">
                      Data Sensitivity (0–5)
                      <select
                        className="mt-1 w-full px-3 py-2 text-text-0 bg-dark-primary border border-dark-tertiary rounded-md focus:outline-none focus:ring-2 focus:ring-brand-accent"
                        value={formState.dataSensitivity}
                        onChange={(e) => updateField('dataSensitivity', e.target.value)}
                      >
                        <option value="">Policy default (3 / 5)</option>
                        <option value="0">0 — Public / Non-sensitive</option>
                        <option value="1">1 — Low sensitivity</option>
                        <option value="2">2 — Internal use</option>
                        <option value="3">3 — Moderate / Business confidential</option>
                        <option value="4">4 — High (PII, Financial, Health)</option>
                        <option value="5">5 — Critical / Restricted</option>
                      </select>
                    </label>

                    <label className="block text-sm font-medium text-text-0">
                      Network Exposure (0–5)
                      <select
                        className="mt-1 w-full px-3 py-2 text-text-0 bg-dark-primary border border-dark-tertiary rounded-md focus:outline-none focus:ring-2 focus:ring-brand-accent"
                        value={formState.exposure}
                        onChange={(e) => updateField('exposure', e.target.value)}
                      >
                        <option value="">Policy default (3 / 5)</option>
                        <option value="0">0 — Offline / Air-gapped</option>
                        <option value="1">1 — Isolated internal</option>
                        <option value="2">2 — Restricted VPC / VPN</option>
                        <option value="3">3 — Authenticated partner / enterprise</option>
                        <option value="4">4 — External API / Public-facing</option>
                        <option value="5">5 — High-volume public internet</option>
                      </select>
                    </label>

                    <label className="block text-sm font-medium text-text-0">
                      System Criticality (0–5)
                      <select
                        className="mt-1 w-full px-3 py-2 text-text-0 bg-dark-primary border border-dark-tertiary rounded-md focus:outline-none focus:ring-2 focus:ring-brand-accent"
                        value={formState.systemCriticality}
                        onChange={(e) => updateField('systemCriticality', e.target.value)}
                      >
                        <option value="">Policy default (3 / 5)</option>
                        <option value="0">0 — Experimental / Sandbox</option>
                        <option value="1">1 — Low impact</option>
                        <option value="2">2 — Supporting service</option>
                        <option value="3">3 — Standard production</option>
                        <option value="4">4 — Business-critical</option>
                        <option value="5">5 — Mission-critical / Safety</option>
                      </select>
                    </label>

                    <Input
                      label="Estimated Migration Time (Years)"
                      type="number"
                      min="0"
                      step="0.5"
                      value={formState.migrationYears}
                      onChange={(e) => updateField('migrationYears', e.target.value)}
                      error={errors.migrationYears}
                      placeholder="3 (policy default)"
                      helperText="Used in Mosca timing: confidentiality + migration vs. horizon"
                    />

                    <Input
                      label="Quantum Threat Horizon Year"
                      type="number"
                      min="2000"
                      max="2100"
                      step="1"
                      value={formState.threatHorizonYear}
                      onChange={(e) => updateField('threatHorizonYear', e.target.value)}
                      error={errors.threatHorizonYear}
                      placeholder="2035 (policy default)"
                      helperText="Target year assumed for cryptographically relevant quantum threat"
                    />

                    <label className="block text-sm font-medium text-text-0">
                      System Category (Compliance)
                      <select
                        className="mt-1 w-full px-3 py-2 text-text-0 bg-dark-primary border border-dark-tertiary rounded-md focus:outline-none focus:ring-2 focus:ring-brand-accent"
                        value={formState.systemCategory}
                        onChange={(e) =>
                          updateField('systemCategory', e.target.value as '' | SystemCategory)
                        }
                      >
                        <option value="">Not specified</option>
                        <option value="web">Web (browsers / TLS)</option>
                        <option value="networking">Networking (IPsec / VPN / WLAN)</option>
                        <option value="os">Operating System</option>
                        <option value="firmware-signing">Firmware / Software Signing</option>
                        <option value="other">Other</option>
                      </select>
                    </label>

                    <label className="block text-sm font-medium text-text-0 md:col-span-2">
                      CNSA 2.0 / National Security System (NSS) Scope
                      <select
                        className="mt-1 w-full px-3 py-2 text-text-0 bg-dark-primary border border-dark-tertiary rounded-md focus:outline-none focus:ring-2 focus:ring-brand-accent"
                        value={formState.cnsaScopeConfirmed}
                        onChange={(e) =>
                          updateField(
                            'cnsaScopeConfirmed',
                            e.target.value as '' | 'true' | 'false'
                          )
                        }
                      >
                        <option value="">Not confirmed (CNSA 2.0 stays unassessed)</option>
                        <option value="true">Confirmed — apply CNSA 2.0 / NSS rules</option>
                        <option value="false">Not applicable — commercial / non-NSS system</option>
                      </select>
                    </label>
                  </div>
                )}
              </div>
            </CardBody>
          </Card>

          {/* General Error */}
          {generalError && (
            <div className="p-4 bg-red-900 bg-opacity-20 border border-brand-primary rounded-md">
              <InlineError message={generalError} />
            </div>
          )}

          {/* Submit */}
          <div className="flex gap-3 justify-end">
            <Button
              type="button"
              variant="outline"
              onClick={() => navigate(-1)}
              disabled={submitting}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              variant="primary"
              isLoading={submitting}
              disabled={loadingProject || Boolean(projectId && !linkedProject)}
            >
              {submitting ? 'Starting Scan...' : 'Start Scan'}
            </Button>
          </div>
        </div>
      </form>
    </div>
  )
}
