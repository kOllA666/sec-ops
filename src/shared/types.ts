export type WorkflowMode = 'ir' | 'hardening'

export type StepCapability = 'builtin' | 'planned'

export type StepKind =
  | 'gate'
  | 'evidence_import'
  | 'audit_verify'
  | 'report_export'
  | 'tool'
  | 'manual'

export type StepStatus =
  | 'blocked'
  | 'ready'
  | 'approved'
  | 'running'
  | 'succeeded'
  | 'failed'
  | 'not_applicable'

export type GateDecision = 'open' | 'approved' | 'approved_with_conditions' | 'rejected'

export type BackupAnswer = '' | 'yes' | 'no' | 'unknown'

export interface Gate0State {
  scopeDescription: string
  authorizer: string
  authorizationConfirmed: boolean
  authorizationEvidence: string
  backupBeforeAccess: BackupAnswer
  backupEvidence: string
  decision: GateDecision
  conditions: string
  decidedAt: string | null
  decidedBy: string | null
  updatedAt: string | null
}

export interface Gate0FormInput {
  scopeDescription: string
  authorizer: string
  authorizationConfirmed: boolean
  authorizationEvidence: string
  backupBeforeAccess: BackupAnswer
  backupEvidence: string
}

export interface Gate0DecisionInput {
  decision: 'approved' | 'approved_with_conditions' | 'rejected'
  conditions: string
}

export interface ApprovalView {
  id: string
  stepId: string
  approvedAt: string
  approvedBy: string
  definitionHash: string
  paramsHash: string
  workflowVersion: string
  consumedAt: string | null
  revokedAt: string | null
}

export interface StepView {
  id: string
  phaseId: string
  title: string
  description: string
  tool: string
  capability: StepCapability
  kind: StepKind
  approvalRequired: boolean
  requiresGate: boolean
  allowNotApplicable: boolean
  runbookId: string | null
  status: StepStatus
  blockReason: string | null
  notApplicableReason: string | null
  approval: ApprovalView | null
  lastRunAt: string | null
  lastError: string | null
}

export interface PhaseView {
  id: string
  title: string
  subtitle: string
  steps: StepView[]
}

export interface WorkflowView {
  mode: WorkflowMode
  title: string
  version: string
  phases: PhaseView[]
}

export interface CaseHeader {
  caseId: string
  createdAt: string
  title: string
  customer: string
  workflowVersion: string
}

export interface EvidenceView {
  id: string
  originalName: string
  size: number
  sha256: string
  importedAt: string
  importedBy: string
}

export interface AuditEntryView {
  seq: number
  ts: string
  actor: string
  action: string
  entityType: string | null
  entityId: string | null
  details: unknown
  prevHash: string
  hash: string
}

export interface AuditSummary {
  count: number
  headSeq: number
  headHash: string
  recent: AuditEntryView[]
}

export interface CaseSnapshot {
  header: CaseHeader
  gate0: Gate0State
  workflows: {
    ir: WorkflowView
    hardening: WorkflowView
  }
  evidence: EvidenceView[]
  audit: AuditSummary
  hasDpapiSlot: boolean
}

export interface CaseSummary {
  caseId: string
  createdAt: string
  unlocked: boolean
  hasDpapiSlot: boolean
}

export interface CreateCaseInput {
  title: string
  customer: string
  passphrase: string
  enableDpapi: boolean
}

export interface CreateCaseResult {
  caseId: string
  recoveryKey: string
  snapshot: CaseSnapshot
}

export interface StartupState {
  snapshot: CaseSnapshot | null
  pendingRecoveryKey: string | null
}

export interface StepRunResult {
  canceled: boolean
  snapshot: CaseSnapshot
  message?: string
  data?: Record<string, unknown>
}

export interface FileExportResult {
  canceled: boolean
  path?: string
}

export interface AuditExportResult extends FileExportResult {
  headHash?: string
  headSeq?: number
}

export interface AuditVerifyResult {
  valid: boolean
  checked: number
  headSeq: number
  headHash: string
  error?: string
  recorded: boolean
}

export interface EvidenceVerifyResult {
  evidenceId: string
  ok: boolean
  expectedSha256: string
  actualSha256?: string
  sizeMatches?: boolean
  error?: string
}

export interface AppInfo {
  version: string
  casesDir: string
  platform: string
}

export interface LlmStatus {
  configured: boolean
  provider: null
  note: string
}

export interface SkillDoc {
  id: string
  title: string
  category: 'runbook' | 'skill'
  summary: string
  content: string
}

export type IpcResult<T> = { ok: true; value: T } | { ok: false; error: { code: string; message: string } }
