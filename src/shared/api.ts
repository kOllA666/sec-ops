import type {
  AppInfo,
  AuditExportResult,
  AuditVerifyResult,
  CaseSnapshot,
  CaseSummary,
  CreateCaseInput,
  CreateCaseResult,
  EvidenceVerifyResult,
  FileExportResult,
  Gate0DecisionInput,
  Gate0FormInput,
  LlmStatus,
  SkillDoc,
  StartupState,
  StepRunResult
} from './types'

export const IPC = {
  appInfo: 'app:info',
  appLlmStatus: 'app:llm-status',
  casesList: 'cases:list',
  casesCreate: 'cases:create',
  casesOpenPassphrase: 'cases:open-passphrase',
  casesOpenRecovery: 'cases:open-recovery',
  casesOpenDpapi: 'cases:open-dpapi',
  casesLock: 'cases:lock',
  casesDelete: 'cases:delete',
  casesStartupState: 'cases:startup-state',
  casesConfirmRecoveryKey: 'cases:confirm-recovery-key',
  caseSnapshot: 'case:snapshot',
  gateSave: 'gate:save',
  gateDecide: 'gate:decide',
  stepsApprove: 'steps:approve',
  stepsRun: 'steps:run',
  stepsNotApplicable: 'steps:not-applicable',
  evidenceVerify: 'evidence:verify',
  evidenceExport: 'evidence:export',
  auditVerify: 'audit:verify',
  auditExport: 'audit:export',
  reportPreview: 'report:preview',
  skillsList: 'skills:list'
} as const

export interface SecOpsApi {
  app: {
    getInfo(): Promise<AppInfo>
    getLlmStatus(): Promise<LlmStatus>
  }
  cases: {
    list(): Promise<CaseSummary[]>
    create(input: CreateCaseInput): Promise<CreateCaseResult>
    openWithPassphrase(input: { caseId: string; passphrase: string }): Promise<CaseSnapshot>
    openWithRecovery(input: { caseId: string; recoveryKey: string }): Promise<CaseSnapshot>
    openWithDpapi(input: { caseId: string }): Promise<CaseSnapshot>
    lock(): Promise<void>
    delete(input: { caseId: string; confirmation: string }): Promise<void>
    getStartupState(): Promise<StartupState>
    confirmRecoveryKey(): Promise<void>
    getSnapshot(): Promise<CaseSnapshot>
  }
  gate: {
    save(input: Gate0FormInput): Promise<CaseSnapshot>
    decide(input: Gate0DecisionInput): Promise<CaseSnapshot>
  }
  steps: {
    approve(input: { stepId: string }): Promise<CaseSnapshot>
    run(input: { stepId: string }): Promise<StepRunResult>
    markNotApplicable(input: { stepId: string; reason: string }): Promise<CaseSnapshot>
  }
  evidence: {
    verify(input: { evidenceId?: string }): Promise<EvidenceVerifyResult[]>
    export(input: { evidenceId: string }): Promise<FileExportResult>
  }
  audit: {
    verify(): Promise<AuditVerifyResult>
    export(): Promise<AuditExportResult>
  }
  report: {
    preview(): Promise<{ markdown: string }>
  }
  skills: {
    list(): Promise<SkillDoc[]>
  }
}
