import { BrowserWindow, dialog, ipcMain, safeStorage } from 'electron'
import { z } from 'zod'
import { IPC } from '../shared/api'
import { listSkillDocs } from '../shared/runbooks'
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
  IpcResult,
  LlmStatus,
  SkillDoc,
  StartupState,
  StepRunResult
} from '../shared/types'
import { CaseManager, CoreError } from '../core/case-manager'
import type { SecretProtector, StepRunContext } from '../core/case-manager'

const LARGE_TEXT = 5000

interface HandlerContext {
  manager: CaseManager
  getWindow: () => BrowserWindow | null
}

class ElectronSecretProtector implements SecretProtector {
  isAvailable(): boolean {
    try {
      return safeStorage.isEncryptionAvailable()
    } catch {
      return false
    }
  }

  protect(plain: string): Buffer {
    if (!this.isAvailable()) {
      throw new CoreError('DPAPI_UNAVAILABLE', 'Windows-DPAPI-Verschlüsselung ist nicht verfügbar.')
    }
    return safeStorage.encryptString(plain)
  }

  unprotect(cipher: Buffer): string {
    if (!this.isAvailable()) {
      throw new CoreError('DPAPI_UNAVAILABLE', 'Windows-DPAPI-Verschlüsselung ist nicht verfügbar.')
    }
    return safeStorage.decryptString(cipher)
  }
}

const caseIdSchema = z.string().min(1).max(64)
const passphraseSchema = z.string().min(1).max(1024)

const schemas = {
  createCase: z.object({
    title: z.string().min(1).max(200),
    customer: z.string().min(1).max(200),
    passphrase: passphraseSchema,
    enableDpapi: z.boolean()
  }),
  openPassphrase: z.object({ caseId: caseIdSchema, passphrase: passphraseSchema }),
  openRecovery: z.object({ caseId: caseIdSchema, recoveryKey: z.string().min(1).max(256) }),
  openDpapi: z.object({ caseId: caseIdSchema }),
  deleteCase: z.object({ caseId: caseIdSchema, confirmation: z.string().min(1).max(64) }),
  gateForm: z.object({
    scopeDescription: z.string().max(LARGE_TEXT),
    authorizer: z.string().max(500),
    authorizationConfirmed: z.boolean(),
    authorizationEvidence: z.string().max(LARGE_TEXT),
    backupBeforeAccess: z.enum(['', 'yes', 'no', 'unknown']),
    backupEvidence: z.string().max(LARGE_TEXT)
  }),
  gateDecision: z.object({
    decision: z.enum(['approved', 'approved_with_conditions', 'rejected']),
    conditions: z.string().max(LARGE_TEXT)
  }),
  stepId: z.object({ stepId: z.string().min(1).max(32) }),
  stepNotApplicable: z.object({
    stepId: z.string().min(1).max(32),
    reason: z.string().min(1).max(LARGE_TEXT)
  }),
  evidenceVerify: z
    .object({ evidenceId: z.string().min(1).max(64).optional() })
    .optional(),
  evidenceExport: z.object({ evidenceId: z.string().min(1).max(64) })
} as const

function sanitizeExportFilename(name: string, fallback: string): string {
  let base = name.replace(/[<>:"/\\|?*\u0000-\u001f]/g, '_').replace(/[. ]+$/g, '').trim()
  if (!base) base = fallback
  const stem = base.replace(/\.[^.]+$/, '')
  if (/^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/i.test(stem)) {
    base = `_${base}`
  }
  if (base.length > 150) {
    const dot = base.lastIndexOf('.')
    const ext = dot > 0 && base.length - dot <= 16 ? base.slice(dot) : ''
    base = base.slice(0, 150 - ext.length) + ext
  }
  return base
}

function toPublicError(error: unknown): { code: string; message: string } {
  if (error instanceof CoreError) {
    return { code: error.code, message: error.message }
  }
  if (error instanceof z.ZodError) {
    const first = error.issues[0]
    const path = first && first.path.length > 0 ? ` (${first.path.join('.')})` : ''
    return { code: 'INVALID_INPUT', message: `Ungültige Eingabe${path}.` }
  }
  // Unerwartete Fehler (z. B. Node-FS-Fehler) können Pfade oder interne Details
  // enthalten; der Renderer erhält nur eine stabile, generische Meldung.
  console.error('[secops] Unerwarteter Fehler im Hauptprozess.')
  return { code: 'INTERNAL_ERROR', message: 'Interner Fehler im Hauptprozess.' }
}

export function registerIpcHandlers(context: HandlerContext): void {
  const { manager, getWindow } = context
  // Einmalig angezeigter Recovery-Key bleibt bis zur Bestätigung im Main-Prozess,
  // damit ein Renderer-Reload/-Crash ihn nicht vernichtet. Danach wird er verworfen.
  let pendingRecovery: { caseId: string; recoveryKey: string } | null = null

  const verifySender = (event: Electron.IpcMainInvokeEvent): void => {
    const win = getWindow()
    if (!win || win.isDestroyed() || event.sender !== win.webContents) {
      throw new CoreError('FORBIDDEN', 'Unzulässiger Aufruf.')
    }
    if (event.senderFrame !== win.webContents.mainFrame) {
      throw new CoreError('FORBIDDEN', 'Unzulässiger Aufruf.')
    }
  }

  const handle = <TInput, TOutput>(
    channel: string,
    schema: z.ZodType<TInput> | null,
    handler: (input: TInput) => Promise<TOutput> | TOutput
  ): void => {
    ipcMain.handle(channel, async (event, raw: unknown): Promise<IpcResult<TOutput>> => {
      try {
        verifySender(event)
        const input = schema ? schema.parse(raw) : (undefined as TInput)
        const value = await handler(input)
        return { ok: true, value }
      } catch (error) {
        return { ok: false, error: toPublicError(error) }
      }
    })
  }

  const getDialogContext = (): StepRunContext => ({
    pickEvidenceFiles: async () => {
      const win = getWindow()
      if (!win) return null
      const result = await dialog.showOpenDialog(win, {
        title: 'Evidence-Dateien auswählen',
        buttonLabel: 'Importieren',
        properties: ['openFile', 'multiSelections']
      })
      return result.canceled || result.filePaths.length === 0 ? null : result.filePaths
    },
    pickSavePath: async (options) => {
      const win = getWindow()
      if (!win) return null
      const result = await dialog.showSaveDialog(win, {
        title: 'Ziel für Klartext-Export wählen',
        defaultPath: options.defaultPath,
        filters: options.filters,
        properties: ['createDirectory', 'showOverwriteConfirmation']
      })
      return result.canceled || !result.filePath ? null : result.filePath
    }
  })

  handle<undefined, AppInfo>(IPC.appInfo, null, () => {
    return {
      version: '0.1.0',
      casesDir: manager.casesDir,
      platform: process.platform
    }
  })

  handle<undefined, LlmStatus>(IPC.appLlmStatus, null, () => ({
    configured: false,
    provider: null,
    note: 'LLM-/Advisor-Anbindung ist in Scheibe 1 bewusst nicht konfiguriert. Anbieter, Modell, erlaubte Datenflüsse und Rechtsgrundlage werden vor Scheibe 2 festgelegt.'
  }))

  handle<undefined, CaseSummary[]>(IPC.casesList, null, () => manager.listCases())

  handle<CreateCaseInput, CreateCaseResult>(IPC.casesCreate, schemas.createCase, async (input) => {
    const result = await manager.createCase(input)
    pendingRecovery = { caseId: result.caseId, recoveryKey: result.recoveryKey }
    return result
  })

  handle<{ caseId: string; passphrase: string }, CaseSnapshot>(
    IPC.casesOpenPassphrase,
    schemas.openPassphrase,
    (input) => manager.openWithPassphrase(input.caseId, input.passphrase)
  )

  handle<{ caseId: string; recoveryKey: string }, CaseSnapshot>(
    IPC.casesOpenRecovery,
    schemas.openRecovery,
    (input) => manager.openWithRecovery(input.caseId, input.recoveryKey)
  )

  handle<{ caseId: string }, CaseSnapshot>(IPC.casesOpenDpapi, schemas.openDpapi, (input) =>
    manager.openWithDpapi(input.caseId)
  )

  handle<undefined, null>(IPC.casesLock, null, async () => {
    pendingRecovery = null
    await manager.lock()
    return null
  })

  handle<{ caseId: string; confirmation: string }, null>(
    IPC.casesDelete,
    schemas.deleteCase,
    async (input) => {
      await manager.deleteCase(input.caseId, input.confirmation)
      if (pendingRecovery?.caseId === input.caseId) pendingRecovery = null
      return null
    }
  )

  handle<undefined, StartupState>(IPC.casesStartupState, null, () => {
    const activeCaseId = manager.getActiveCaseId()
    if (pendingRecovery && pendingRecovery.caseId !== activeCaseId) {
      pendingRecovery = null
    }
    if (!activeCaseId) {
      return { snapshot: null, pendingRecoveryKey: null }
    }
    return {
      snapshot: manager.getSnapshot(),
      pendingRecoveryKey:
        pendingRecovery && pendingRecovery.caseId === activeCaseId
          ? pendingRecovery.recoveryKey
          : null
    }
  })

  handle<undefined, null>(IPC.casesConfirmRecoveryKey, null, () => {
    pendingRecovery = null
    return null
  })

  handle<undefined, CaseSnapshot>(IPC.caseSnapshot, null, () => manager.getSnapshot())

  handle<Gate0FormInput, CaseSnapshot>(IPC.gateSave, schemas.gateForm, (input) =>
    manager.saveGate0Form(input)
  )

  handle<Gate0DecisionInput, CaseSnapshot>(IPC.gateDecide, schemas.gateDecision, (input) =>
    manager.decideGate0(input)
  )

  handle<{ stepId: string }, CaseSnapshot>(IPC.stepsApprove, schemas.stepId, (input) =>
    manager.approveStep(input.stepId)
  )

  handle<{ stepId: string }, StepRunResult>(IPC.stepsRun, schemas.stepId, (input) =>
    manager.runStep(input.stepId, getDialogContext())
  )

  handle<{ stepId: string; reason: string }, CaseSnapshot>(
    IPC.stepsNotApplicable,
    schemas.stepNotApplicable,
    (input) => manager.markStepNotApplicable(input.stepId, input.reason)
  )

  handle<{ evidenceId?: string } | undefined, EvidenceVerifyResult[]>(
    IPC.evidenceVerify,
    schemas.evidenceVerify,
    (input) => manager.verifyEvidence(input?.evidenceId)
  )

  handle<{ evidenceId: string }, FileExportResult>(
    IPC.evidenceExport,
    schemas.evidenceExport,
    async (input) => {
      const win = getWindow()
      if (!win) return { canceled: true }
      const snapshot = manager.getSnapshot()
      const evidence = snapshot.evidence.find((item) => item.id === input.evidenceId)
      if (!evidence) {
        throw new CoreError('EVIDENCE_NOT_FOUND', 'Evidence wurde nicht gefunden.')
      }
      const defaultName = sanitizeExportFilename(evidence.originalName, `evidence-${evidence.id.slice(0, 8)}.bin`)
      const picked = await dialog.showSaveDialog(win, {
        title: 'Evidence exportieren (Klartext!)',
        defaultPath: defaultName,
        filters: [{ name: 'Alle Dateien', extensions: ['*'] }],
        properties: ['createDirectory', 'showOverwriteConfirmation']
      })
      if (picked.canceled || !picked.filePath) return { canceled: true }
      const result = await manager.exportEvidence(input.evidenceId, picked.filePath)
      return { canceled: false, path: result.path }
    }
  )

  handle<undefined, AuditVerifyResult>(IPC.auditVerify, null, () => manager.verifyAudit())

  handle<undefined, AuditExportResult>(IPC.auditExport, null, async () => {
    const win = getWindow()
    if (!win) return { canceled: true }
    const snapshot = manager.getSnapshot()
    const picked = await dialog.showSaveDialog(win, {
      title: 'Audit-Log exportieren (Klartext!)',
      defaultPath: `audit-${snapshot.header.caseId.slice(0, 8)}.json`,
      filters: [{ name: 'JSON', extensions: ['json'] }],
      properties: ['createDirectory', 'showOverwriteConfirmation']
    })
    if (picked.canceled || !picked.filePath) return { canceled: true }
    const result = await manager.exportAudit(picked.filePath)
    return {
      canceled: false,
      path: result.path,
      headHash: result.headHash,
      headSeq: result.headSeq
    }
  })

  handle<undefined, { markdown: string }>(IPC.reportPreview, null, () => ({
    markdown: manager.previewReport()
  }))

  handle<undefined, SkillDoc[]>(IPC.skillsList, null, () => listSkillDocs())
}

export function createCaseManager(casesDir: string): CaseManager {
  return new CaseManager({
    casesDir,
    protector: new ElectronSecretProtector()
  })
}
