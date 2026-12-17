import { promises as fsp, type Dirent } from 'node:fs'
import type { FileHandle } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { randomBytes, randomUUID } from 'node:crypto'
import type { Database, SqlJsStatic } from 'sql.js'
import type {
  ApprovalView,
  AuditEntryView,
  AuditSummary,
  AuditVerifyResult,
  BackupAnswer,
  CaseHeader,
  CaseSnapshot,
  CaseSummary,
  CreateCaseInput,
  CreateCaseResult,
  EvidenceVerifyResult,
  EvidenceView,
  Gate0DecisionInput,
  Gate0FormInput,
  Gate0State,
  PhaseView,
  StepRunResult,
  StepStatus,
  StepView,
  WorkflowMode,
  WorkflowView
} from '../shared/types'
import { CoreError } from './errors'
import { canonicalJson, sha256Hex } from './canonical'
import {
  DEK_BYTES,
  ENVELOPE_FORMAT_VERSION,
  aesGcmEncrypt,
  createKdfParams,
  decodeBase64Strict,
  deriveKekArgon2,
  deriveRecoveryKek,
  deriveSubkeys,
  envelopeAad,
  generateRecoveryKey,
  normalizeRecoveryKey,
  unwrapDek,
  validateKdfParams,
  validateWrappedKey,
  wrapDek,
  type KdfParams,
  type SecretProtector,
  type WrappedKey
} from './crypto'
import {
  AUDIT_GENESIS_HASH,
  allRows,
  appendAudit,
  createSchema,
  dbFileName,
  decryptDbSnapshot,
  firstRow,
  getSqlJs,
  parseDbGeneration,
  runSql,
  verifyAuditChain,
  type Row
} from './database'
import {
  WORKFLOW_DEFINITIONS,
  WORKFLOW_VERSION,
  STEP_PARAMS_HASH,
  findStepDefinition,
  stepDefinitionHash,
  type StepLocation,
  type WorkflowDefinition,
  type WorkflowDefinitionSnapshot,
  type WorkflowPhaseDefinition,
  type WorkflowStepDefinition
} from './workflow-definitions'
import {
  encryptEvidenceFile,
  exportEvidenceBlob,
  verifyEvidenceBlob,
  wrapEvidenceKey,
  unwrapEvidenceKey
} from './evidence'
import { generateReportMarkdown } from './report'
import { removeFileBestEffort, resolveSafeExportPath, writeFileAtomic } from './export-utils'

export { CoreError } from './errors'
export { sanitizeFileName } from './evidence'
export type { KdfParams, SecretProtector } from './crypto'

export interface StepRunContext {
  pickEvidenceFiles(): Promise<string[] | null>
  pickSavePath(options: {
    defaultPath: string
    filters: { name: string; extensions: string[] }[]
  }): Promise<string | null>
}

export interface CaseManagerOptions {
  casesDir: string
  protector?: SecretProtector
  kdfParams?: KdfParams
  actor?: string
  chunkSize?: number
  now?: () => Date
}

interface CaseMetaFile {
  formatVersion: 1
  caseId: string
  createdAt: string
  slots: {
    passphrase: { kdf: KdfParams; wrapped: WrappedKey }
    recovery: { salt: string; wrapped: WrappedKey }
    dpapi?: { data: string }
  }
}

interface ActiveSession {
  SQL: SqlJsStatic
  caseId: string
  caseDir: string
  createdAt: string
  meta: CaseMetaFile
  dek: Buffer
  dbKey: Buffer
  auditKey: Buffer
  evidenceWrapKey: Buffer
  db: Database
  gen: number
  lastSnapshot: Uint8Array
  lockStartedAt: string
  workflowDefs: WorkflowDefinitionSnapshot
}

interface ApprovalRow {
  id: string
  step_id: string
  definition_hash: string
  params_hash: string
  workflow_version: string
  approved_by: string
  approved_at: string
  consumed_at: string | null
  revoked_at: string | null
}

interface StepStateRow {
  step_id: string
  status: string
  not_applicable_reason: string | null
  last_run_at: string | null
  last_error: string | null
  updated_at: string
}

interface StepEvaluation {
  definitionHash: string
  status: StepStatus
  blockReason: string | null
  notApplicableReason: string | null
  approval: ApprovalView | null
  activeApproval: ApprovalRow | null
}

const CASE_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
const INTERRUPTED_MESSAGE = 'Unterbrochen – App wurde während der Ausführung beendet'
const MAX_TEXT_LENGTH = 5000
const MAX_TITLE_LENGTH = 200
const MAX_URL_SAFE = 64 * 1024 * 1024
const EXECUTABLE_KINDS = new Set(['evidence_import', 'audit_verify', 'report_export'])
const ALLOWED_STEP_KINDS = new Set([
  'gate',
  'evidence_import',
  'audit_verify',
  'report_export',
  'tool',
  'manual'
])

function defaultActor(): string {
  try {
    const username = os.userInfo().username
    if (typeof username === 'string' && username.trim().length > 0) return username
  } catch {
    /* fallthrough */
  }
  return 'Operator'
}

function validateCaseId(caseId: unknown): asserts caseId is string {
  if (typeof caseId !== 'string' || !CASE_ID_RE.test(caseId)) {
    throw new CoreError('INVALID_CASE_ID', 'Ungültige Fall-ID.')
  }
}

function pidIsAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return (err as NodeJS.ErrnoException).code !== 'ESRCH'
  }
}

function nullableString(value: unknown): string | null {
  return value === null || value === undefined ? null : String(value)
}

function safeErrorMessage(err: unknown): string {
  if (err instanceof CoreError) {
    const msg = err.message.length > 1000 ? err.message.slice(0, 1000) : err.message
    return msg
  }
  return 'Unerwarteter Fehler beim Ausführen des Schritts.'
}

function parseCaseMetaFile(raw: string, expectedCaseId: string): CaseMetaFile {
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    throw new CoreError('INVALID_CASE_META', 'Fall-Metadaten sind ungültig oder beschädigt.')
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new CoreError('INVALID_CASE_META', 'Fall-Metadaten sind ungültig oder beschädigt.')
  }
  const root = parsed as Record<string, unknown>
  if (root.formatVersion !== ENVELOPE_FORMAT_VERSION) {
    throw new CoreError('INVALID_CASE_META', 'Fall-Metadaten haben eine unbekannte Version.')
  }
  if (root.caseId !== expectedCaseId) {
    throw new CoreError('INVALID_CASE_META', 'Fall-ID in den Metadaten passt nicht zum Fallordner.')
  }
  if (typeof root.createdAt !== 'string' || Number.isNaN(Date.parse(root.createdAt))) {
    throw new CoreError('INVALID_CASE_META', 'Fall-Metadaten sind ungültig oder beschädigt.')
  }
  const slotsRaw = root.slots
  if (!slotsRaw || typeof slotsRaw !== 'object' || Array.isArray(slotsRaw)) {
    throw new CoreError('INVALID_CASE_META', 'Fall-Metadaten sind ungültig oder beschädigt.')
  }
  const slots = slotsRaw as Record<string, unknown>

  const passRaw = slots.passphrase
  if (!passRaw || typeof passRaw !== 'object' || Array.isArray(passRaw)) {
    throw new CoreError('INVALID_CASE_META', 'Fall-Metadaten sind ungültig oder beschädigt.')
  }
  const passRec = passRaw as Record<string, unknown>
  const kdf = validateKdfParams(passRec.kdf)
  const passWrapped = validateWrappedKey(passRec.wrapped, DEK_BYTES)

  const recRaw = slots.recovery
  if (!recRaw || typeof recRaw !== 'object' || Array.isArray(recRaw)) {
    throw new CoreError('INVALID_CASE_META', 'Fall-Metadaten sind ungültig oder beschädigt.')
  }
  const recRec = recRaw as Record<string, unknown>
  const recoverySalt = decodeBase64Strict(recRec.salt)
  if (!recoverySalt || recoverySalt.length < 16 || recoverySalt.length > 64) {
    throw new CoreError('INVALID_CASE_META', 'Fall-Metadaten sind ungültig oder beschädigt.')
  }
  const recWrapped = validateWrappedKey(recRec.wrapped, DEK_BYTES)

  let dpapi: { data: string } | undefined
  if (slots.dpapi !== undefined) {
    if (!slots.dpapi || typeof slots.dpapi !== 'object' || Array.isArray(slots.dpapi)) {
      throw new CoreError('INVALID_CASE_META', 'Fall-Metadaten sind ungültig oder beschädigt.')
    }
    const dp = slots.dpapi as Record<string, unknown>
    const data = decodeBase64Strict(dp.data)
    if (!data || data.length === 0) {
      throw new CoreError('INVALID_CASE_META', 'Fall-Metadaten sind ungültig oder beschädigt.')
    }
    dpapi = { data: dp.data as string }
  }

  return {
    formatVersion: 1,
    caseId: expectedCaseId,
    createdAt: root.createdAt,
    slots: {
      passphrase: { kdf, wrapped: passWrapped },
      recovery: { salt: recRec.salt as string, wrapped: recWrapped },
      ...(dpapi ? { dpapi } : {})
    }
  }
}

async function readCaseMetaFile(casesDir: string, caseId: string): Promise<CaseMetaFile> {
  const metaPath = path.join(casesDir, caseId, 'meta.json')
  let raw: string
  try {
    raw = await fsp.readFile(metaPath, 'utf8')
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    if (code === 'ENOENT' || code === 'ENOTDIR') {
      throw new CoreError('CASE_NOT_FOUND', 'Fall wurde nicht gefunden.')
    }
    throw new CoreError('CASE_NOT_FOUND', 'Fallordner konnte nicht gelesen werden.')
  }
  return parseCaseMetaFile(raw, caseId)
}

function validateWorkflowStep(raw: unknown, expectedPhaseId: string): WorkflowStepDefinition {
  const corrupt = (): never => {
    throw new CoreError('DB_CORRUPT', 'Workflow-Definition im Fall ist ungültig.')
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return corrupt()
  const r = raw as Record<string, unknown>
  if (
    typeof r.id !== 'string' ||
    typeof r.phaseId !== 'string' ||
    r.phaseId !== expectedPhaseId ||
    typeof r.title !== 'string' ||
    typeof r.description !== 'string' ||
    typeof r.tool !== 'string' ||
    (r.capability !== 'builtin' && r.capability !== 'planned') ||
    typeof r.kind !== 'string' ||
    !ALLOWED_STEP_KINDS.has(r.kind) ||
    typeof r.approvalRequired !== 'boolean' ||
    typeof r.requiresGate !== 'boolean' ||
    typeof r.allowNotApplicable !== 'boolean' ||
    (r.runbookId !== null && typeof r.runbookId !== 'string')
  ) {
    return corrupt()
  }
  return {
    id: r.id,
    phaseId: r.phaseId,
    title: r.title,
    description: r.description,
    tool: r.tool,
    capability: r.capability,
    kind: r.kind as WorkflowStepDefinition['kind'],
    approvalRequired: r.approvalRequired,
    requiresGate: r.requiresGate,
    allowNotApplicable: r.allowNotApplicable,
    runbookId: r.runbookId as string | null
  }
}

function validateWorkflowDefinition(raw: unknown, expectedMode: WorkflowMode): WorkflowDefinition {
  const corrupt = (): never => {
    throw new CoreError('DB_CORRUPT', 'Workflow-Definition im Fall ist ungültig.')
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return corrupt()
  const r = raw as Record<string, unknown>
  if (
    r.mode !== expectedMode ||
    typeof r.title !== 'string' ||
    typeof r.version !== 'string' ||
    !Array.isArray(r.phases)
  ) {
    return corrupt()
  }
  const phases: WorkflowPhaseDefinition[] = r.phases.map((pRaw: unknown) => {
    if (!pRaw || typeof pRaw !== 'object' || Array.isArray(pRaw)) return corrupt()
    const p = pRaw as Record<string, unknown>
    if (
      typeof p.id !== 'string' ||
      typeof p.title !== 'string' ||
      typeof p.subtitle !== 'string' ||
      !Array.isArray(p.steps)
    ) {
      return corrupt()
    }
    const steps = p.steps.map((sRaw: unknown) => validateWorkflowStep(sRaw, p.id as string))
    return { id: p.id, title: p.title, subtitle: p.subtitle, steps }
  })
  return { mode: expectedMode, title: r.title, version: r.version, phases }
}

function loadWorkflowDefinitions(db: Database): WorkflowDefinitionSnapshot {
  const row = firstRow(db, "SELECT value FROM case_meta WHERE key = 'workflow_definition'")
  if (!row) {
    throw new CoreError('DB_CORRUPT', 'Workflow-Definition fehlt im Fall.')
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(String(row.value))
  } catch {
    throw new CoreError('DB_CORRUPT', 'Workflow-Definition im Fall ist ungültig.')
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new CoreError('DB_CORRUPT', 'Workflow-Definition im Fall ist ungültig.')
  }
  const root = parsed as Record<string, unknown>
  return {
    ir: validateWorkflowDefinition(root.ir, 'ir'),
    hardening: validateWorkflowDefinition(root.hardening, 'hardening')
  }
}

function validateDbSchema(db: Database): void {
  const required = ['case_meta', 'gate0', 'step_states', 'approvals', 'evidence', 'audit_log']
  const rows = allRows(db, "SELECT name FROM sqlite_master WHERE type = 'table'")
  const names = new Set(rows.map((r) => String(r.name)))
  for (const table of required) {
    if (!names.has(table)) {
      throw new CoreError('DB_CORRUPT', 'Datenbank-Schema ist unvollständig oder beschädigt.')
    }
  }
  const triggerRows = allRows(
    db,
    "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_log'"
  )
  const triggers = new Set(triggerRows.map((r) => String(r.name)))
  if (!triggers.has('audit_log_no_update') || !triggers.has('audit_log_no_delete')) {
    throw new CoreError(
      'DB_CORRUPT',
      'Audit-Schutztrigger fehlen in der Datenbank. Die Fallakte wird nicht geöffnet.'
    )
  }
  const gate = firstRow(db, 'SELECT id FROM gate0 WHERE id = 1')
  if (!gate) {
    throw new CoreError('DB_CORRUPT', 'Gate-0-Daten fehlen in der Datenbank.')
  }
}

async function cleanTmpDirectory(caseDir: string): Promise<void> {
  const tmpDir = path.join(caseDir, 'tmp')
  try {
    await fsp.mkdir(tmpDir, { recursive: true })
  } catch {
    /* ignore */
  }
  let entries: string[]
  try {
    entries = await fsp.readdir(tmpDir)
  } catch {
    return
  }
  for (const entry of entries) {
    try {
      await fsp.rm(path.join(tmpDir, entry), { recursive: true, force: true })
    } catch {
      /* best effort */
    }
  }
}

async function writeMetaAtomic(caseDir: string, meta: CaseMetaFile): Promise<void> {
  const tmpDir = path.join(caseDir, 'tmp')
  const tmpPath = path.join(tmpDir, `meta-${randomBytes(6).toString('hex')}.tmp`)
  const metaPath = path.join(caseDir, 'meta.json')
  let handle: FileHandle | null = null
  let tmpExists = false
  try {
    handle = await fsp.open(tmpPath, 'wx', 0o600)
    tmpExists = true
    await handle.writeFile(`${JSON.stringify(meta, null, 2)}\n`, 'utf8')
    await handle.sync()
    await handle.close()
    handle = null
    await fsp.rename(tmpPath, metaPath)
    tmpExists = false
  } catch {
    if (handle) {
      try {
        await handle.close()
      } catch {
        /* ignore */
      }
    }
    if (tmpExists) {
      try {
        await fsp.unlink(tmpPath)
      } catch {
        /* ignore */
      }
    }
    throw new CoreError('CASE_CREATE_FAILED', 'Fallordner konnte nicht angelegt werden.')
  }
}

function insertCaseMeta(db: Database, key: string, value: string): void {
  runSql(db, 'INSERT INTO case_meta (key, value) VALUES (?, ?)', [key, value])
}

function rowToApproval(row: Row): ApprovalRow {
  return {
    id: String(row.id),
    step_id: String(row.step_id),
    definition_hash: String(row.definition_hash),
    params_hash: String(row.params_hash),
    workflow_version: String(row.workflow_version),
    approved_by: String(row.approved_by),
    approved_at: String(row.approved_at),
    consumed_at: nullableString(row.consumed_at),
    revoked_at: nullableString(row.revoked_at)
  }
}

function rowToStepState(row: Row): StepStateRow {
  return {
    step_id: String(row.step_id),
    status: String(row.status),
    not_applicable_reason: nullableString(row.not_applicable_reason),
    last_run_at: nullableString(row.last_run_at),
    last_error: nullableString(row.last_error),
    updated_at: String(row.updated_at)
  }
}

function rowToAuditEntry(row: Row): AuditEntryView {
  let details: unknown
  try {
    details = JSON.parse(String(row.details_json))
  } catch {
    throw new CoreError('DB_CORRUPT', 'Audit-Log enthält ungültige Details.')
  }
  return {
    seq: Number(row.seq),
    ts: String(row.ts),
    actor: String(row.actor),
    action: String(row.action),
    entityType: nullableString(row.entity_type),
    entityId: nullableString(row.entity_id),
    details,
    prevHash: String(row.prev_hash),
    hash: String(row.hash)
  }
}

function readGate0(db: Database): Gate0State {
  const row = firstRow(db, 'SELECT * FROM gate0 WHERE id = 1')
  if (!row) throw new CoreError('DB_CORRUPT', 'Gate-0-Daten fehlen.')
  const decision = String(row.decision)
  if (
    decision !== 'open' &&
    decision !== 'approved' &&
    decision !== 'approved_with_conditions' &&
    decision !== 'rejected'
  ) {
    throw new CoreError('DB_CORRUPT', 'Gate-0-Entscheidung ist ungültig.')
  }
  const backup = String(row.backup_before_access)
  if (backup !== '' && backup !== 'yes' && backup !== 'no' && backup !== 'unknown') {
    throw new CoreError('DB_CORRUPT', 'Gate-0-Backup-Antwort ist ungültig.')
  }
  return {
    scopeDescription: String(row.scope_description ?? ''),
    authorizer: String(row.authorizer ?? ''),
    authorizationConfirmed: Number(row.authorization_confirmed) === 1,
    authorizationEvidence: String(row.authorization_evidence ?? ''),
    backupBeforeAccess: backup,
    backupEvidence: String(row.backup_evidence ?? ''),
    decision,
    conditions: String(row.conditions ?? ''),
    decidedAt: nullableString(row.decided_at),
    decidedBy: nullableString(row.decided_by),
    updatedAt: nullableString(row.updated_at)
  }
}

function readAuditSummary(db: Database): AuditSummary {
  const countRow = firstRow(db, 'SELECT COUNT(*) AS c FROM audit_log')
  const count = Number(countRow?.c ?? 0)
  const head = firstRow(db, 'SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1')
  const headSeq = head ? Number(head.seq) : 0
  const headHash = head ? String(head.hash) : AUDIT_GENESIS_HASH
  const rows = allRows(db, 'SELECT * FROM audit_log ORDER BY seq DESC LIMIT 100')
  return {
    count,
    headSeq,
    headHash,
    recent: rows.map(rowToAuditEntry)
  }
}

function limitText(value: unknown, fieldName: string): string {
  if (typeof value !== 'string') {
    throw new CoreError('INVALID_INPUT', `Feld ${fieldName} muss eine Zeichenkette sein.`)
  }
  const trimmed = value.trim()
  if (trimmed.length > MAX_TEXT_LENGTH) {
    throw new CoreError('INVALID_INPUT', `Feld ${fieldName} überschreitet die Maximallänge.`)
  }
  return trimmed
}

export class CaseManager {
  readonly casesDir: string
  private readonly protector?: SecretProtector
  private readonly kdfOverride?: KdfParams
  private readonly actor: string
  private readonly chunkSize: number
  private readonly now: () => Date
  private active: ActiveSession | null = null
  private transitioning = false
  private queue: Promise<void> = Promise.resolve()

  constructor(options: CaseManagerOptions) {
    if (!options || typeof options.casesDir !== 'string' || options.casesDir.trim().length === 0) {
      throw new CoreError('INVALID_INPUT', 'casesDir fehlt.')
    }
    this.casesDir = path.resolve(options.casesDir)
    this.protector = options.protector
    this.kdfOverride = options.kdfParams
    this.actor =
      typeof options.actor === 'string' && options.actor.trim().length > 0
        ? options.actor
        : defaultActor()
    const chunkSize = options.chunkSize ?? 1024 * 1024
    if (!Number.isInteger(chunkSize) || chunkSize < 1 || chunkSize > MAX_URL_SAFE) {
      throw new CoreError('INVALID_INPUT', 'Ungültige Chunk-Größe.')
    }
    this.chunkSize = chunkSize
    if (options.now !== undefined && typeof options.now !== 'function') {
      throw new CoreError('INVALID_INPUT', 'now muss eine Funktion sein.')
    }
    this.now = options.now ?? (() => new Date())
  }

  private nowIso(): string {
    return this.now().toISOString()
  }

  private requireActive(): ActiveSession {
    if (!this.active) throw new CoreError('NO_ACTIVE_CASE', 'Kein Fall entsperrt.')
    return this.active
  }

  private enqueue<T>(task: () => Promise<T> | T): Promise<T> {
    const run = this.queue.then(() => task())
    this.queue = run.then(
      () => undefined,
      () => undefined
    )
    return run
  }

  private reloadSessionSnapshot(session: ActiveSession): void {
    try {
      session.db.close()
    } catch {
      /* ignore */
    }
    session.db = new session.SQL.Database(session.lastSnapshot)
  }

  private async writeSnapshot(session: ActiveSession, plainBytes: Uint8Array): Promise<void> {
    const nextGen = session.gen + 1
    const aad = Buffer.from(`secops-db-v1|${session.caseId}|${nextGen}`, 'utf8')
    const nonce = randomBytes(12)
    const { ciphertext, tag } = aesGcmEncrypt(
      session.dbKey,
      nonce,
      Buffer.from(plainBytes),
      aad
    )
    const blob = Buffer.concat([nonce, ciphertext, tag])
    const tmpDir = path.join(session.caseDir, 'tmp')
    const dbDir = path.join(session.caseDir, 'db')
    const tmpPath = path.join(tmpDir, `db-${nextGen}-${randomBytes(6).toString('hex')}.tmp`)
    const finalPath = path.join(dbDir, dbFileName(nextGen))
    let handle: FileHandle | null = null
    let tmpExists = false
    try {
      await fsp.mkdir(tmpDir, { recursive: true })
      await fsp.mkdir(dbDir, { recursive: true })
      handle = await fsp.open(tmpPath, 'wx', 0o600)
      tmpExists = true
      await handle.writeFile(blob)
      await handle.sync()
      await handle.close()
      handle = null
      await fsp.rename(tmpPath, finalPath)
      tmpExists = false
    } catch {
      if (handle) {
        try {
          await handle.close()
        } catch {
          /* ignore */
        }
      }
      if (tmpExists) {
        try {
          await fsp.unlink(tmpPath)
        } catch {
          /* ignore */
        }
      }
      throw new CoreError('DB_SAVE_FAILED', 'Fallakte konnte nicht gespeichert werden.')
    }
    session.gen = nextGen
    session.lastSnapshot = Buffer.from(plainBytes)
    // Alte Generationen bis auf die letzten drei (aktuell + 2 vorherige) aufräumen.
    try {
      const files = await fsp.readdir(dbDir)
      const gens = files
        .map(parseDbGeneration)
        .filter((g): g is number => g !== null)
        .sort((a, b) => a - b)
      const keep = new Set(gens.slice(-3))
      for (const gen of gens) {
        if (!keep.has(gen)) {
          try {
            await fsp.unlink(path.join(dbDir, dbFileName(gen)))
          } catch {
            /* best effort */
          }
        }
      }
    } catch {
      /* best effort */
    }
  }

  private async runTransaction<T>(
    session: ActiveSession,
    fn: (session: ActiveSession) => T | Promise<T>
  ): Promise<T> {
    const db = session.db
    let result: T
    db.run('BEGIN')
    try {
      result = await fn(session)
      db.run('COMMIT')
    } catch (err) {
      try {
        db.run('ROLLBACK')
      } catch {
        /* ignore */
      }
      this.reloadSessionSnapshot(session)
      throw err
    }
    try {
      const plain = Buffer.from(session.db.export())
      await this.writeSnapshot(session, plain)
    } catch (err) {
      this.reloadSessionSnapshot(session)
      throw err
    }
    return result
  }

  private async mutateSession<T>(
    session: ActiveSession,
    fn: (session: ActiveSession) => T | Promise<T>,
    requireActive = true
  ): Promise<T> {
    return this.enqueue(async () => {
      if (requireActive && this.active !== session) {
        throw new CoreError('NO_ACTIVE_CASE', 'Kein Fall entsperrt.')
      }
      return this.runTransaction(session, fn)
    })
  }

  private async mutateActive<T>(fn: (session: ActiveSession) => T | Promise<T>): Promise<T> {
    const session = this.requireActive()
    return this.mutateSession(session, fn, true)
  }

  private async acquireCaseLock(caseDir: string): Promise<string> {
    const lockPath = path.join(caseDir, '.lock')
    const tmpDir = path.join(caseDir, 'tmp')
    const startedAt = this.nowIso()
    const content = JSON.stringify({ pid: process.pid, startedAt })
    for (let attempt = 0; attempt < 4; attempt++) {
      const tmpPath = path.join(
        tmpDir,
        `.lock-${process.pid}-${randomBytes(6).toString('hex')}.tmp`
      )
      try {
        await fsp.mkdir(tmpDir, { recursive: true })
        await fsp.writeFile(tmpPath, content, { encoding: 'utf8', flag: 'wx', mode: 0o600 })
      } catch {
        throw new CoreError('CASE_LOCKED', 'Fallordner konnte nicht gesperrt werden.')
      }
      let created = false
      try {
        // Hardlink ist atomar: Der Lockinhalt steht vollständig fest, bevor .lock
        // existiert; EEXIST bedeutet, dass bereits ein Lock vorhanden ist. So
        // entstehen durch einen Absturz keine halb geschriebenen Lockfiles.
        await fsp.link(tmpPath, lockPath)
        created = true
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code
        if (code !== 'EEXIST') {
          throw new CoreError('CASE_LOCKED', 'Fallordner konnte nicht gesperrt werden.')
        }
      } finally {
        try {
          await fsp.unlink(tmpPath)
        } catch {
          /* ignore */
        }
      }
      if (created) return startedAt

      let rawLock: string | null = null
      let existing: unknown = null
      try {
        rawLock = await fsp.readFile(lockPath, 'utf8')
      } catch {
        rawLock = null
      }
      if (rawLock !== null) {
        try {
          existing = JSON.parse(rawLock)
        } catch {
          existing = null
        }
      }
      const pid =
        existing && typeof existing === 'object' && !Array.isArray(existing)
          ? (existing as Record<string, unknown>).pid
          : undefined
      if (typeof pid === 'number' && Number.isInteger(pid) && pid > 0 && pidIsAlive(pid)) {
        throw new CoreError('CASE_LOCKED', 'Fall ist bereits geöffnet (Lockfile vorhanden).')
      }
      // Stale, leeres oder korruptes Lockfile entfernen und erneut versuchen.
      // Vor dem Unlink nochmals prüfen, ob sich der Rohinhalt nicht geändert hat
      // (verkleinert das Rennen zweier Prozesse beim Stale-Cleanup). Das bleibt
      // unter Windows Best-Effort: ohne atomares Compare-and-Delete sowie wegen
      // möglicher PID-Wiederverwendung ist ein Rest-Rennen nicht ausgeschlossen.
      try {
        const again = await fsp.readFile(lockPath, 'utf8')
        if (rawLock !== null && again === rawLock) {
          await fsp.unlink(lockPath)
        }
      } catch {
        /* ignore */
      }
    }
    throw new CoreError('CASE_LOCKED', 'Fallordner konnte nicht gesperrt werden.')
  }

  private async releaseCaseLock(lock: { caseDir: string; lockStartedAt: string }): Promise<void> {
    // Best-Effort: Es wird nur das eigene Lockfile entfernt. Unter Windows kann ein
    // hart beendeter Prozess ein Lockfile hinterlassen; acquireCaseLock räumt es
    // über die PID-Prüfung als Stale-Lock auf.
    const lockPath = path.join(lock.caseDir, '.lock')
    try {
      const raw = await fsp.readFile(lockPath, 'utf8')
      const parsed = JSON.parse(raw) as Record<string, unknown>
      if (parsed.pid === process.pid && parsed.startedAt === lock.lockStartedAt) {
        await fsp.unlink(lockPath)
      }
    } catch {
      /* ignore */
    }
  }

  async listCases(): Promise<CaseSummary[]> {
    let entries: Dirent[]
    try {
      entries = await fsp.readdir(this.casesDir, { withFileTypes: true })
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return []
      throw new CoreError('CASE_LIST_FAILED', 'Fallliste konnte nicht gelesen werden.')
    }
    const out: CaseSummary[] = []
    for (const entry of entries) {
      if (!entry.isDirectory() || !CASE_ID_RE.test(entry.name)) continue
      const caseId = entry.name
      try {
        const meta = await readCaseMetaFile(this.casesDir, caseId)
        out.push({
          caseId,
          createdAt: meta.createdAt,
          unlocked: this.active?.caseId === caseId,
          hasDpapiSlot: Boolean(meta.slots.dpapi)
        })
      } catch {
        // Fremde oder beschädigte Ordner werden in der Liste übersprungen.
      }
    }
    out.sort(
      (a, b) => b.createdAt.localeCompare(a.createdAt) || a.caseId.localeCompare(b.caseId)
    )
    return out
  }

  async createCase(input: CreateCaseInput): Promise<CreateCaseResult> {
    if (this.active || this.transitioning) {
      throw new CoreError('CASE_ACTIVE', 'Es ist bereits ein Fall aktiv. Bitte zuerst sperren.')
    }
    this.transitioning = true
    let caseDir: string | null = null
    let folderCreated = false
    let lockStartedAt: string | null = null
    let standaloneDb: Database | null = null
    let createdSession: ActiveSession | null = null
    try {
      if (!input || typeof input !== 'object') {
        throw new CoreError('INVALID_INPUT', 'Eingaben fehlen.')
      }
      if (
        typeof input.title !== 'string' ||
        typeof input.customer !== 'string' ||
        typeof input.passphrase !== 'string' ||
        typeof input.enableDpapi !== 'boolean'
      ) {
        throw new CoreError('INVALID_INPUT', 'Ungültige Eingaben.')
      }
      const title = input.title.trim()
      const customer = input.customer.trim()
      if (title.length === 0 || title.length > MAX_TITLE_LENGTH) {
        throw new CoreError(
          'INVALID_INPUT',
          'Titel darf nicht leer sein und maximal 200 Zeichen lang.'
        )
      }
      if (customer.length === 0 || customer.length > MAX_TITLE_LENGTH) {
        throw new CoreError(
          'INVALID_INPUT',
          'Kunde darf nicht leer sein und maximal 200 Zeichen lang.'
        )
      }
      if (input.passphrase.length < 12) {
        throw new CoreError('WEAK_PASSPHRASE', 'Passphrase muss mindestens 12 Zeichen lang sein.')
      }

      const kdf = createKdfParams(this.kdfOverride)
      const dek = randomBytes(DEK_BYTES)
      let dpapiSlot: { data: string } | undefined
      if (input.enableDpapi) {
        if (!this.protector || !this.protector.isAvailable()) {
          throw new CoreError('DPAPI_UNAVAILABLE', 'DPAPI ist nicht verfügbar.')
        }
        let protectedData: Buffer
        try {
          protectedData = this.protector.protect(dek.toString('base64'))
        } catch {
          throw new CoreError('DPAPI_UNAVAILABLE', 'DPAPI-Schutz fehlgeschlagen.')
        }
        if (!Buffer.isBuffer(protectedData)) {
          throw new CoreError('DPAPI_UNAVAILABLE', 'DPAPI-Schutz fehlgeschlagen.')
        }
        dpapiSlot = { data: protectedData.toString('base64') }
      }

      const recovery = generateRecoveryKey()
      const caseId = randomUUID()
      const passKek = deriveKekArgon2(input.passphrase, kdf)
      const wrappedPass = wrapDek(
        passKek,
        dek,
        envelopeAad(ENVELOPE_FORMAT_VERSION, caseId, 'passphrase')
      )
      const recoverySalt = randomBytes(16)
      const recoveryKek = deriveRecoveryKek(recovery.bytes, recoverySalt)
      const wrappedRecovery = wrapDek(
        recoveryKek,
        dek,
        envelopeAad(ENVELOPE_FORMAT_VERSION, caseId, 'recovery')
      )
      const createdAt = this.nowIso()
      const meta: CaseMetaFile = {
        formatVersion: 1,
        caseId,
        createdAt,
        slots: {
          passphrase: { kdf, wrapped: wrappedPass },
          recovery: { salt: recoverySalt.toString('base64'), wrapped: wrappedRecovery },
          ...(dpapiSlot ? { dpapi: dpapiSlot } : {})
        }
      }

      await fsp.mkdir(this.casesDir, { recursive: true })
      caseDir = path.join(this.casesDir, caseId)
      await fsp.mkdir(caseDir)
      folderCreated = true
      await fsp.mkdir(path.join(caseDir, 'db'))
      await fsp.mkdir(path.join(caseDir, 'blobs'))
      await fsp.mkdir(path.join(caseDir, 'tmp'))
      lockStartedAt = await this.acquireCaseLock(caseDir)
      await writeMetaAtomic(caseDir, meta)

      const SQL = await getSqlJs()
      const db = new SQL.Database()
      standaloneDb = db
      createSchema(db)
      const subkeys = deriveSubkeys(dek, caseId)
      db.run('BEGIN')
      try {
        insertCaseMeta(db, 'title', title)
        insertCaseMeta(db, 'customer', customer)
        insertCaseMeta(db, 'created_at', createdAt)
        insertCaseMeta(db, 'workflow_version', WORKFLOW_VERSION)
        insertCaseMeta(db, 'workflow_definition', canonicalJson(WORKFLOW_DEFINITIONS))
        runSql(
          db,
          `INSERT INTO gate0 (
             id, scope_description, authorizer, authorization_confirmed, authorization_evidence,
             backup_before_access, backup_evidence, decision, conditions, decided_at, decided_by, updated_at
           ) VALUES (1, '', '', 0, '', '', '', 'open', '', NULL, NULL, NULL)`
        )
        appendAudit(db, subkeys.auditKey, {
          ts: createdAt,
          actor: this.actor,
          action: 'case.created',
          entityType: 'case',
          entityId: caseId,
          details: { workflowVersion: WORKFLOW_VERSION }
        })
        db.run('COMMIT')
      } catch (err) {
        try {
          db.run('ROLLBACK')
        } catch {
          /* ignore */
        }
        throw err
      }
      const workflowDefs = loadWorkflowDefinitions(db)
      const plain = Buffer.from(db.export())
      const session: ActiveSession = {
        SQL,
        caseId,
        caseDir,
        createdAt,
        meta,
        dek,
        dbKey: subkeys.dbKey,
        auditKey: subkeys.auditKey,
        evidenceWrapKey: subkeys.evidenceWrapKey,
        db,
        gen: 0,
        lastSnapshot: Buffer.alloc(0),
        lockStartedAt,
        workflowDefs
      }
      standaloneDb = null
      createdSession = session
      await this.writeSnapshot(session, plain)
      const snapshot = this.buildSnapshot(session)
      this.active = session
      createdSession = null
      return { caseId, recoveryKey: recovery.display, snapshot }
    } catch (err) {
      if (standaloneDb) {
        try {
          standaloneDb.close()
        } catch {
          /* ignore */
        }
      }
      if (createdSession) {
        try {
          createdSession.db.close()
        } catch {
          /* ignore */
        }
        if (this.active === createdSession) this.active = null
      }
      if (caseDir && lockStartedAt) {
        await this.releaseCaseLock({ caseDir, lockStartedAt })
      }
      if (caseDir && folderCreated) {
        try {
          await fsp.rm(caseDir, { recursive: true, force: true })
        } catch {
          /* ignore */
        }
      }
      throw err
    } finally {
      this.transitioning = false
    }
  }

  private async openLocked(
    caseId: string,
    meta: CaseMetaFile,
    unlock: () => Promise<Buffer> | Buffer,
    method: 'passphrase' | 'recovery' | 'dpapi'
  ): Promise<CaseSnapshot> {
    const caseDir = path.join(this.casesDir, caseId)
    let lockStartedAt: string | null = null
    let standaloneDb: Database | null = null
    let session: ActiveSession | null = null
    try {
      lockStartedAt = await this.acquireCaseLock(caseDir)
      const dek = await unlock()
      const subkeys = deriveSubkeys(dek, caseId)
      const SQL = await getSqlJs()
      await cleanTmpDirectory(caseDir)
      const dbDir = path.join(caseDir, 'db')
      let dbFiles: string[]
      try {
        dbFiles = await fsp.readdir(dbDir)
      } catch {
        throw new CoreError('DB_CORRUPT', 'Datenbank-Verzeichnis fehlt oder ist nicht lesbar.')
      }
      const gens = dbFiles
        .map(parseDbGeneration)
        .filter((g): g is number => g !== null)
      if (gens.length === 0) {
        throw new CoreError('DB_CORRUPT', 'Keine Datenbank-Generation vorhanden.')
      }
      const highest = Math.max(...gens)
      let blob: Buffer
      try {
        blob = await fsp.readFile(path.join(dbDir, dbFileName(highest)))
      } catch {
        throw new CoreError('DB_CORRUPT', 'Höchste Datenbank-Generation ist nicht lesbar.')
      }
      const plain = decryptDbSnapshot(blob, subkeys.dbKey, caseId, highest)
      let db: Database
      try {
        db = new SQL.Database(plain)
      } catch {
        throw new CoreError('DB_CORRUPT', 'Datenbank konnte nicht geladen werden.')
      }
      standaloneDb = db
      validateDbSchema(db)
      const workflowDefs = loadWorkflowDefinitions(db)
      const s: ActiveSession = {
        SQL,
        caseId,
        caseDir,
        createdAt: meta.createdAt,
        meta,
        dek,
        dbKey: subkeys.dbKey,
        auditKey: subkeys.auditKey,
        evidenceWrapKey: subkeys.evidenceWrapKey,
        db,
        gen: highest,
        lastSnapshot: Buffer.from(plain),
        lockStartedAt,
        workflowDefs
      }
      standaloneDb = null
      session = s
      await this.mutateSession(
        s,
        async () => {
          await this.runOpenCleanup(s, method)
        },
        false
      )
      const snapshot = this.buildSnapshot(s)
      this.active = s
      session = null
      return snapshot
    } catch (err) {
      if (standaloneDb) {
        try {
          standaloneDb.close()
        } catch {
          /* ignore */
        }
      }
      if (session) {
        try {
          session.db.close()
        } catch {
          /* ignore */
        }
      }
      if (lockStartedAt) {
        await this.releaseCaseLock({ caseDir, lockStartedAt })
      }
      throw err
    }
  }

  private async runOpenCleanup(
    session: ActiveSession,
    method: 'passphrase' | 'recovery' | 'dpapi'
  ): Promise<void> {
    const db = session.db
    const blobsDir = path.join(session.caseDir, 'blobs')
    let blobEntries: string[] = []
    try {
      blobEntries = await fsp.readdir(blobsDir)
    } catch {
      blobEntries = []
    }
    const referenced = new Set(
      allRows(db, 'SELECT blob_name FROM evidence').map((r) => String(r.blob_name))
    )
    let removed = 0
    for (const name of blobEntries) {
      if (!name.endsWith('.bin') || referenced.has(name)) continue
      const full = path.join(blobsDir, name)
      try {
        const stat = await fsp.lstat(full)
        if (stat.isFile() || stat.isSymbolicLink()) {
          await fsp.rm(full, { force: true })
          removed++
        }
      } catch {
        /* best effort */
      }
    }
    if (removed > 0) {
      appendAudit(db, session.auditKey, {
        ts: this.nowIso(),
        actor: this.actor,
        action: 'evidence.orphan_removed',
        entityType: 'evidence',
        entityId: null,
        details: { count: removed }
      })
    }
    const running = allRows(db, "SELECT step_id FROM step_states WHERE status = 'running'")
    for (const row of running) {
      const stepId = String(row.step_id)
      const ts = this.nowIso()
      runSql(
        db,
        "UPDATE step_states SET status = 'failed', last_error = ?, updated_at = ? WHERE step_id = ? AND status = 'running'",
        [INTERRUPTED_MESSAGE, ts, stepId]
      )
      appendAudit(db, session.auditKey, {
        ts,
        actor: this.actor,
        action: 'step.interrupted',
        entityType: 'step',
        entityId: stepId,
        details: { previousStatus: 'running' }
      })
    }
    appendAudit(db, session.auditKey, {
      ts: this.nowIso(),
      actor: this.actor,
      action: 'case.unlocked',
      entityType: 'case',
      entityId: session.caseId,
      details: { method }
    })
  }

  async openWithPassphrase(caseId: string, passphrase: string): Promise<CaseSnapshot> {
    if (this.active || this.transitioning) {
      throw new CoreError('CASE_ACTIVE', 'Es ist bereits ein Fall aktiv. Bitte zuerst sperren.')
    }
    this.transitioning = true
    try {
      validateCaseId(caseId)
      const meta = await readCaseMetaFile(this.casesDir, caseId)
      if (typeof passphrase !== 'string') {
        throw new CoreError('UNLOCK_FAILED', 'Passphrase falsch oder Schlüsselmaterial beschädigt.')
      }
      return await this.openLocked(
        caseId,
        meta,
        () => {
          const kek = deriveKekArgon2(passphrase, meta.slots.passphrase.kdf)
          return unwrapDek(
            kek,
            meta.slots.passphrase.wrapped,
            envelopeAad(meta.formatVersion, meta.caseId, 'passphrase'),
            'Passphrase falsch oder Schlüsselmaterial beschädigt.'
          )
        },
        'passphrase'
      )
    } finally {
      this.transitioning = false
    }
  }

  async openWithRecovery(caseId: string, recoveryKey: string): Promise<CaseSnapshot> {
    if (this.active || this.transitioning) {
      throw new CoreError('CASE_ACTIVE', 'Es ist bereits ein Fall aktiv. Bitte zuerst sperren.')
    }
    this.transitioning = true
    try {
      validateCaseId(caseId)
      const meta = await readCaseMetaFile(this.casesDir, caseId)
      const recoveryBytes = normalizeRecoveryKey(recoveryKey)
      const recoverySalt = decodeBase64Strict(meta.slots.recovery.salt)
      if (!recoverySalt) {
        throw new CoreError('INVALID_CASE_META', 'Fall-Metadaten sind ungültig oder beschädigt.')
      }
      return await this.openLocked(
        caseId,
        meta,
        () => {
          const kek = deriveRecoveryKek(recoveryBytes, recoverySalt)
          return unwrapDek(
            kek,
            meta.slots.recovery.wrapped,
            envelopeAad(meta.formatVersion, meta.caseId, 'recovery'),
            'Recovery-Key falsch oder Schlüsselmaterial beschädigt.'
          )
        },
        'recovery'
      )
    } finally {
      this.transitioning = false
    }
  }

  async openWithDpapi(caseId: string): Promise<CaseSnapshot> {
    if (this.active || this.transitioning) {
      throw new CoreError('CASE_ACTIVE', 'Es ist bereits ein Fall aktiv. Bitte zuerst sperren.')
    }
    this.transitioning = true
    try {
      validateCaseId(caseId)
      const meta = await readCaseMetaFile(this.casesDir, caseId)
      let available = false
      try {
        available = Boolean(this.protector && this.protector.isAvailable())
      } catch {
        available = false
      }
      if (!this.protector || !available) {
        throw new CoreError('DPAPI_UNAVAILABLE', 'DPAPI ist nicht verfügbar.')
      }
      const dpapiSlot = meta.slots.dpapi
      if (!dpapiSlot) {
        throw new CoreError('DPAPI_UNAVAILABLE', 'Für diesen Fall ist kein DPAPI-Slot vorhanden.')
      }
      const protector = this.protector
      return await this.openLocked(
        caseId,
        meta,
        () => {
          let plain: string
          try {
            plain = protector.unprotect(Buffer.from(dpapiSlot.data, 'base64'))
          } catch {
            throw new CoreError('UNLOCK_FAILED', 'DPAPI-Entsperrung fehlgeschlagen.')
          }
          if (typeof plain !== 'string') {
            throw new CoreError('UNLOCK_FAILED', 'DPAPI-Entsperrung fehlgeschlagen.')
          }
          const dek = decodeBase64Strict(plain)
          if (!dek || dek.length !== DEK_BYTES) {
            throw new CoreError('UNLOCK_FAILED', 'DPAPI-Entsperrung fehlgeschlagen.')
          }
          return dek
        },
        'dpapi'
      )
    } finally {
      this.transitioning = false
    }
  }

  async lock(): Promise<void> {
    return this.enqueue(async () => {
      const session = this.active
      if (!session) return
      this.active = null
      try {
        session.db.close()
      } catch {
        /* ignore */
      }
      await this.releaseCaseLock(session)
      session.dek.fill(0)
      session.dbKey.fill(0)
      session.auditKey.fill(0)
      session.evidenceWrapKey.fill(0)
    })
  }

  async deleteCase(caseId: string, confirmation: string): Promise<void> {
    validateCaseId(caseId)
    if (this.active?.caseId === caseId) {
      throw new CoreError('CASE_ACTIVE', 'Aktiver Fall kann nicht gelöscht werden. Bitte zuerst sperren.')
    }
    if (confirmation !== caseId) {
      throw new CoreError(
        'CONFIRMATION_MISMATCH',
        'Bestätigung stimmt nicht mit der Fall-ID überein.'
      )
    }
    const caseDir = path.join(this.casesDir, caseId)
    let stat
    try {
      stat = await fsp.stat(caseDir)
    } catch {
      throw new CoreError('CASE_NOT_FOUND', 'Fall wurde nicht gefunden.')
    }
    if (!stat.isDirectory()) {
      throw new CoreError('CASE_NOT_FOUND', 'Fall wurde nicht gefunden.')
    }
    try {
      const lockRaw = await fsp.readFile(path.join(caseDir, '.lock'), 'utf8')
      const parsed = JSON.parse(lockRaw) as Record<string, unknown>
      if (
        typeof parsed.pid === 'number' &&
        Number.isInteger(parsed.pid) &&
        parsed.pid > 0 &&
        pidIsAlive(parsed.pid)
      ) {
        throw new CoreError('CASE_LOCKED', 'Fall ist noch geöffnet und kann nicht gelöscht werden.')
      }
    } catch (err) {
      if (err instanceof CoreError) throw err
      /* kein/ungültiges Lockfile: Löschen erlaubt */
    }
    try {
      await fsp.rm(caseDir, { recursive: true, force: true })
    } catch {
      throw new CoreError('DELETE_FAILED', 'Fall konnte nicht gelöscht werden.')
    }
  }

  getActiveCaseId(): string | null {
    return this.active ? this.active.caseId : null
  }

  private readCaseMetaMap(db: Database): Map<string, string> {
    const map = new Map<string, string>()
    for (const row of allRows(db, 'SELECT key, value FROM case_meta')) {
      map.set(String(row.key), String(row.value))
    }
    return map
  }

  private evaluateStep(
    session: ActiveSession,
    stepDef: WorkflowStepDefinition,
    workflow: WorkflowDefinition,
    gateDecision: Gate0State['decision'],
    state: StepStateRow | null,
    approvalRows: ApprovalRow[]
  ): StepEvaluation {
    const definitionHash = stepDefinitionHash(stepDef)
    const matchingApprovals = approvalRows.filter(
      (r) =>
        r.revoked_at === null &&
        r.definition_hash === definitionHash &&
        r.params_hash === STEP_PARAMS_HASH &&
        r.workflow_version === workflow.version
    )
    const activeApproval =
      matchingApprovals.find((r) => r.consumed_at === null) ?? null
    const visibleRow = activeApproval ?? matchingApprovals[0] ?? null
    const approvalView: ApprovalView | null = visibleRow
      ? {
          id: visibleRow.id,
          stepId: visibleRow.step_id,
          approvedAt: visibleRow.approved_at,
          approvedBy: visibleRow.approved_by,
          definitionHash: visibleRow.definition_hash,
          paramsHash: visibleRow.params_hash,
          workflowVersion: visibleRow.workflow_version,
          consumedAt: visibleRow.consumed_at,
          revokedAt: visibleRow.revoked_at
        }
      : null

    let status: StepStatus
    let blockReason: string | null = null
    const gateApproved =
      gateDecision === 'approved' || gateDecision === 'approved_with_conditions'
    if (stepDef.capability === 'planned') {
      status = 'blocked'
      blockReason = 'capability_planned'
    } else if (stepDef.kind === 'gate') {
      if (gateDecision === 'open') {
        status = 'ready'
      } else if (gateDecision === 'rejected') {
        status = 'blocked'
        blockReason = 'gate_rejected'
      } else {
        status = 'succeeded'
      }
    } else if (stepDef.requiresGate && !gateApproved) {
      status = 'blocked'
      blockReason = gateDecision === 'rejected' ? 'gate_rejected' : 'gate0'
    } else {
      const stored = state?.status ?? null
      if (stored === 'running') status = 'running'
      else if (stored === 'not_applicable') status = 'not_applicable'
      else if (activeApproval) status = 'approved'
      else if (stored === 'succeeded') status = 'succeeded'
      else if (stored === 'failed') status = 'failed'
      else status = 'ready'
    }
    const isGate = stepDef.kind === 'gate'
    const showApproval = stepDef.capability === 'planned' || isGate ? null : approvalView
    const notApplicableReason =
      status === 'not_applicable' ? (state?.not_applicable_reason ?? null) : null
    void session
    return {
      definitionHash,
      status,
      blockReason,
      notApplicableReason,
      approval: showApproval,
      activeApproval: stepDef.capability === 'planned' || isGate ? null : activeApproval
    }
  }

  private buildWorkflowView(
    session: ActiveSession,
    workflow: WorkflowDefinition,
    gateDecision: Gate0State['decision'],
    states: Map<string, StepStateRow>,
    approvalsByStep: Map<string, ApprovalRow[]>
  ): WorkflowView {
    const phases: PhaseView[] = workflow.phases.map((phase) => {
      const steps: StepView[] = phase.steps.map((stepDef) => {
        const state = states.get(stepDef.id) ?? null
        const approvalRows = approvalsByStep.get(stepDef.id) ?? []
        const evaluation = this.evaluateStep(
          session,
          stepDef,
          workflow,
          gateDecision,
          state,
          approvalRows
        )
        return {
          id: stepDef.id,
          phaseId: stepDef.phaseId,
          title: stepDef.title,
          description: stepDef.description,
          tool: stepDef.tool,
          capability: stepDef.capability,
          kind: stepDef.kind,
          approvalRequired: stepDef.approvalRequired,
          requiresGate: stepDef.requiresGate,
          allowNotApplicable: stepDef.allowNotApplicable,
          runbookId: stepDef.runbookId,
          status: evaluation.status,
          blockReason: evaluation.blockReason,
          notApplicableReason: evaluation.notApplicableReason,
          approval: evaluation.approval,
          lastRunAt: state?.last_run_at ?? null,
          lastError: state?.last_error ?? null
        }
      })
      return {
        id: phase.id,
        title: phase.title,
        subtitle: phase.subtitle,
        steps
      }
    })
    return {
      mode: workflow.mode,
      title: workflow.title,
      version: workflow.version,
      phases
    }
  }

  private buildSnapshot(session: ActiveSession): CaseSnapshot {
    const db = session.db
    const metaMap = this.readCaseMetaMap(db)
    const title = metaMap.get('title')
    const customer = metaMap.get('customer')
    const createdAt = metaMap.get('created_at')
    const workflowVersion = metaMap.get('workflow_version')
    if (
      title === undefined ||
      customer === undefined ||
      createdAt === undefined ||
      workflowVersion === undefined
    ) {
      throw new CoreError('DB_CORRUPT', 'Fall-Metadaten in der Datenbank sind unvollständig.')
    }
    const header: CaseHeader = {
      caseId: session.caseId,
      createdAt,
      title,
      customer,
      workflowVersion
    }
    const gate0 = readGate0(db)
    const states = new Map<string, StepStateRow>()
    for (const row of allRows(db, 'SELECT * FROM step_states')) {
      const state = rowToStepState(row)
      states.set(state.step_id, state)
    }
    const approvalsByStep = new Map<string, ApprovalRow[]>()
    for (const row of allRows(
      db,
      'SELECT * FROM approvals ORDER BY approved_at DESC, rowid DESC'
    )) {
      const approval = rowToApproval(row)
      const list = approvalsByStep.get(approval.step_id) ?? []
      list.push(approval)
      approvalsByStep.set(approval.step_id, list)
    }
    const workflows = {
      ir: this.buildWorkflowView(
        session,
        session.workflowDefs.ir,
        gate0.decision,
        states,
        approvalsByStep
      ),
      hardening: this.buildWorkflowView(
        session,
        session.workflowDefs.hardening,
        gate0.decision,
        states,
        approvalsByStep
      )
    }
    const evidence: EvidenceView[] = allRows(
      db,
      'SELECT id, original_name, size, sha256, imported_at, imported_by FROM evidence ORDER BY imported_at ASC, rowid ASC'
    ).map((row) => ({
      id: String(row.id),
      originalName: String(row.original_name),
      size: Number(row.size),
      sha256: String(row.sha256),
      importedAt: String(row.imported_at),
      importedBy: String(row.imported_by)
    }))
    const audit = readAuditSummary(db)
    return {
      header,
      gate0,
      workflows,
      evidence,
      audit,
      hasDpapiSlot: Boolean(session.meta.slots.dpapi)
    }
  }

  getSnapshot(): CaseSnapshot {
    const session = this.requireActive()
    return this.buildSnapshot(session)
  }

  private findStepInDefinitions(session: ActiveSession, stepId: string): StepLocation | null {
    return findStepDefinition(session.workflowDefs, stepId)
  }

  private evaluateStepInSession(session: ActiveSession, stepId: string): StepEvaluation | null {
    const loc = this.findStepInDefinitions(session, stepId)
    if (!loc) return null
    const gate0 = readGate0(session.db)
    const stateRow = firstRow(session.db, 'SELECT * FROM step_states WHERE step_id = ?', [stepId])
    const state = stateRow ? rowToStepState(stateRow) : null
    const approvals = allRows(
      session.db,
      'SELECT * FROM approvals WHERE step_id = ? ORDER BY approved_at DESC, rowid DESC',
      [stepId]
    ).map(rowToApproval)
    return this.evaluateStep(session, loc.step, loc.workflow, gate0.decision, state, approvals)
  }

  private revokeGateDependentApprovals(
    session: ActiveSession,
    now: string,
    reason: string
  ): string[] {
    const dependentStepIds = new Set<string>()
    for (const workflow of [session.workflowDefs.ir, session.workflowDefs.hardening]) {
      for (const phase of workflow.phases) {
        for (const stepDef of phase.steps) {
          if (stepDef.requiresGate) dependentStepIds.add(stepDef.id)
        }
      }
    }
    const openApprovals = allRows(
      session.db,
      'SELECT id, step_id FROM approvals WHERE consumed_at IS NULL AND revoked_at IS NULL'
    )
    const revoked: string[] = []
    for (const row of openApprovals) {
      const stepId = String(row.step_id)
      if (!dependentStepIds.has(stepId)) continue
      const approvalId = String(row.id)
      runSql(session.db, 'UPDATE approvals SET revoked_at = ? WHERE id = ?', [now, approvalId])
      appendAudit(session.db, session.auditKey, {
        ts: now,
        actor: this.actor,
        action: 'approval.revoked',
        entityType: 'approval',
        entityId: approvalId,
        details: { stepId, reason }
      })
      revoked.push(approvalId)
    }
    return revoked
  }

  async saveGate0Form(input: Gate0FormInput): Promise<CaseSnapshot> {
    return this.mutateActive((session) => {
      if (!input || typeof input !== 'object') {
        throw new CoreError('INVALID_INPUT', 'Gate-0-Eingaben fehlen.')
      }
      if (typeof input.authorizationConfirmed !== 'boolean') {
        throw new CoreError('INVALID_INPUT', 'Bestätigung der Freigabe muss ein Wahrheitswert sein.')
      }
      if (
        input.backupBeforeAccess !== '' &&
        input.backupBeforeAccess !== 'yes' &&
        input.backupBeforeAccess !== 'no' &&
        input.backupBeforeAccess !== 'unknown'
      ) {
        throw new CoreError('INVALID_INPUT', 'Ungültige Backup-Antwort.')
      }
      const scopeDescription = limitText(input.scopeDescription, 'scopeDescription')
      const authorizer = limitText(input.authorizer, 'authorizer')
      const authorizationEvidence = limitText(input.authorizationEvidence, 'authorizationEvidence')
      const backupEvidence = limitText(input.backupEvidence, 'backupEvidence')
      const current = readGate0(session.db)
      const fieldsChanged =
        current.scopeDescription !== scopeDescription ||
        current.authorizer !== authorizer ||
        current.authorizationConfirmed !== input.authorizationConfirmed ||
        current.authorizationEvidence !== authorizationEvidence ||
        current.backupBeforeAccess !== input.backupBeforeAccess ||
        current.backupEvidence !== backupEvidence
      const invalidateDecision = fieldsChanged && current.decision !== 'open'
      const now = this.nowIso()
      runSql(
        session.db,
        `UPDATE gate0 SET
           scope_description = ?, authorizer = ?, authorization_confirmed = ?,
           authorization_evidence = ?, backup_before_access = ?, backup_evidence = ?, updated_at = ?,
           decision = ?, conditions = ?, decided_at = ?, decided_by = ?
         WHERE id = 1`,
        [
          scopeDescription,
          authorizer,
          input.authorizationConfirmed ? 1 : 0,
          authorizationEvidence,
          input.backupBeforeAccess,
          backupEvidence,
          now,
          invalidateDecision ? 'open' : current.decision,
          invalidateDecision ? '' : current.conditions,
          invalidateDecision ? null : current.decidedAt,
          invalidateDecision ? null : current.decidedBy
        ]
      )
      appendAudit(session.db, session.auditKey, {
        ts: now,
        actor: this.actor,
        action: 'gate0.form_saved',
        entityType: 'gate0',
        entityId: 'G0',
        details: {
          authorizationConfirmed: input.authorizationConfirmed,
          backupBeforeAccess: input.backupBeforeAccess
        }
      })
      if (invalidateDecision) {
        appendAudit(session.db, session.auditKey, {
          ts: now,
          actor: this.actor,
          action: 'gate0.decision_invalidated',
          entityType: 'gate0',
          entityId: 'G0',
          details: { previousDecision: current.decision, reason: 'form_changed' }
        })
        this.revokeGateDependentApprovals(session, now, 'gate0_form_changed')
      }
      return this.buildSnapshot(session)
    })
  }

  async decideGate0(input: Gate0DecisionInput): Promise<CaseSnapshot> {
    return this.mutateActive((session) => {
      if (!input || typeof input !== 'object') {
        throw new CoreError('INVALID_INPUT', 'Gate-0-Entscheidung fehlt.')
      }
      if (
        input.decision !== 'approved' &&
        input.decision !== 'approved_with_conditions' &&
        input.decision !== 'rejected'
      ) {
        throw new CoreError('INVALID_INPUT', 'Ungültige Gate-0-Entscheidung.')
      }
      const conditions = limitText(input.conditions, 'conditions')
      const gate = readGate0(session.db)
      const missing: string[] = []
      if (gate.scopeDescription.trim().length === 0) missing.push('Scope / Auftrag')
      if (gate.authorizer.trim().length === 0) missing.push('Auftraggeber / Freigabe')
      if (!gate.authorizationConfirmed) missing.push('Bestätigung der schriftlichen Freigabe')
      if (
        gate.backupBeforeAccess !== 'yes' &&
        gate.backupBeforeAccess !== 'no' &&
        gate.backupBeforeAccess !== 'unknown'
      ) {
        missing.push('Backup vor Erstzugriff')
      }
      if (missing.length > 0) {
        throw new CoreError(
          'GATE0_INCOMPLETE',
          `Gate 0 ist unvollständig. Fehlende Pflichtangaben: ${missing.join(', ')}.`
        )
      }
      if (input.decision === 'approved' && gate.backupBeforeAccess !== 'yes') {
        throw new CoreError(
          'GATE0_RULE_VIOLATION',
          'Freigabe ohne bestätigtes Backup vor Erstzugriff ist nicht möglich; Auflagen verwenden.'
        )
      }
      if (
        (input.decision === 'approved_with_conditions' || input.decision === 'rejected') &&
        conditions.length === 0
      ) {
        throw new CoreError(
          'GATE0_RULE_VIOLATION',
          input.decision === 'approved_with_conditions'
            ? 'Freigabe mit Auflagen erfordert dokumentierte Auflagen.'
            : 'Ablehnung erfordert eine Begründung.'
        )
      }
      const now = this.nowIso()
      runSql(
        session.db,
        `UPDATE gate0 SET decision = ?, conditions = ?, decided_at = ?, decided_by = ?, updated_at = ? WHERE id = 1`,
        [input.decision, conditions, now, this.actor, now]
      )
      appendAudit(session.db, session.auditKey, {
        ts: now,
        actor: this.actor,
        action: 'gate0.decided',
        entityType: 'gate0',
        entityId: 'G0',
        details: { decision: input.decision, conditions }
      })
      // Jede (Neu-)Entscheidung entwertet offene Freigaben von Gate-abhängigen Schritten.
      this.revokeGateDependentApprovals(session, now, 'gate0_decision_changed')
      return this.buildSnapshot(session)
    })
  }

  private isApprovableKind(kind: WorkflowStepDefinition['kind']): boolean {
    return EXECUTABLE_KINDS.has(kind)
  }

  async approveStep(stepId: string): Promise<CaseSnapshot> {
    return this.mutateActive((session) => {
      const loc = this.findStepInDefinitions(session, stepId)
      if (!loc) throw new CoreError('STEP_NOT_FOUND', 'Schritt wurde nicht gefunden.')
      const stepDef = loc.step
      if (
        stepDef.capability !== 'builtin' ||
        stepDef.kind === 'gate' ||
        !this.isApprovableKind(stepDef.kind)
      ) {
        throw new CoreError(
          'STEP_NOT_APPROVABLE',
          'Nur integrierte, nicht-gate Schritte können freigegeben werden.'
        )
      }
      const evaluation = this.evaluateStepInSession(session, stepId)
      if (!evaluation) throw new CoreError('STEP_NOT_FOUND', 'Schritt wurde nicht gefunden.')
      if (
        evaluation.status !== 'ready' &&
        evaluation.status !== 'failed' &&
        evaluation.status !== 'succeeded'
      ) {
        throw new CoreError(
          'INVALID_STEP_STATE',
          `Schritt kann im Status '${evaluation.status}' nicht freigegeben werden.`
        )
      }
      const now = this.nowIso()
      const openApprovals = allRows(
        session.db,
        'SELECT id FROM approvals WHERE step_id = ? AND consumed_at IS NULL AND revoked_at IS NULL',
        [stepId]
      )
      for (const row of openApprovals) {
        const oldId = String(row.id)
        runSql(session.db, 'UPDATE approvals SET revoked_at = ? WHERE id = ?', [now, oldId])
        appendAudit(session.db, session.auditKey, {
          ts: now,
          actor: this.actor,
          action: 'approval.revoked',
          entityType: 'approval',
          entityId: oldId,
          details: { stepId }
        })
      }
      const approvalId = randomUUID()
      const definitionHash = stepDefinitionHash(stepDef)
      runSql(
        session.db,
        `INSERT INTO approvals (id, step_id, definition_hash, params_hash, workflow_version, approved_by, approved_at, consumed_at, revoked_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL)`,
        [
          approvalId,
          stepId,
          definitionHash,
          STEP_PARAMS_HASH,
          loc.workflow.version,
          this.actor,
          now
        ]
      )
      appendAudit(session.db, session.auditKey, {
        ts: now,
        actor: this.actor,
        action: 'step.approved',
        entityType: 'step',
        entityId: stepId,
        details: {
          approvalId,
          definitionHash,
          paramsHash: STEP_PARAMS_HASH,
          workflowVersion: loc.workflow.version
        }
      })
      return this.buildSnapshot(session)
    })
  }

  private async startStep(session: ActiveSession, stepId: string): Promise<void> {
    await this.mutateSession(session, () => {
      const loc = this.findStepInDefinitions(session, stepId)
      if (!loc) throw new CoreError('STEP_NOT_FOUND', 'Schritt wurde nicht gefunden.')
      const evaluation = this.evaluateStepInSession(session, stepId)
      if (
        !evaluation ||
        evaluation.status !== 'approved' ||
        !evaluation.activeApproval
      ) {
        throw new CoreError(
          'APPROVAL_REQUIRED',
          'Für diesen Schritt liegt keine gültige Freigabe vor.'
        )
      }
      const now = this.nowIso()
      const approvalId = evaluation.activeApproval.id
      runSql(session.db, 'UPDATE approvals SET consumed_at = ? WHERE id = ?', [now, approvalId])
      const existing = firstRow(
        session.db,
        'SELECT step_id FROM step_states WHERE step_id = ?',
        [stepId]
      )
      if (existing) {
        runSql(
          session.db,
          `UPDATE step_states SET status = 'running', not_applicable_reason = NULL, last_run_at = ?, last_error = NULL, updated_at = ? WHERE step_id = ?`,
          [now, now, stepId]
        )
      } else {
        runSql(
          session.db,
          `INSERT INTO step_states (step_id, status, not_applicable_reason, last_run_at, last_error, updated_at)
           VALUES (?, 'running', NULL, ?, NULL, ?)`,
          [stepId, now, now]
        )
      }
      appendAudit(session.db, session.auditKey, {
        ts: now,
        actor: this.actor,
        action: 'step.started',
        entityType: 'step',
        entityId: stepId,
        details: { approvalId }
      })
    })
  }

  private async finishStepFailed(
    session: ActiveSession,
    stepId: string,
    message: string
  ): Promise<void> {
    const safe = message.length > 1000 ? message.slice(0, 1000) : message
    await this.mutateSession(session, () => {
      const now = this.nowIso()
      runSql(
        session.db,
        "UPDATE step_states SET status = 'failed', last_error = ?, updated_at = ? WHERE step_id = ?",
        [safe, now, stepId]
      )
      appendAudit(session.db, session.auditKey, {
        ts: now,
        actor: this.actor,
        action: 'step.failed',
        entityType: 'step',
        entityId: stepId,
        details: { error: safe }
      })
    })
  }

  async runStep(stepId: string, ctx: StepRunContext): Promise<StepRunResult> {
    const session = this.requireActive()
    const loc = this.findStepInDefinitions(session, stepId)
    if (!loc) throw new CoreError('STEP_NOT_FOUND', 'Schritt wurde nicht gefunden.')
    const stepDef = loc.step
    if (
      stepDef.capability !== 'builtin' ||
      stepDef.kind === 'gate' ||
      !this.isApprovableKind(stepDef.kind)
    ) {
      throw new CoreError(
        'STEP_NOT_EXECUTABLE',
        'Schritt ist in dieser Version nicht ausführbar (Plugin folgt bzw. nicht unterstützt).'
      )
    }
    const pre = this.evaluateStepInSession(session, stepId)
    if (!pre || pre.status !== 'approved' || !pre.activeApproval) {
      throw new CoreError(
        'APPROVAL_REQUIRED',
        'Für diesen Schritt liegt keine gültige Freigabe vor.'
      )
    }

    if (stepDef.kind === 'evidence_import') {
      if (!ctx || typeof ctx.pickEvidenceFiles !== 'function') {
        throw new CoreError('INVALID_INPUT', 'Dateiauswahl ist nicht verfügbar.')
      }
      const files = await ctx.pickEvidenceFiles()
      if (files === null) {
        return { canceled: true, snapshot: this.getSnapshot() }
      }
      if (!Array.isArray(files) || files.some((f) => typeof f !== 'string')) {
        throw new CoreError('INVALID_INPUT', 'Ungültige Dateiauswahl.')
      }
      return await this.executeEvidenceImport(session, stepId, files)
    }

    if (stepDef.kind === 'report_export') {
      if (!ctx || typeof ctx.pickSavePath !== 'function') {
        throw new CoreError('INVALID_INPUT', 'Speicherdialog ist nicht verfügbar.')
      }
      const mode: WorkflowMode = loc.workflow.mode
      const defaultPath = `bericht-${session.caseId.slice(0, 8)}-${mode}.md`
      const chosen = await ctx.pickSavePath({
        defaultPath,
        filters: [{ name: 'Markdown', extensions: ['md'] }]
      })
      if (chosen === null) {
        return { canceled: true, snapshot: this.getSnapshot() }
      }
      if (typeof chosen !== 'string' || chosen.length === 0) {
        throw new CoreError('INVALID_INPUT', 'Ungültiger Speicherpfad.')
      }
      return await this.executeReportExport(session, stepId, mode, chosen)
    }

    return await this.executeAuditVerify(session, stepId)
  }

  private async executeEvidenceImport(
    session: ActiveSession,
    stepId: string,
    files: string[]
  ): Promise<StepRunResult> {
    await this.startStep(session, stepId)
    let imported = 0
    try {
      for (const sourcePath of files) {
        const evidenceId = randomUUID()
        const contentKey = randomBytes(32)
        const encrypted = await encryptEvidenceFile({
          sourcePath,
          caseDir: session.caseDir,
          caseId: session.caseId,
          evidenceId,
          contentKey,
          chunkSize: this.chunkSize
        })
        const wrapped = wrapEvidenceKey(
          session.evidenceWrapKey,
          session.caseId,
          evidenceId,
          contentKey
        )
        try {
          await this.mutateSession(session, () => {
            const now = this.nowIso()
            runSql(
              session.db,
              `INSERT INTO evidence (id, original_name, size, sha256, blob_name, key_iv, key_ct, key_tag, imported_at, imported_by, source_name)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
              [
                evidenceId,
                encrypted.originalName,
                encrypted.size,
                encrypted.sha256,
                encrypted.blobName,
                wrapped.iv,
                wrapped.ciphertext,
                wrapped.tag,
                now,
                this.actor,
                encrypted.sourceName
              ]
            )
            appendAudit(session.db, session.auditKey, {
              ts: now,
              actor: this.actor,
              action: 'evidence.imported',
              entityType: 'evidence',
              entityId: evidenceId,
              details: {
                evidenceId,
                originalName: encrypted.originalName,
                size: encrypted.size,
                sha256: encrypted.sha256
              }
            })
          })
        } catch (err) {
          await removeFileBestEffort(path.join(session.caseDir, 'blobs', encrypted.blobName))
          throw err
        }
        imported++
      }
      const message = `${imported} Datei(en) importiert.`
      const snapshot = await this.mutateSession(session, () => {
        const now = this.nowIso()
        runSql(
          session.db,
          "UPDATE step_states SET status = 'succeeded', not_applicable_reason = NULL, last_error = NULL, updated_at = ? WHERE step_id = ?",
          [now, stepId]
        )
        appendAudit(session.db, session.auditKey, {
          ts: now,
          actor: this.actor,
          action: 'step.succeeded',
          entityType: 'step',
          entityId: stepId,
          details: { imported }
        })
        return this.buildSnapshot(session)
      })
      return {
        canceled: false,
        snapshot,
        message,
        data: { imported }
      }
    } catch (err) {
      const safe = safeErrorMessage(err)
      try {
        await this.finishStepFailed(session, stepId, safe)
      } catch {
        /* best effort; Fehler bleibt sichtbar über step.failed/Interrupted-Cleanup */
      }
      throw new CoreError('STEP_FAILED', safe)
    }
  }

  private async executeReportExport(
    session: ActiveSession,
    stepId: string,
    mode: WorkflowMode,
    destinationPath: string
  ): Promise<StepRunResult> {
    await this.startStep(session, stepId)
    let writtenFile: string | null = null
    try {
      const result = await this.mutateSession(session, async () => {
        const now = this.nowIso()
        runSql(
          session.db,
          "UPDATE step_states SET status = 'succeeded', not_applicable_reason = NULL, last_error = NULL, updated_at = ? WHERE step_id = ?",
          [now, stepId]
        )
        const snapshotForReport = this.buildSnapshot(session)
        const markdown = generateReportMarkdown(snapshotForReport, mode)
        const buffer = Buffer.from(markdown, 'utf8')
        const sha256 = sha256Hex(buffer)
        const resolved = await writeFileAtomic(destinationPath, this.casesDir, buffer)
        writtenFile = resolved
        appendAudit(session.db, session.auditKey, {
          ts: now,
          actor: this.actor,
          action: 'report.exported',
          entityType: 'report',
          entityId: null,
          details: { mode, sha256, basename: path.basename(resolved) }
        })
        appendAudit(session.db, session.auditKey, {
          ts: now,
          actor: this.actor,
          action: 'step.succeeded',
          entityType: 'step',
          entityId: stepId,
          details: { mode, sha256 }
        })
        return {
          snapshot: this.buildSnapshot(session),
          path: resolved,
          sha256
        }
      })
      return {
        canceled: false,
        snapshot: result.snapshot,
        message: 'Bericht exportiert.',
        data: { path: result.path, sha256: result.sha256 }
      }
    } catch (err) {
      if (writtenFile) {
        await removeFileBestEffort(writtenFile)
      }
      const safe = safeErrorMessage(err)
      try {
        await this.finishStepFailed(session, stepId, safe)
      } catch {
        /* best effort */
      }
      throw new CoreError('STEP_FAILED', safe)
    }
  }

  private async executeAuditVerify(
    session: ActiveSession,
    stepId: string
  ): Promise<StepRunResult> {
    await this.startStep(session, stepId)
    let outcome: {
      result: { valid: boolean; checked: number; headSeq: number; headHash: string; error?: string }
      snapshot: CaseSnapshot
    }
    try {
      outcome = await this.mutateSession(session, () => {
        const result = verifyAuditChain(session.db, session.auditKey)
        const now = this.nowIso()
        if (!result.valid) {
          const errorText = `Audit-Log-Verifikation fehlgeschlagen: ${result.error ?? 'Unbekannter Fehler.'}`
          runSql(
            session.db,
            "UPDATE step_states SET status = 'failed', last_error = ?, updated_at = ? WHERE step_id = ?",
            [errorText, now, stepId]
          )
          appendAudit(session.db, session.auditKey, {
            ts: now,
            actor: this.actor,
            action: 'step.failed',
            entityType: 'step',
            entityId: stepId,
            details: { error: 'audit_verification_failed' }
          })
          return { result, snapshot: this.buildSnapshot(session) }
        }
        appendAudit(session.db, session.auditKey, {
          ts: now,
          actor: this.actor,
          action: 'audit.verified',
          entityType: 'audit',
          entityId: null,
          details: {
            checked: result.checked,
            headSeq: result.headSeq,
            headHash: result.headHash
          }
        })
        runSql(
          session.db,
          "UPDATE step_states SET status = 'succeeded', not_applicable_reason = NULL, last_error = NULL, updated_at = ? WHERE step_id = ?",
          [now, stepId]
        )
        appendAudit(session.db, session.auditKey, {
          ts: now,
          actor: this.actor,
          action: 'step.succeeded',
          entityType: 'step',
          entityId: stepId,
          details: { valid: true, checked: result.checked }
        })
        return { result, snapshot: this.buildSnapshot(session) }
      })
    } catch (err) {
      const safe = safeErrorMessage(err)
      try {
        await this.finishStepFailed(session, stepId, safe)
      } catch {
        /* best effort */
      }
      throw new CoreError('STEP_FAILED', safe)
    }
    if (!outcome.result.valid) {
      throw new CoreError(
        'STEP_FAILED',
        `Audit-Log-Verifikation fehlgeschlagen: ${outcome.result.error ?? 'Unbekannter Fehler.'}`
      )
    }
    return {
      canceled: false,
      snapshot: outcome.snapshot,
      message: `Audit-Log verifiziert (${outcome.result.checked} Einträge).`,
      data: {
        valid: true,
        checked: outcome.result.checked,
        headSeq: outcome.result.headSeq,
        headHash: outcome.result.headHash
      }
    }
  }

  async markStepNotApplicable(stepId: string, reason: string): Promise<CaseSnapshot> {
    return this.mutateActive((session) => {
      const loc = this.findStepInDefinitions(session, stepId)
      if (!loc) throw new CoreError('STEP_NOT_FOUND', 'Schritt wurde nicht gefunden.')
      const stepDef = loc.step
      if (!stepDef.allowNotApplicable) {
        throw new CoreError(
          'NOT_APPLICABLE_NOT_ALLOWED',
          'Dieser Schritt darf nicht als nicht anwendbar markiert werden.'
        )
      }
      if (typeof reason !== 'string') {
        throw new CoreError('INVALID_INPUT', 'Begründung ist erforderlich.')
      }
      const trimmedReason = reason.trim()
      if (trimmedReason.length < 3) {
        throw new CoreError(
          'INVALID_INPUT',
          'Begründung muss mindestens 3 Zeichen lang sein.'
        )
      }
      if (trimmedReason.length > MAX_TEXT_LENGTH) {
        throw new CoreError('INVALID_INPUT', 'Begründung ist zu lang.')
      }
      const evaluation = this.evaluateStepInSession(session, stepId)
      if (!evaluation || evaluation.status !== 'approved' || !evaluation.activeApproval) {
        throw new CoreError(
          'APPROVAL_REQUIRED',
          'Für diesen Schritt liegt keine gültige Freigabe vor.'
        )
      }
      const now = this.nowIso()
      const approvalId = evaluation.activeApproval.id
      runSql(session.db, 'UPDATE approvals SET consumed_at = ? WHERE id = ?', [now, approvalId])
      const existingState = firstRow(
        session.db,
        'SELECT step_id FROM step_states WHERE step_id = ?',
        [stepId]
      )
      if (existingState) {
        runSql(
          session.db,
          `UPDATE step_states SET status = 'not_applicable', not_applicable_reason = ?, last_error = NULL, updated_at = ? WHERE step_id = ?`,
          [trimmedReason, now, stepId]
        )
      } else {
        runSql(
          session.db,
          `INSERT INTO step_states (step_id, status, not_applicable_reason, last_run_at, last_error, updated_at)
           VALUES (?, 'not_applicable', ?, NULL, NULL, ?)`,
          [stepId, trimmedReason, now]
        )
      }
      appendAudit(session.db, session.auditKey, {
        ts: now,
        actor: this.actor,
        action: 'step.not_applicable',
        entityType: 'step',
        entityId: stepId,
        details: { reason: trimmedReason, approvalId }
      })
      return this.buildSnapshot(session)
    })
  }

  private getEvidenceRow(session: ActiveSession, evidenceId: string): Row | null {
    return firstRow(session.db, 'SELECT * FROM evidence WHERE id = ?', [evidenceId])
  }

  async verifyEvidence(evidenceId?: string): Promise<EvidenceVerifyResult[]> {
    const session = this.requireActive()
    let rows: Row[]
    if (evidenceId !== undefined) {
      if (typeof evidenceId !== 'string') {
        throw new CoreError('EVIDENCE_NOT_FOUND', 'Evidence wurde nicht gefunden.')
      }
      const row = this.getEvidenceRow(session, evidenceId)
      if (!row) throw new CoreError('EVIDENCE_NOT_FOUND', 'Evidence wurde nicht gefunden.')
      rows = [row]
    } else {
      rows = allRows(
        session.db,
        'SELECT * FROM evidence ORDER BY imported_at ASC, rowid ASC'
      )
    }
    const results: EvidenceVerifyResult[] = []
    for (const row of rows) {
      const id = String(row.id)
      const expectedSha256 = String(row.sha256)
      const expectedSize = Number(row.size)
      let contentKey: Buffer
      try {
        contentKey = unwrapEvidenceKey(
          session.evidenceWrapKey,
          session.caseId,
          id,
          {
            iv: String(row.key_iv),
            ciphertext: String(row.key_ct),
            tag: String(row.key_tag)
          }
        )
      } catch {
        results.push({
          evidenceId: id,
          ok: false,
          expectedSha256,
          error: 'Evidence-Schlüssel konnte nicht entschlüsselt werden.'
        })
        continue
      }
      const blobName = String(row.blob_name)
      const check = await verifyEvidenceBlob({
        blobPath: path.join(session.caseDir, 'blobs', blobName),
        contentKey,
        caseId: session.caseId,
        evidenceId: id,
        expectedSha256,
        expectedSize
      })
      const result: EvidenceVerifyResult = {
        evidenceId: id,
        ok: check.ok,
        expectedSha256
      }
      if (check.actualSha256 !== undefined) result.actualSha256 = check.actualSha256
      if (check.sizeMatches !== undefined) result.sizeMatches = check.sizeMatches
      if (check.error !== undefined) result.error = check.error
      results.push(result)
    }
    return results
  }

  async exportEvidence(
    evidenceId: string,
    destinationPath: string
  ): Promise<{ path: string; sha256: string }> {
    const session = this.requireActive()
    const resolvedDestination = resolveSafeExportPath(destinationPath, this.casesDir)
    if (typeof evidenceId !== 'string') {
      throw new CoreError('EVIDENCE_NOT_FOUND', 'Evidence wurde nicht gefunden.')
    }
    const row = this.getEvidenceRow(session, evidenceId)
    if (!row) throw new CoreError('EVIDENCE_NOT_FOUND', 'Evidence wurde nicht gefunden.')
    const id = String(row.id)
    const expectedSha256 = String(row.sha256)
    const expectedSize = Number(row.size)
    const contentKey = unwrapEvidenceKey(session.evidenceWrapKey, session.caseId, id, {
      iv: String(row.key_iv),
      ciphertext: String(row.key_ct),
      tag: String(row.key_tag)
    })
    const exported = await exportEvidenceBlob({
      blobPath: path.join(session.caseDir, 'blobs', String(row.blob_name)),
      contentKey,
      caseId: session.caseId,
      evidenceId: id,
      expectedSha256,
      expectedSize,
      destinationPath: resolvedDestination,
      casesDir: this.casesDir
    })
    try {
      await this.mutateActive((s) => {
        const now = this.nowIso()
        appendAudit(s.db, s.auditKey, {
          ts: now,
          actor: this.actor,
          action: 'evidence.exported',
          entityType: 'evidence',
          entityId: id,
          details: {
            evidenceId: id,
            sha256: expectedSha256,
            fileName: path.basename(resolvedDestination)
          }
        })
      })
    } catch (err) {
      await removeFileBestEffort(resolvedDestination)
      throw err
    }
    return { path: exported.path, sha256: exported.sha256 }
  }

  async verifyAudit(): Promise<AuditVerifyResult> {
    const session = this.requireActive()
    return await this.enqueue(async () => {
      if (this.active !== session) {
        throw new CoreError('NO_ACTIVE_CASE', 'Kein Fall entsperrt.')
      }
      const check = verifyAuditChain(session.db, session.auditKey)
      if (!check.valid) {
        return {
          valid: false,
          checked: check.checked,
          headSeq: check.headSeq,
          headHash: check.headHash,
          ...(check.error !== undefined ? { error: check.error } : {}),
          recorded: false
        }
      }
      await this.runTransaction(session, () => {
        appendAudit(session.db, session.auditKey, {
          ts: this.nowIso(),
          actor: this.actor,
          action: 'audit.verified',
          entityType: 'audit',
          entityId: null,
          details: {
            checked: check.checked,
            headSeq: check.headSeq,
            headHash: check.headHash
          }
        })
      })
      return {
        valid: true,
        checked: check.checked,
        headSeq: check.headSeq,
        headHash: check.headHash,
        recorded: true
      }
    })
  }

  async exportAudit(
    destinationPath: string
  ): Promise<{ path: string; headHash: string; headSeq: number }> {
    const session = this.requireActive()
    resolveSafeExportPath(destinationPath, this.casesDir)
    const rows = allRows(session.db, 'SELECT * FROM audit_log ORDER BY seq ASC')
    const entries = rows.map(rowToAuditEntry)
    const headSeq = entries.length > 0 ? entries[entries.length - 1].seq : 0
    const headHash =
      entries.length > 0 ? entries[entries.length - 1].hash : AUDIT_GENESIS_HASH
    const exportedAt = this.nowIso()
    const payload = {
      format: 'secops-audit-export-v1',
      caseId: session.caseId,
      exportedAt,
      count: entries.length,
      headSeq,
      headHash,
      entries
    }
    const resolved = await writeFileAtomic(
      destinationPath,
      this.casesDir,
      `${JSON.stringify(payload, null, 2)}\n`
    )
    try {
      await this.mutateActive((s) => {
        appendAudit(s.db, s.auditKey, {
          ts: exportedAt,
          actor: this.actor,
          action: 'audit.exported',
          entityType: 'audit',
          entityId: null,
          details: {
            count: entries.length,
            headSeq,
            headHash,
            fileName: path.basename(resolved)
          }
        })
      })
    } catch (err) {
      await removeFileBestEffort(resolved)
      throw err
    }
    return { path: resolved, headHash, headSeq }
  }

  previewReport(): string {
    const snapshot = this.getSnapshot()
    return generateReportMarkdown(snapshot, 'ir')
  }

  async exportReport(destinationPath: string): Promise<{ path: string; sha256: string }> {
    const session = this.requireActive()
    resolveSafeExportPath(destinationPath, this.casesDir)
    const snapshot = this.buildSnapshot(session)
    const markdown = generateReportMarkdown(snapshot, 'ir')
    const buffer = Buffer.from(markdown, 'utf8')
    const sha256 = sha256Hex(buffer)
    const resolved = await writeFileAtomic(destinationPath, this.casesDir, buffer)
    try {
      await this.mutateActive((s) => {
        appendAudit(s.db, s.auditKey, {
          ts: this.nowIso(),
          actor: this.actor,
          action: 'report.exported',
          entityType: 'report',
          entityId: null,
          details: { mode: 'ir', sha256, basename: path.basename(resolved) }
        })
      })
    } catch (err) {
      await removeFileBestEffort(resolved)
      throw err
    }
    return { path: resolved, sha256 }
  }
}
