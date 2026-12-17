import fs from 'node:fs'
import { createRequire } from 'node:module'
import { randomBytes } from 'node:crypto'
import initSqlJs from 'sql.js'
import type { Database, SqlJsStatic, SqlValue } from 'sql.js'
import { canonicalJson, hmacSha256Hex } from './canonical'
import { aesGcmDecrypt, aesGcmEncrypt } from './crypto'
import { CoreError } from './errors'

const requireCjs = createRequire(import.meta.url)

let sqlJsPromise: Promise<SqlJsStatic> | null = null

/** sql.js (WASM) wird pro Prozess nur einmal initialisiert. */
export function getSqlJs(): Promise<SqlJsStatic> {
  if (!sqlJsPromise) {
    const wasmPath = requireCjs.resolve('sql.js/dist/sql-wasm.wasm')
    const wasmFile = fs.readFileSync(wasmPath)
    const wasmBinary = wasmFile.buffer.slice(
      wasmFile.byteOffset,
      wasmFile.byteOffset + wasmFile.byteLength
    ) as ArrayBuffer
    sqlJsPromise = initSqlJs({ wasmBinary }).catch((err) => {
      sqlJsPromise = null
      throw err
    })
  }
  return sqlJsPromise
}

export const AUDIT_GENESIS_HASH = '0'.repeat(64)

const SCHEMA_TABLES_SQL = `
CREATE TABLE case_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE gate0 (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  scope_description TEXT NOT NULL,
  authorizer TEXT NOT NULL,
  authorization_confirmed INTEGER NOT NULL,
  authorization_evidence TEXT NOT NULL,
  backup_before_access TEXT NOT NULL,
  backup_evidence TEXT NOT NULL,
  decision TEXT NOT NULL,
  conditions TEXT NOT NULL,
  decided_at TEXT,
  decided_by TEXT,
  updated_at TEXT
);
CREATE TABLE step_states (
  step_id TEXT PRIMARY KEY,
  status TEXT NOT NULL,
  not_applicable_reason TEXT,
  last_run_at TEXT,
  last_error TEXT,
  updated_at TEXT NOT NULL
);
CREATE TABLE approvals (
  id TEXT PRIMARY KEY,
  step_id TEXT NOT NULL,
  definition_hash TEXT NOT NULL,
  params_hash TEXT NOT NULL,
  workflow_version TEXT NOT NULL,
  approved_by TEXT NOT NULL,
  approved_at TEXT NOT NULL,
  consumed_at TEXT,
  revoked_at TEXT
);
CREATE TABLE evidence (
  id TEXT PRIMARY KEY,
  original_name TEXT NOT NULL,
  size INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  blob_name TEXT NOT NULL,
  key_iv TEXT NOT NULL,
  key_ct TEXT NOT NULL,
  key_tag TEXT NOT NULL,
  imported_at TEXT NOT NULL,
  imported_by TEXT NOT NULL,
  source_name TEXT NOT NULL
);
CREATE TABLE audit_log (
  seq INTEGER PRIMARY KEY,
  ts TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  entity_type TEXT,
  entity_id TEXT,
  details_json TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL
);
`

/**
 * Append-only-Schutz des Audit-Logs. Wird beim Öffnen eines Falls über
 * validateDbSchema() auf Vollständigkeit geprüft (Defense-in-Depth; ein
 * Angreifer mit Schlüssel kann die Trigger entfernen und die HMAC-Kette neu
 * berechnen – siehe README/SettingsView).
 */
export const AUDIT_TRIGGER_SQL = `
CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'audit_log is append-only');
END;
CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'audit_log is append-only');
END;
`

export const SCHEMA_SQL = `${SCHEMA_TABLES_SQL}\n${AUDIT_TRIGGER_SQL}`

export function createSchema(db: Database): void {
  db.exec(SCHEMA_SQL)
}

export type Row = Record<string, SqlValue>

export function allRows(db: Database, sql: string, params: SqlValue[] = []): Row[] {
  const stmt = db.prepare(sql)
  try {
    if (params.length > 0) stmt.bind(params)
    const rows: Row[] = []
    while (stmt.step()) {
      rows.push(stmt.getAsObject())
    }
    return rows
  } finally {
    stmt.free()
  }
}

export function firstRow(db: Database, sql: string, params: SqlValue[] = []): Row | null {
  const rows = allRows(db, sql, params)
  return rows.length > 0 ? rows[0] : null
}

export function runSql(db: Database, sql: string, params: SqlValue[] = []): void {
  db.run(sql, params)
}

export interface AuditAppendInput {
  ts: string
  actor: string
  action: string
  entityType: string | null
  entityId: string | null
  details: unknown
}

export interface AuditAppendResult {
  seq: number
  hash: string
}

/**
 * Hängt einen Audit-Eintrag an. Der Aufrufer ist dafür verantwortlich, dass dies
 * im selben DB-Commit/Snapshot wie die fachliche Änderung passiert.
 */
export function appendAudit(
  db: Database,
  auditKey: Buffer,
  input: AuditAppendInput
): AuditAppendResult {
  const last = firstRow(db, 'SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1')
  const lastSeq = last ? Number(last.seq) : 0
  const prevHash = last ? String(last.hash) : AUDIT_GENESIS_HASH
  const seq = lastSeq + 1
  const detailsJson = canonicalJson(input.details)
  const payload = {
    seq,
    ts: input.ts,
    actor: input.actor,
    action: input.action,
    entityType: input.entityType,
    entityId: input.entityId,
    details: input.details,
    prevHash
  }
  const hash = hmacSha256Hex(auditKey, canonicalJson(payload))
  runSql(
    db,
    `INSERT INTO audit_log (seq, ts, actor, action, entity_type, entity_id, details_json, prev_hash, hash)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      seq,
      input.ts,
      input.actor,
      input.action,
      input.entityType,
      input.entityId,
      detailsJson,
      prevHash,
      hash
    ]
  )
  return { seq, hash }
}

export interface AuditChainResult {
  valid: boolean
  checked: number
  headSeq: number
  headHash: string
  error?: string
}

/**
 * Prüft die komplette Audit-Kette ohne zu schreiben:
 * - seq lückenlos ab 1
 * - prev_hash-Verkettung ab Genesis '0'.repeat(64)
 * - HMAC-SHA256 über kanonisches JSON der Nutzlast
 *
 * Bekannte Grenze: Tail-Truncation/Rollback ganzer Einträge oder ganzer
 * DB-Generationen ist ohne externen Anker kryptografisch nicht erkennbar.
 */
export function verifyAuditChain(db: Database, auditKey: Buffer): AuditChainResult {
  const rows = allRows(
    db,
    `SELECT seq, ts, actor, action, entity_type, entity_id, details_json, prev_hash, hash
     FROM audit_log ORDER BY seq ASC`
  )
  let expectedPrev = AUDIT_GENESIS_HASH
  let expectedSeq = 1
  let checked = 0
  let headSeq = 0
  let headHash = AUDIT_GENESIS_HASH

  const fail = (error: string): AuditChainResult => ({
    valid: false,
    checked,
    headSeq,
    headHash,
    error
  })

  for (const row of rows) {
    checked++
    const seq = Number(row.seq)
    if (!Number.isInteger(seq) || seq !== expectedSeq) {
      return fail(`Sequenzlücke: Eintrag ${expectedSeq} erwartet, ${String(row.seq)} gefunden.`)
    }
    if (
      typeof row.ts !== 'string' ||
      typeof row.actor !== 'string' ||
      typeof row.action !== 'string' ||
      typeof row.details_json !== 'string' ||
      typeof row.prev_hash !== 'string' ||
      typeof row.hash !== 'string'
    ) {
      return fail(`Ungültige Audit-Zeile bei Eintrag ${seq}.`)
    }
    let details: unknown
    try {
      details = JSON.parse(row.details_json)
    } catch {
      return fail(`Ungültige Details bei Eintrag ${seq}.`)
    }
    let canonicalDetails: string
    try {
      canonicalDetails = canonicalJson(details)
    } catch {
      return fail(`Ungültige Details bei Eintrag ${seq}.`)
    }
    if (canonicalDetails !== row.details_json) {
      return fail(`Details sind nicht kanonisch bei Eintrag ${seq}.`)
    }
    if (row.prev_hash !== expectedPrev) {
      return fail(`Verkettungsfehler bei Eintrag ${seq}.`)
    }
    const entityType = row.entity_type === null ? null : String(row.entity_type)
    const entityId = row.entity_id === null ? null : String(row.entity_id)
    const payload = {
      seq,
      ts: row.ts,
      actor: row.actor,
      action: row.action,
      entityType,
      entityId,
      details,
      prevHash: row.prev_hash
    }
    let expectedHash: string
    try {
      expectedHash = hmacSha256Hex(auditKey, canonicalJson(payload))
    } catch {
      return fail(`Hash-Berechnung fehlgeschlagen bei Eintrag ${seq}.`)
    }
    if (expectedHash !== row.hash) {
      return fail(`Hash-Prüfung fehlgeschlagen bei Eintrag ${seq}.`)
    }
    expectedPrev = row.hash
    headSeq = seq
    headHash = row.hash
    expectedSeq++
  }

  return { valid: true, checked, headSeq, headHash }
}

export function dbSnapshotAad(caseId: string, gen: number): Buffer {
  return Buffer.from(`secops-db-v1|${caseId}|${gen}`, 'utf8')
}

/** Format: 12B Nonce || Ciphertext || 16B GCM-Tag. */
export function encryptDbSnapshot(
  plain: Buffer,
  dbKey: Buffer,
  caseId: string,
  gen: number
): Buffer {
  const nonce = randomBytes(12)
  const { ciphertext, tag } = aesGcmEncrypt(dbKey, nonce, plain, dbSnapshotAad(caseId, gen))
  return Buffer.concat([nonce, ciphertext, tag])
}

export function decryptDbSnapshot(
  blob: Buffer,
  dbKey: Buffer,
  caseId: string,
  gen: number
): Buffer {
  if (blob.length < 12 + 16) {
    throw new CoreError('DB_CORRUPT', 'Datenbank-Snapshot ist beschädigt (zu kurz).')
  }
  const nonce = blob.subarray(0, 12)
  const tag = blob.subarray(blob.length - 16)
  const ciphertext = blob.subarray(12, blob.length - 16)
  try {
    return aesGcmDecrypt(dbKey, nonce, ciphertext, tag, dbSnapshotAad(caseId, gen))
  } catch {
    throw new CoreError(
      'DB_CORRUPT',
      'Höchste Datenbank-Generation konnte nicht authentifiziert werden. Eine ältere Generation wird bewusst nicht geladen.'
    )
  }
}

export function dbFileName(gen: number): string {
  return `db.${String(gen).padStart(8, '0')}.enc`
}

export function parseDbGeneration(fileName: string): number | null {
  const match = /^db\.(\d{8})\.enc$/.exec(fileName)
  if (!match) return null
  const value = Number(match[1])
  if (!Number.isSafeInteger(value) || value < 1) return null
  return value
}
