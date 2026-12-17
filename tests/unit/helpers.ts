import { promises as fsp } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import type { Database, SqlJsStatic } from 'sql.js'
import {
  CaseManager,
  CoreError,
  type CaseManagerOptions,
  type KdfParams,
  type SecretProtector
} from '../../src/core/case-manager'
import {
  deriveKekArgon2,
  deriveSubkeys,
  envelopeAad,
  unwrapDek,
  type Subkeys
} from '../../src/core/crypto'
import {
  dbFileName,
  decryptDbSnapshot,
  encryptDbSnapshot,
  getSqlJs,
  parseDbGeneration
} from '../../src/core/database'

export const TEST_PASSPHRASE = 'correct horse battery staple'
export const FAST_KDF: KdfParams = {
  algorithm: 'argon2id',
  salt: '',
  t: 1,
  mKiB: 1024,
  p: 1
}

export async function makeTempDir(prefix = 'secops-test-'): Promise<string> {
  return await fsp.mkdtemp(path.join(os.tmpdir(), prefix))
}

export function makeManager(
  casesDir: string,
  overrides: Partial<CaseManagerOptions> = {}
): CaseManager {
  return new CaseManager({
    casesDir,
    kdfParams: FAST_KDF,
    actor: 'tester',
    chunkSize: 1024,
    ...overrides
  })
}

export interface CreateTestOptions {
  title?: string
  customer?: string
  passphrase?: string
  enableDpapi?: boolean
}

export async function createTestCase(
  cm: CaseManager,
  overrides: CreateTestOptions = {}
): Promise<{ caseId: string; recoveryKey: string; caseDir: string }> {
  const result = await cm.createCase({
    title: overrides.title ?? 'Muster GmbH Fall',
    customer: overrides.customer ?? 'Muster GmbH',
    passphrase: overrides.passphrase ?? TEST_PASSPHRASE,
    enableDpapi: overrides.enableDpapi ?? false
  })
  return {
    caseId: result.caseId,
    recoveryKey: result.recoveryKey,
    caseDir: path.join(cm.casesDir, result.caseId)
  }
}

export class FakeProtector implements SecretProtector {
  available = true
  shouldThrowOnProtect = false
  readonly values = new Map<string, string>()
  private counter = 0

  isAvailable(): boolean {
    return this.available
  }

  protect(plain: string): Buffer {
    if (!this.available || this.shouldThrowOnProtect) throw new Error('protect failed')
    const token = `fake-dpapi-${++this.counter}-${plain.slice(0, 8)}`
    this.values.set(token, plain)
    return Buffer.from(token, 'utf8')
  }

  unprotect(cipher: Buffer): string {
    if (!this.available) throw new Error('unprotect failed')
    const token = cipher.toString('utf8')
    const value = this.values.get(token)
    if (value === undefined) throw new Error('unknown blob')
    return value
  }
}

export interface CaseDbAccess {
  db: Database
  SQL: SqlJsStatic
  caseId: string
  meta: Record<string, any>
  subkeys: Subkeys
  highestGen: number
}

/**
 * Entschlüsselt die höchste DB-Generation eines gesperrten Falls, erlaubt
 * kontrollierte Manipulationen (z.B. Trigger droppen) und schreibt das
 * Ergebnis als neue höchste Generation verschlüsselt zurück.
 */
export async function mutateCaseDb(
  caseDir: string,
  passphrase: string,
  fn: (access: CaseDbAccess) => void | Promise<void>
): Promise<void> {
  const metaRaw = await fsp.readFile(path.join(caseDir, 'meta.json'), 'utf8')
  const meta = JSON.parse(metaRaw) as Record<string, any>
  const caseId = String(meta.caseId)
  const kek = deriveKekArgon2(passphrase, meta.slots.passphrase.kdf)
  const dek = unwrapDek(
    kek,
    meta.slots.passphrase.wrapped,
    envelopeAad(1, caseId, 'passphrase'),
    'test unlock failed'
  )
  const subkeys = deriveSubkeys(dek, caseId)
  const dbDir = path.join(caseDir, 'db')
  const files = await fsp.readdir(dbDir)
  const gens = files
    .map(parseDbGeneration)
    .filter((g): g is number => g !== null)
    .sort((a, b) => a - b)
  const highestGen = gens[gens.length - 1]
  const blob = await fsp.readFile(path.join(dbDir, dbFileName(highestGen)))
  const plain = decryptDbSnapshot(blob, subkeys.dbKey, caseId, highestGen)
  const SQL = await getSqlJs()
  const db = new SQL.Database(plain)
  let exported: Buffer
  try {
    await fn({ db, SQL, caseId, meta, subkeys, highestGen })
    exported = Buffer.from(db.export())
  } finally {
    db.close()
  }
  const newBlob = encryptDbSnapshot(exported!, subkeys.dbKey, caseId, highestGen + 1)
  await fsp.writeFile(path.join(dbDir, dbFileName(highestGen + 1)), newBlob)
}

export async function readMeta(caseDir: string): Promise<Record<string, any>> {
  return JSON.parse(await fsp.readFile(path.join(caseDir, 'meta.json'), 'utf8')) as Record<
    string,
    any
  >
}

export async function writeMeta(caseDir: string, meta: Record<string, any>): Promise<void> {
  await fsp.writeFile(path.join(caseDir, 'meta.json'), `${JSON.stringify(meta, null, 2)}\n`, 'utf8')
}

export async function listDbGens(caseDir: string): Promise<number[]> {
  const files = await fsp.readdir(path.join(caseDir, 'db'))
  return files
    .map(parseDbGeneration)
    .filter((g): g is number => g !== null)
    .sort((a, b) => a - b)
}

export async function fillGate0Valid(
  cm: CaseManager,
  overrides: Partial<Parameters<CaseManager['saveGate0Form']>[0]> = {}
): Promise<void> {
  await cm.saveGate0Form({
    scopeDescription: 'Offline-Image von HOST-01, Zeitraum 01.01.2026 bis 02.01.2026',
    authorizer: 'Muster GmbH IT-Leitung',
    authorizationConfirmed: true,
    authorizationEvidence: 'E-Mail-Freigabe vom 03.01.2026',
    backupBeforeAccess: 'yes',
    backupEvidence: 'Backup-Job #42 verifiziert',
    ...overrides
  })
}

export async function createNoopPicker(): Promise<string[]> {
  return []
}

export async function captureCoreError(fn: () => unknown | Promise<unknown>): Promise<CoreError> {
  try {
    await fn()
  } catch (err) {
    if (err instanceof CoreError) return err
    throw err
  }
  throw new Error('Erwarteter CoreError wurde nicht geworfen.')
}
