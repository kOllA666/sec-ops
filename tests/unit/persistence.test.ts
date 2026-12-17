import { promises as fsp } from 'node:fs'
import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { CoreError } from '../../src/core/case-manager'
import { dbFileName } from '../../src/core/database'
import {
  TEST_PASSPHRASE,
  captureCoreError,
  createTestCase,
  fillGate0Valid,
  listDbGens,
  makeManager,
  makeTempDir,
  mutateCaseDb,
  readMeta
} from './helpers'

describe('Persistenz / DB-Generationen / Locking', () => {
  it('schreibt Snapshots generationenweise, räumt alte auf und lädt die höchste Generation', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    const { caseId, caseDir } = await createTestCase(cm)
    expect(await listDbGens(caseDir)).toEqual([1])

    await fillGate0Valid(cm)
    expect(await listDbGens(caseDir)).toEqual([1, 2])

    await cm.decideGate0({ decision: 'approved', conditions: '' })
    expect(await listDbGens(caseDir)).toEqual([1, 2, 3])
    expect((await fsp.readdir(path.join(caseDir, 'tmp'))).length).toBe(0)

    // Viele weitere Mutationen -> es bleiben die letzten 3 Generationen erhalten
    for (let i = 0; i < 4; i++) {
      await fillGate0Valid(cm, { authorizationEvidence: `Nachweis ${i}` })
    }
    const gens = await listDbGens(caseDir)
    expect(gens).toHaveLength(3)
    expect(gens).toEqual([5, 6, 7])
    for (const name of await fsp.readdir(path.join(caseDir, 'db'))) {
      expect(name).toMatch(/^db\.\d{8}\.enc$/)
    }

    await cm.lock()
    const reopened = await cm.openWithPassphrase(caseId, TEST_PASSPHRASE)
    expect(reopened.gate0.authorizationEvidence).toBe('Nachweis 3')
    // Die Formularänderungen nach der Entscheidung invalidieren diese (Gate-0-Regel).
    expect(reopened.gate0.decision).toBe('open')
    // Öffnen persistiert Cleanup + case.unlocked als neue Generation
    expect(await listDbGens(caseDir)).toEqual([6, 7, 8])
  })

  it('lädt bei korrupter höchster Generation NICHT still eine ältere Generation', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    const { caseId, caseDir } = await createTestCase(cm)
    await fillGate0Valid(cm)
    await cm.lock()
    const gens = await listDbGens(caseDir)
    expect(gens).toEqual([1, 2])
    const highestPath = path.join(caseDir, 'db', dbFileName(2))
    const blob = await fsp.readFile(highestPath)
    blob[Math.floor(blob.length / 2)] ^= 0x80
    await fsp.writeFile(highestPath, blob)
    // Ältere Generation 1 bleibt intakt
    await expect(fsp.access(path.join(caseDir, 'db', dbFileName(1)))).resolves.toBeUndefined()

    const err = await captureCoreError(() => cm.openWithPassphrase(caseId, TEST_PASSPHRASE))
    expect(err.code).toBe('DB_CORRUPT')
    expect(err.message).not.toContain(base)
    expect(cm.getActiveCaseId()).toBeNull()
    await expect(fsp.access(path.join(caseDir, '.lock'))).rejects.toThrow()
    // Fall bleibt gesperrt; auch erneutes Öffnen lädt nicht Gen 1
    const err2 = await captureCoreError(() => cm.openWithPassphrase(caseId, TEST_PASSPHRASE))
    expect(err2.code).toBe('DB_CORRUPT')

    // Fehlende DB -> DB_CORRUPT
    const base2 = await makeTempDir()
    const cm2 = makeManager(base2)
    const c2 = await createTestCase(cm2)
    await cm2.lock()
    await fsp.rm(path.join(c2.caseDir, 'db'), { recursive: true, force: true })
    const err3 = await captureCoreError(() => cm2.openWithPassphrase(c2.caseId, TEST_PASSPHRASE))
    expect(err3.code).toBe('DB_CORRUPT')
  })

  it('rollt bei Save-Fehler die In-Memory-DB auf den letzten erfolgreichen Stand zurück', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    const { caseId, caseDir } = await createTestCase(cm)
    const before = cm.getSnapshot()
    expect(before.audit.count).toBe(1)
    const gensBefore = await listDbGens(caseDir)
    expect(gensBefore).toEqual([1])

    // tmp-Verzeichnis durch eine Datei ersetzen -> Snapshot-Schreiben schlägt fehl
    const tmpDir = path.join(caseDir, 'tmp')
    await fsp.rm(tmpDir, { recursive: true, force: true })
    await fsp.writeFile(tmpDir, 'blockiert')

    const saveErr = await captureCoreError(() => fillGate0Valid(cm))
    expect(saveErr.code).toBe('DB_SAVE_FAILED')

    // In-Memory-Zustand entspricht wieder dem letzten gespeicherten Stand
    const afterFailed = cm.getSnapshot()
    expect(afterFailed.gate0.scopeDescription).toBe('')
    expect(afterFailed.gate0.updatedAt).toBeNull()
    expect(afterFailed.audit.count).toBe(1)
    expect(afterFailed.audit.headSeq).toBe(1)
    expect(afterFailed.audit.headHash).toBe(before.audit.headHash)
    expect(await listDbGens(caseDir)).toEqual([1])

    // Verzeichnis wiederherstellen -> nächste Mutation funktioniert lückenlos
    await fsp.rm(tmpDir, { force: true })
    await fsp.mkdir(tmpDir)
    const saved = await cm.saveGate0Form({
      scopeDescription: 'Scope nach Fehler',
      authorizer: 'Muster GmbH',
      authorizationConfirmed: true,
      authorizationEvidence: '',
      backupBeforeAccess: 'unknown',
      backupEvidence: ''
    })
    expect(saved.gate0.scopeDescription).toBe('Scope nach Fehler')
    expect(saved.audit.count).toBe(2)
    expect(saved.audit.recent[0].action).toBe('gate0.form_saved')

    await cm.lock()
    const reopened = await cm.openWithPassphrase(caseId, TEST_PASSPHRASE)
    expect(reopened.gate0.scopeDescription).toBe('Scope nach Fehler')
    expect(reopened.audit.count).toBe(3) // + case.unlocked
  })

  it('verhindert parallele Öffnung über Lockfile (auch bei gleicher PID) und räumt Stale-Locks auf', async () => {
    const base = await makeTempDir()
    const cmA = makeManager(base)
    const cmB = makeManager(base)
    const { caseId, caseDir } = await createTestCase(cmA)

    const lockRaw = JSON.parse(await fsp.readFile(path.join(caseDir, '.lock'), 'utf8'))
    expect(lockRaw.pid).toBe(process.pid)
    expect(typeof lockRaw.startedAt).toBe('string')
    expect(Number.isNaN(Date.parse(lockRaw.startedAt))).toBe(false)

    const blocked = await captureCoreError(() => cmB.openWithPassphrase(caseId, TEST_PASSPHRASE))
    expect(blocked.code).toBe('CASE_LOCKED')
    expect(cmB.getActiveCaseId()).toBeNull()

    // aktiver Fall blockiert auch createCase/andere opens derselben Instanz
    const activeErr = await captureCoreError(() => cmA.openWithPassphrase(caseId, TEST_PASSPHRASE))
    expect(activeErr.code).toBe('CASE_ACTIVE')
    const createErr = await captureCoreError(() =>
      cmA.createCase({
        title: 'Zweiter',
        customer: 'Muster GmbH',
        passphrase: TEST_PASSPHRASE,
        enableDpapi: false
      })
    )
    expect(createErr.code).toBe('CASE_ACTIVE')

    // delete auf gesperrtem Fall -> CASE_LOCKED
    const delLocked = await captureCoreError(() => cmB.deleteCase(caseId, caseId))
    expect(delLocked.code).toBe('CASE_LOCKED')

    await cmA.lock()
    const opened = await cmB.openWithPassphrase(caseId, TEST_PASSPHRASE)
    expect(opened.header.caseId).toBe(caseId)
    expect(cmA.getActiveCaseId()).toBeNull()
    await cmB.lock()

    // Stale Lock mit toter PID wird entfernt
    const deadPid = 2147483646
    await expect(
      (async () => {
        process.kill(deadPid, 0)
      })()
    ).rejects.toThrow()
    await fsp.writeFile(
      path.join(caseDir, '.lock'),
      JSON.stringify({ pid: deadPid, startedAt: new Date(0).toISOString() })
    )
    const reopened = await cmA.openWithPassphrase(caseId, TEST_PASSPHRASE)
    expect(reopened.header.caseId).toBe(caseId)
    const newLock = JSON.parse(await fsp.readFile(path.join(caseDir, '.lock'), 'utf8'))
    expect(newLock.pid).toBe(process.pid)
    await cmA.lock()

    // Leeres oder korruptes Lockfile (z. B. Altbestand/Absturz) wird aufgeräumt
    // und blockiert das Öffnen nicht dauerhaft.
    for (const corrupt of ['', 'kein-json{']) {
      await fsp.writeFile(path.join(caseDir, '.lock'), corrupt)
      const reopenedCorrupt = await cmA.openWithPassphrase(caseId, TEST_PASSPHRASE)
      expect(reopenedCorrupt.header.caseId).toBe(caseId)
      const validLock = JSON.parse(await fsp.readFile(path.join(caseDir, '.lock'), 'utf8'))
      expect(validLock.pid).toBe(process.pid)
      await cmA.lock()
    }
    await expect(fsp.access(path.join(caseDir, '.lock'))).rejects.toThrow()
  })

  it('bereinigt tmp und verwaiste Blobs beim Öffnen und auditiert beides', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    const { caseId, caseDir } = await createTestCase(cm)
    await cm.lock()

    await fsp.writeFile(path.join(caseDir, 'tmp', 'verwaist.tmp'), 'rest')
    await fsp.mkdir(path.join(caseDir, 'tmp', 'unterordner'))
    await fsp.writeFile(path.join(caseDir, 'tmp', 'unterordner', 'x'), 'rest')
    await fsp.writeFile(path.join(caseDir, 'blobs', 'orphan-1.bin'), 'opaque')
    await fsp.writeFile(path.join(caseDir, 'blobs', 'orphan-2.bin'), 'opaque2')
    await fsp.writeFile(path.join(caseDir, 'blobs', 'not-a-blob.txt'), 'bleibt')

    const snap = await cm.openWithPassphrase(caseId, TEST_PASSPHRASE)
    expect(await fsp.readdir(path.join(caseDir, 'tmp'))).toEqual([])
    const blobs = await fsp.readdir(path.join(caseDir, 'blobs'))
    expect(blobs).toEqual(['not-a-blob.txt'])
    const actions = snap.audit.recent.map((e) => e.action)
    expect(actions).toContain('evidence.orphan_removed')
    expect(actions[0]).toBe('case.unlocked')
    const orphanEntry = snap.audit.recent.find((e) => e.action === 'evidence.orphan_removed')
    expect(orphanEntry?.details).toEqual({ count: 2 })
  })

  it('markiert beim Öffnen unterbrochene running-Steps als failed und auditiert step.interrupted', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    const { caseId, caseDir } = await createTestCase(cm)
    await cm.lock()

    await mutateCaseDb(caseDir, TEST_PASSPHRASE, ({ db }) => {
      const now = new Date().toISOString()
      db.run(
        `INSERT INTO step_states (step_id, status, not_applicable_reason, last_run_at, last_error, updated_at)
         VALUES ('E1', 'running', NULL, ?, NULL, ?)`,
        [now, now]
      )
    })

    const snap = await cm.openWithPassphrase(caseId, TEST_PASSPHRASE)
    const e1 = snap.workflows.ir.phases
      .flatMap((p) => p.steps)
      .find((s) => s.id === 'E1')
    expect(e1?.status).toBe('failed')
    expect(e1?.lastError).toBe('Unterbrochen – App wurde während der Ausführung beendet')
    const interrupted = snap.audit.recent.find((e) => e.action === 'step.interrupted')
    expect(interrupted?.entityId).toBe('E1')
    expect(interrupted?.details).toEqual({ previousStatus: 'running' })
    expect(snap.audit.recent[0].action).toBe('case.unlocked')

    // Neufreigabe eines failed-Steps ist möglich
    const approved = await cm.approveStep('E1')
    const e1Approved = approved.workflows.ir.phases
      .flatMap((p) => p.steps)
      .find((s) => s.id === 'E1')
    expect(e1Approved?.status).toBe('approved')
  })

  it('listet Fälle, löscht nur mit Bestätigung und schützt vor Pfad-Traversal', async () => {
    const parent = await makeTempDir()
    const base = path.join(parent, 'cases')
    const outside = path.join(parent, 'outside')
    await fsp.mkdir(outside)
    await fsp.writeFile(path.join(outside, 'marker.txt'), 'bleibt')

    const cm = makeManager(base)
    expect(await cm.listCases()).toEqual([])
    const { caseId, caseDir } = await createTestCase(cm)
    const list = await cm.listCases()
    expect(list).toEqual([
      {
        caseId,
        createdAt: cm.getSnapshot().header.createdAt,
        unlocked: true,
        hasDpapiSlot: false
      }
    ])

    // Aktiver Fall nicht löschbar
    expect((await captureCoreError(() => cm.deleteCase(caseId, caseId))).code).toBe('CASE_ACTIVE')
    await cm.lock()

    // Ungültige / Traversal-IDs
    const localUUID = randomUUID()
    expect(
      (await captureCoreError(() => cm.openWithPassphrase('../outside', TEST_PASSPHRASE))).code
    ).toBe('INVALID_CASE_ID')
    expect((await captureCoreError(() => cm.openWithRecovery(caseId, '../outside'))).code).toBe(
      'INVALID_RECOVERY_KEY'
    )
    expect(
      (await captureCoreError(() => cm.openWithPassphrase('..\\outside', TEST_PASSPHRASE))).code
    ).toBe('INVALID_CASE_ID')
    expect(
      (await captureCoreError(() => cm.deleteCase('../outside', '../outside'))).code
    ).toBe('INVALID_CASE_ID')
    expect(
      (await captureCoreError(() => cm.openWithPassphrase(localUUID, TEST_PASSPHRASE))).code
    ).toBe('CASE_NOT_FOUND')
    await expect(fsp.access(path.join(outside, 'marker.txt'))).resolves.toBeUndefined()

    expect(
      (await captureCoreError(() => cm.deleteCase(caseId, 'falsche-bestätigung'))).code
    ).toBe('CONFIRMATION_MISMATCH')
    expect(await cm.listCases()).toHaveLength(1)
    await cm.deleteCase(caseId, caseId)
    await expect(fsp.access(caseDir)).rejects.toThrow()
    expect(await cm.listCases()).toEqual([])
    expect(
      (await captureCoreError(() => cm.deleteCase(caseId, caseId))).code
    ).toBe('CASE_NOT_FOUND')
  })

  it('wirft NO_ACTIVE_CASE für getSnapshot/previewReport ohne entsperrten Fall', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    const sErr = await captureCoreError(() => cm.getSnapshot())
    expect(sErr).toBeInstanceOf(CoreError)
    expect(sErr.code).toBe('NO_ACTIVE_CASE')
    const rErr = await captureCoreError(() => cm.previewReport())
    expect(rErr.code).toBe('NO_ACTIVE_CASE')
    expect(cm.getActiveCaseId()).toBeNull()
    expect((await readMeta(path.join(base, 'nope')).catch(() => null))).toBeNull()
  })
})
