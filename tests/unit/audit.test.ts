import { promises as fsp } from 'node:fs'
import path from 'node:path'
import { randomBytes } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import {
  AUDIT_TRIGGER_SQL,
  allRows,
  appendAudit,
  createSchema,
  dbFileName,
  getSqlJs,
  verifyAuditChain
} from '../../src/core/database'
import {
  TEST_PASSPHRASE,
  captureCoreError,
  createTestCase,
  fillGate0Valid,
  listDbGens,
  makeManager,
  makeTempDir,
  mutateCaseDb
} from './helpers'

describe('Audit-Log', () => {
  it('führt eine lückenlose HMAC-Hashkette, verifiziert ohne vorher zu schreiben und hängt audit.verified an', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base, {
      actor: 'Prüferin',
      now: () => new Date('2026-05-01T10:00:00.000Z')
    })
    const { caseId } = await createTestCase(cm)
    const snap0 = cm.getSnapshot()
    expect(snap0.audit.count).toBe(1)
    expect(snap0.audit.headSeq).toBe(1)
    expect(snap0.audit.recent[0].actor).toBe('Prüferin')
    expect(snap0.audit.recent[0].ts).toBe('2026-05-01T10:00:00.000Z')
    expect(snap0.audit.recent[0].prevHash).toBe('0'.repeat(64))
    expect(snap0.audit.recent[0].hash).toMatch(/^[0-9a-f]{64}$/)

    const headBefore = snap0.audit.headHash
    const verify = await cm.verifyAudit()
    expect(verify).toEqual({
      valid: true,
      checked: 1,
      headSeq: 1,
      headHash: headBefore,
      recorded: true
    })
    const snap1 = cm.getSnapshot()
    expect(snap1.audit.count).toBe(2)
    expect(snap1.audit.recent[0].action).toBe('audit.verified')
    expect(snap1.audit.recent[0].details).toEqual({
      checked: 1,
      headSeq: 1,
      headHash: headBefore
    })
    expect(snap1.audit.recent[0].prevHash).toBe(headBefore)
    expect(snap1.audit.headHash).not.toBe(headBefore)

    const verify2 = await cm.verifyAudit()
    expect(verify2.valid).toBe(true)
    expect(verify2.checked).toBe(2)
    expect(verify2.headSeq).toBe(2)
    expect(verify2.recorded).toBe(true)
    expect(verify2.headHash).toBe(snap1.audit.headHash)

    await cm.lock()
    const reopened = await cm.openWithPassphrase(caseId, TEST_PASSPHRASE)
    expect(reopened.audit.recent[0].action).toBe('case.unlocked')
    const verify3 = await cm.verifyAudit()
    expect(verify3.valid).toBe(true)
  })

  it('blockiert UPDATE und DELETE auf audit_log per Trigger', async () => {
    const SQL = await getSqlJs()
    const db = new SQL.Database()
    createSchema(db)
    const key = randomBytes(32)
    appendAudit(db, key, {
      ts: '2026-05-01T10:00:00.000Z',
      actor: 'tester',
      action: 'case.created',
      entityType: 'case',
      entityId: 'X',
      details: { a: 1 }
    })
    appendAudit(db, key, {
      ts: '2026-05-01T10:00:01.000Z',
      actor: 'tester',
      action: 'case.unlocked',
      entityType: 'case',
      entityId: 'X',
      details: { method: 'passphrase' }
    })
    expect(verifyAuditChain(db, key).valid).toBe(true)

    let updateErr: unknown = null
    try {
      db.run("UPDATE audit_log SET action = 'tampered' WHERE seq = 1")
    } catch (err) {
      updateErr = err
    }
    expect(String((updateErr as Error).message)).toContain('audit_log is append-only')

    let deleteErr: unknown = null
    try {
      db.run('DELETE FROM audit_log WHERE seq = 1')
    } catch (err) {
      deleteErr = err
    }
    expect(String((deleteErr as Error).message)).toContain('audit_log is append-only')
    expect(allRows(db, 'SELECT * FROM audit_log')).toHaveLength(2)
    expect(verifyAuditChain(db, key).valid).toBe(true)
    db.close()
  })

  it('erkennt Manipulation von details_json und Hash, ohne State zu ändern oder zu schreiben', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    const { caseId, caseDir } = await createTestCase(cm)
    await fillGate0Valid(cm)
    await cm.lock()

    await mutateCaseDb(caseDir, TEST_PASSPHRASE, ({ db }) => {
      db.run('DROP TRIGGER audit_log_no_update')
      db.run(
        `UPDATE audit_log SET details_json = '{"tampered":true}' WHERE seq = 1`
      )
      db.exec(AUDIT_TRIGGER_SQL)
    })

    const snap = await cm.openWithPassphrase(caseId, TEST_PASSPHRASE)
    const countBefore = snap.audit.count
    const headBefore = snap.audit.headHash
    const verify = await cm.verifyAudit()
    expect(verify.valid).toBe(false)
    expect(verify.recorded).toBe(false)
    expect(verify.error).toBeTruthy()
    expect(verify.error).not.toContain(base)
    const snapAfter = cm.getSnapshot()
    expect(snapAfter.audit.count).toBe(countBefore)
    expect(snapAfter.audit.headHash).toBe(headBefore)
    expect(snapAfter.audit.recent[0].action).toBe('case.unlocked')
    await cm.lock()

    // Hash-Manipulation in einer anderen Zeile (Kette bleibt sonst formal verkettet)
    const base2 = await makeTempDir()
    const cm2 = makeManager(base2)
    const c2 = await createTestCase(cm2)
    await fillGate0Valid(cm2)
    await cm2.lock()
    await mutateCaseDb(c2.caseDir, TEST_PASSPHRASE, ({ db }) => {
      db.run('DROP TRIGGER audit_log_no_update')
      db.run(
        "UPDATE audit_log SET hash = ? WHERE seq = 2",
        ['f'.repeat(64)]
      )
      db.exec(AUDIT_TRIGGER_SQL)
    })
    await cm2.openWithPassphrase(c2.caseId, TEST_PASSPHRASE)
    const verify2 = await cm2.verifyAudit()
    expect(verify2.valid).toBe(false)
    expect(verify2.recorded).toBe(false)
    expect(verify2.error).toBeTruthy()
  })

  it('erkennt Sequenzlücken in der Audit-Kette', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    const { caseId, caseDir } = await createTestCase(cm)
    await fillGate0Valid(cm)
    await cm.decideGate0({ decision: 'rejected', conditions: 'Kein Backup' })
    await cm.lock()

    await mutateCaseDb(caseDir, TEST_PASSPHRASE, ({ db }) => {
      db.run('DROP TRIGGER audit_log_no_delete')
      db.run('DELETE FROM audit_log WHERE seq = 2')
      db.exec(AUDIT_TRIGGER_SQL)
    })

    await cm.openWithPassphrase(caseId, TEST_PASSPHRASE)
    const verify = await cm.verifyAudit()
    expect(verify.valid).toBe(false)
    expect(verify.recorded).toBe(false)
    expect(verify.error).toMatch(/Sequenzlücke|Verkettungsfehler/)
  })

  it('dokumentiert Tail-Truncation/Rollback als bekannte Grenze der lokalen Kette', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    const { caseId, caseDir } = await createTestCase(cm)
    // Gen1 (nur case.created) sichern, bevor weitere Zustände entstehen
    const gen1Path = path.join(caseDir, 'db', dbFileName(1))
    const gen1Blob = await fsp.readFile(gen1Path)
    await fillGate0Valid(cm)
    await cm.decideGate0({ decision: 'approved', conditions: '' })
    await cm.lock()

    // Angreifer mit Dateizugriff rollt auf eine ältere, gültig verschlüsselte Generation zurück
    for (const name of await fsp.readdir(path.join(caseDir, 'db'))) {
      if (name !== dbFileName(1)) {
        await fsp.unlink(path.join(caseDir, 'db', name))
      }
    }
    await fsp.writeFile(gen1Path, gen1Blob)

    const rolledBack = await cm.openWithPassphrase(caseId, TEST_PASSPHRASE)
    expect(rolledBack.gate0.decision).toBe('open')
    expect(rolledBack.gate0.scopeDescription).toBe('')
    const verify = await cm.verifyAudit()
    expect(verify.valid).toBe(true) // Rollback ist ohne externen Anker nicht erkennbar
    await cm.lock()

    // Tail-Truncation: letzte Audit-Zeile direkt aus DB entfernt -> Kette bleibt gültig
    const base2 = await makeTempDir()
    const cm2 = makeManager(base2)
    const c2 = await createTestCase(cm2)
    await fillGate0Valid(cm2)
    await cm2.lock()
    await mutateCaseDb(c2.caseDir, TEST_PASSPHRASE, ({ db }) => {
      db.run('DROP TRIGGER audit_log_no_delete')
      const rows = allRows(db, 'SELECT seq FROM audit_log ORDER BY seq DESC LIMIT 1')
      db.run('DELETE FROM audit_log WHERE seq = ?', [Number(rows[0].seq)])
      db.exec(AUDIT_TRIGGER_SQL)
    })
    await cm2.openWithPassphrase(c2.caseId, TEST_PASSPHRASE)
    const verify2 = await cm2.verifyAudit()
    expect(verify2.valid).toBe(true) // bekannte Grenze: Tail-Truncation nicht erkennbar
    expect((await listDbGens(c2.caseDir)).length).toBeGreaterThan(0)
  })

  it('verweigert das Öffnen, wenn Audit-Schutztrigger fehlen', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    const { caseId, caseDir } = await createTestCase(cm)
    await cm.lock()

    await mutateCaseDb(caseDir, TEST_PASSPHRASE, ({ db }) => {
      db.run('DROP TRIGGER audit_log_no_update')
    })
    const err = await captureCoreError(() => cm.openWithPassphrase(caseId, TEST_PASSPHRASE))
    expect(err.code).toBe('DB_CORRUPT')
    expect(err.message).toMatch(/Audit-Schutztrigger/)
    expect(cm.getActiveCaseId()).toBeNull()
    await expect(fsp.access(path.join(caseDir, '.lock'))).rejects.toThrow()

    // Gegenprobe: Trigger wiederhergestellt -> Öffnen klappt und Kette ist gültig.
    await mutateCaseDb(caseDir, TEST_PASSPHRASE, ({ db }) => {
      db.exec(AUDIT_TRIGGER_SQL)
    })
    await cm.openWithPassphrase(caseId, TEST_PASSPHRASE)
    expect((await cm.verifyAudit()).valid).toBe(true)
    await cm.lock()
  })

  it('kanonisiert Unicode-Details und exportiert das Audit-Log außerhalb des Fallordners', async () => {
    const parent = await makeTempDir()
    const base = path.join(parent, 'cases')
    const outDir = path.join(parent, 'out')
    await fsp.mkdir(outDir)
    const cm = makeManager(base)
    const { caseId, caseDir } = await createTestCase(cm)
    await fillGate0Valid(cm)
    const condition = 'Nur gescannte Wiederherstellung – "Ümlaut" 😀\nZeile 2'
    await cm.decideGate0({ decision: 'approved_with_conditions', conditions: condition })
    const snap = cm.getSnapshot()
    const decided = snap.audit.recent.find((e) => e.action === 'gate0.decided')
    expect((decided?.details as Record<string, unknown>).conditions).toBe(condition)
    const verify = await cm.verifyAudit()
    expect(verify.valid).toBe(true)

    const dest = path.join(outDir, 'audit.json')
    const headBefore = cm.getSnapshot().audit
    const exportResult = await cm.exportAudit(dest)
    expect(exportResult.path).toBe(path.resolve(dest))
    expect(exportResult.headSeq).toBe(headBefore.headSeq)
    expect(exportResult.headHash).toBe(headBefore.headHash)
    const exported = JSON.parse(await fsp.readFile(dest, 'utf8'))
    expect(exported.format).toBe('secops-audit-export-v1')
    expect(exported.caseId).toBe(caseId)
    expect(exported.headSeq).toBe(headBefore.headSeq)
    expect(exported.headHash).toBe(headBefore.headHash)
    expect(exported.entries).toHaveLength(headBefore.count)
    expect(exported.entries[exported.entries.length - 1].seq).toBe(headBefore.headSeq)
    expect(
      exported.entries.find((e: any) => e.action === 'gate0.decided').details.conditions
    ).toBe(condition)
    const snapAfter = cm.getSnapshot()
    expect(snapAfter.audit.recent[0].action).toBe('audit.exported')
    expect((await cm.verifyAudit()).valid).toBe(true)

    // Export in den Fallordner verboten
    const inside = await captureCoreError(() =>
      cm.exportAudit(path.join(caseDir, 'audit.json'))
    )
    expect(inside.code).toBe('INVALID_EXPORT_PATH')
    await expect(fsp.access(path.join(caseDir, 'audit.json'))).rejects.toThrow()
    // Fehlendes Zielverzeichnis
    const missingParent = await captureCoreError(() =>
      cm.exportAudit(path.join(outDir, 'fehlt', 'audit.json'))
    )
    expect(missingParent.code).toBe('INVALID_EXPORT_PATH')
  })

  it('begrenzt die Audit-Ansicht auf die letzten 100 Einträge in absteigender Reihenfolge', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    const { caseId } = await createTestCase(cm)
    for (let i = 0; i < 105; i++) {
      await cm.saveGate0Form({
        scopeDescription: `Scope ${i}`,
        authorizer: 'Muster GmbH',
        authorizationConfirmed: true,
        authorizationEvidence: '',
        backupBeforeAccess: 'unknown',
        backupEvidence: ''
      })
    }
    const snap = cm.getSnapshot()
    expect(snap.audit.count).toBe(106)
    expect(snap.audit.recent).toHaveLength(100)
    expect(snap.audit.recent[0].seq).toBe(106)
    expect(snap.audit.recent[99].seq).toBe(7)
    for (let i = 1; i < snap.audit.recent.length; i++) {
      expect(snap.audit.recent[i].seq).toBe(snap.audit.recent[i - 1].seq - 1)
    }
    expect(snap.audit.recent[0].details).toEqual({
      authorizationConfirmed: true,
      backupBeforeAccess: 'unknown'
    })
    expect(caseId).toBeTruthy()
  })
})
