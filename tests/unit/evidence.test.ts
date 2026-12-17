import { promises as fsp } from 'node:fs'
import path from 'node:path'
import { createHash, randomBytes } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import type { StepRunContext } from '../../src/core/case-manager'
import { EVIDENCE_HEADER_LENGTH, sanitizeFileName } from '../../src/core/evidence'
import {
  TEST_PASSPHRASE,
  captureCoreError,
  createTestCase,
  fillGate0Valid,
  makeManager,
  makeTempDir
} from './helpers'

function evidenceCtx(files: string[] | null): StepRunContext {
  return {
    async pickEvidenceFiles() {
      return files
    },
    async pickSavePath() {
      throw new Error('pickSavePath nicht erwartet')
    }
  }
}

function reportCtx(
  destination: string | null,
  onPick?: (options: {
    defaultPath: string
    filters: { name: string; extensions: string[] }[]
  }) => void
): StepRunContext {
  return {
    async pickEvidenceFiles() {
      throw new Error('pickEvidenceFiles nicht erwartet')
    },
    async pickSavePath(options) {
      if (onPick) onPick(options)
      return destination
    }
  }
}

async function listFilesRecursive(dir: string): Promise<string[]> {
  const out: string[] = []
  for (const entry of await fsp.readdir(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) out.push(...(await listFilesRecursive(full)))
    else out.push(full)
  }
  return out
}

async function importFiles(
  cm: ReturnType<typeof makeManager>,
  files: string[]
): Promise<{ ids: Map<string, string> }> {
  await cm.approveStep('E1')
  const result = await cm.runStep('E1', evidenceCtx(files))
  expect(result.canceled).toBe(false)
  const ids = new Map<string, string>()
  for (const ev of result.snapshot.evidence) ids.set(ev.originalName, ev.id)
  return { ids }
}

describe('Evidence', () => {
  it('importiert leere Dateien und Chunk-Grenzen ±1 verlustfrei, verifiziert und exportiert', async () => {
    const chunkSize = 1024
    const srcDir = await makeTempDir('secops-evidence-src-')
    const parent = await makeTempDir('secops-evidence-out-')
    const outDir = path.join(parent, 'out')
    await fsp.mkdir(outDir)
    const base = path.join(parent, 'cases')
    const cm = makeManager(base, { chunkSize })
    const { caseId, caseDir } = await createTestCase(cm)
    expect(caseId).toBeTruthy()

    const sizes = [0, chunkSize - 1, chunkSize, chunkSize + 1, chunkSize * 2, chunkSize * 2 + 1]
    const files: string[] = []
    const contents = new Map<string, Buffer>()
    for (let i = 0; i < sizes.length; i++) {
      const name = `beweis-${i}-host01.bin`
      const full = path.join(srcDir, name)
      const data = Buffer.concat([
        Buffer.from(`SECRET-PLAINTEXT-MARKER-HOST-01-${i}`),
        randomBytes(sizes[i])
      ]).subarray(0, sizes[i])
      // Bei sehr kleinen Größen den Marker nicht abschneiden, sondern deterministisch füllen
      const finalData =
        sizes[i] === 0
          ? Buffer.alloc(0)
          : i === 1
            ? Buffer.concat([Buffer.from('marker'), randomBytes(sizes[i] - 6)])
            : data.length === sizes[i]
              ? data
              : Buffer.concat([data, Buffer.alloc(sizes[i] - data.length)])
      await fsp.writeFile(full, finalData)
      files.push(full)
      contents.set(name, finalData)
    }

    await cm.approveStep('E1')
    const result = await cm.runStep('E1', evidenceCtx(files))
    expect(result.canceled).toBe(false)
    expect(result.message).toBe('6 Datei(en) importiert.')
    expect(result.snapshot.evidence).toHaveLength(6)
    const evById = new Map(result.snapshot.evidence.map((e) => [e.id, e]))
    expect(await fsp.readdir(path.join(caseDir, 'tmp'))).toEqual([])

    for (const name of contents.keys()) {
      const data = contents.get(name)!
      const ev = result.snapshot.evidence.find((e) => e.originalName === name)
      expect(ev, name).toBeTruthy()
      expect(ev!.size).toBe(data.length)
      expect(ev!.sha256).toBe(createHash('sha256').update(data).digest('hex'))
      expect(ev!.importedBy).toBe('tester')
      expect(ev!.importedAt).toBeTruthy()
      const blob = await fsp.readFile(path.join(caseDir, 'blobs', `${ev!.id}.bin`))
      expect(blob.subarray(0, 19).toString('utf8')).toBe('SECOPS_EVIDENCE_V1\n')
      expect(blob.length).toBeGreaterThan(EVIDENCE_HEADER_LENGTH)
    }

    // Kein Klartextinhalt / Dateiname im Fallordner außerhalb der verschlüsselten DB/Blobs
    const marker = Buffer.from('SECRET-PLAINTEXT-MARKER-HOST-01')
    const fileNameBytes = Buffer.from('beweis-4-host01.bin')
    for (const file of await listFilesRecursive(caseDir)) {
      const buf = await fsp.readFile(file)
      expect(buf.includes(marker), `Klartext in ${file}`).toBe(false)
      expect(buf.includes(fileNameBytes), `Dateiname in ${file}`).toBe(false)
    }

    // Verify aller Evidence
    const verified = await cm.verifyEvidence()
    expect(verified).toHaveLength(6)
    for (const res of verified) {
      const ev = evById.get(res.evidenceId)!
      expect(res.ok).toBe(true)
      expect(res.expectedSha256).toBe(ev.sha256)
      expect(res.actualSha256).toBe(ev.sha256)
      expect(res.sizeMatches).toBe(true)
      expect(res.error).toBeUndefined()
    }
    const one = await cm.verifyEvidence(evById.get(result.snapshot.evidence[0].id)!.id)
    expect(one).toHaveLength(1)
    expect(one[0].ok).toBe(true)

    // Export jeder Datei inkl. leerer Datei
    let exportIndex = 0
    for (const [name, data] of contents) {
      const ev = result.snapshot.evidence.find((e) => e.originalName === name)!
      const dest = path.join(outDir, `export-${exportIndex++}.bin`)
      const exported = await cm.exportEvidence(ev.id, dest)
      expect(exported.path).toBe(path.resolve(dest))
      expect(exported.sha256).toBe(ev.sha256)
      const written = await fsp.readFile(dest)
      expect(written.equals(data)).toBe(true)
    }
    expect((await fsp.readdir(outDir)).sort()).toEqual(
      Array.from({ length: 6 }, (_, i) => `export-${i}.bin`).sort()
    )
    const exportEntries = cm
      .getSnapshot()
      .audit.recent.filter((e) => e.action === 'evidence.exported')
    expect(exportEntries).toHaveLength(6)
    expect(exportEntries[0].details).toMatchObject({
      evidenceId: expect.any(String),
      sha256: expect.stringMatching(/^[0-9a-f]{64}$/),
      fileName: expect.stringMatching(/^export-\d\.bin$/)
    })
    expect((await cm.verifyAudit()).valid).toBe(true)

    // Unbekannte IDs
    expect((await captureCoreError(() => cm.verifyEvidence('unbekannt'))).code).toBe(
      'EVIDENCE_NOT_FOUND'
    )
    expect(
      (await captureCoreError(() => cm.exportEvidence('unbekannt', path.join(outDir, 'x.bin'))))
        .code
    ).toBe('EVIDENCE_NOT_FOUND')
  })

  it('erkennt Header-, Byte-, Tag-, Truncate-, Append-, Längen- und Blob-Tausch-Manipulation', async () => {
    const srcDir = await makeTempDir('secops-evidence-src-')
    const parent = await makeTempDir('secops-evidence-out-')
    const outDir = path.join(parent, 'out')
    await fsp.mkdir(outDir)
    const base = path.join(parent, 'cases')
    const cm = makeManager(base, { chunkSize: 64 })
    await createTestCase(cm)
    const fileA = path.join(srcDir, 'a.bin')
    const fileB = path.join(srcDir, 'b.bin')
    await fsp.writeFile(fileA, randomBytes(200))
    await fsp.writeFile(fileB, randomBytes(150))
    await cm.approveStep('E1')
    const run = await cm.runStep('E1', evidenceCtx([fileA, fileB]))
    const idA = run.snapshot.evidence.find((e) => e.originalName === 'a.bin')!.id
    const idB = run.snapshot.evidence.find((e) => e.originalName === 'b.bin')!.id
    const { caseDir } = { caseDir: path.join(base, cm.getActiveCaseId()!) }
    const blobA = path.join(caseDir, 'blobs', `${idA}.bin`)
    const blobB = path.join(caseDir, 'blobs', `${idB}.bin`)
    const origA = await fsp.readFile(blobA)
    const origB = await fsp.readFile(blobB)

    const verifyOne = async (id: string) => (await cm.verifyEvidence(id))[0]
    const expectIntegrityError = async (id: string, destName: string) => {
      const dest = path.join(outDir, destName)
      const err = await captureCoreError(() => cm.exportEvidence(id, dest))
      expect(err.code).toBe('EVIDENCE_INTEGRITY')
      await expect(fsp.access(dest)).rejects.toThrow()
    }

    // 1) Header-Manipulation
    let tampered = Buffer.from(origA)
    tampered[3] ^= 0x01
    await fsp.writeFile(blobA, tampered)
    let res = await verifyOne(idA)
    expect(res.ok).toBe(false)
    expect(res.expectedSha256).toBe(run.snapshot.evidence.find((e) => e.id === idA)!.sha256)
    expect(res.error).toMatch(/Header/i)
    await expectIntegrityError(idA, 'fail-header.bin')
    await fsp.writeFile(blobA, origA)

    // 2) Byte-Flip im Ciphertext
    tampered = Buffer.from(origA)
    tampered[EVIDENCE_HEADER_LENGTH + 10] ^= 0x40
    await fsp.writeFile(blobA, tampered)
    res = await verifyOne(idA)
    expect(res.ok).toBe(false)
    expect(res.error).toMatch(/Authentifizierung|beschädigt/i)
    await expectIntegrityError(idA, 'fail-byte.bin')
    await fsp.writeFile(blobA, origA)

    // 3) Tag-Flip (letztes Byte)
    tampered = Buffer.from(origA)
    tampered[tampered.length - 1] ^= 0x01
    await fsp.writeFile(blobA, tampered)
    res = await verifyOne(idA)
    expect(res.ok).toBe(false)
    await expectIntegrityError(idA, 'fail-tag.bin')
    await fsp.writeFile(blobA, origA)

    // 4) Truncate (letzte Bytes entfernt)
    for (const cut of [1, 17, origA.length - EVIDENCE_HEADER_LENGTH - 4]) {
      await fsp.writeFile(blobA, origA.subarray(0, Math.max(0, origA.length - cut)))
      res = await verifyOne(idA)
      expect(res.ok, `cut=${cut}`).toBe(false)
      expect(res.error).toBeTruthy()
      await expectIntegrityError(idA, `fail-trunc-${cut}.bin`)
    }
    // Header abgeschnitten
    await fsp.writeFile(blobA, origA.subarray(0, 10))
    res = await verifyOne(idA)
    expect(res.ok).toBe(false)
    await fsp.writeFile(blobA, origA)

    // 5) Append
    await fsp.writeFile(blobA, Buffer.concat([origA, Buffer.from('angehängt')]))
    res = await verifyOne(idA)
    expect(res.ok).toBe(false)
    await expectIntegrityError(idA, 'fail-append.bin')
    await fsp.writeFile(blobA, origA)

    // 6) Chunk-Länge manipulieren
    tampered = Buffer.from(origA)
    tampered[EVIDENCE_HEADER_LENGTH] = 0xff
    tampered[EVIDENCE_HEADER_LENGTH + 1] = 0xff
    await fsp.writeFile(blobA, tampered)
    res = await verifyOne(idA)
    expect(res.ok).toBe(false)
    await fsp.writeFile(blobA, origA)

    // 7) Blob-Tausch (A bekommt Inhalt von B)
    await fsp.writeFile(blobA, origB)
    res = await verifyOne(idA)
    expect(res.ok).toBe(false)
    const resB = await verifyOne(idB)
    expect(resB.ok).toBe(true)
    // Alle prüfen: A false, B true
    const all = await cm.verifyEvidence()
    expect(all.find((r) => r.evidenceId === idA)?.ok).toBe(false)
    expect(all.find((r) => r.evidenceId === idB)?.ok).toBe(true)
    await expectIntegrityError(idA, 'fail-swap.bin')
    await fsp.writeFile(blobA, origA)

    // 8) Fehlender Blob
    await fsp.rename(blobA, `${blobA}.weg`)
    res = await verifyOne(idA)
    expect(res.ok).toBe(false)
    expect(res.error).toBeTruthy()
    await expectIntegrityError(idA, 'fail-missing.bin')
    await fsp.rename(`${blobA}.weg`, blobA)

    // Nach Wiederherstellung alles wieder ok
    const allOk = await cm.verifyEvidence()
    expect(allOk.every((r) => r.ok)).toBe(true)
    // Keine Temp-Reste im Zielverzeichnis
    expect(await fsp.readdir(outDir)).toEqual([])

    // Export überschreibt bestehendes Ziel nur nach erfolgreicher Prüfung
    const existing = path.join(outDir, 'existing.bin')
    await fsp.writeFile(existing, 'ALT-INHALT')
    await fsp.writeFile(blobA, Buffer.concat([origA.subarray(0, origA.length - 1), Buffer.from([origA[origA.length - 1] ^ 1])]))
    const err = await captureCoreError(() => cm.exportEvidence(idA, existing))
    expect(err.code).toBe('EVIDENCE_INTEGRITY')
    expect(await fsp.readFile(existing, 'utf8')).toBe('ALT-INHALT')
    expect(await fsp.readdir(outDir)).toEqual(['existing.bin'])
    await fsp.writeFile(blobA, origA)
    const exported = await cm.exportEvidence(idA, existing)
    expect(exported.sha256).toBe(run.snapshot.evidence.find((e) => e.id === idA)!.sha256)
    expect((await fsp.readFile(existing)).equals(await fsp.readFile(fileA))).toBe(true)
  })

  it('prüft Evidence-Quellen (Verzeichnis, fehlende Datei) und erlaubt Teilimporte bei Fehlern', async () => {
    const srcDir = await makeTempDir('secops-evidence-src-')
    const base = await makeTempDir()
    const cm = makeManager(base)
    await createTestCase(cm)
    await cm.approveStep('E1')
    const okFile = path.join(srcDir, 'gut.txt')
    await fsp.writeFile(okFile, 'gute Datei')
    const subDir = path.join(srcDir, 'unterordner')
    await fsp.mkdir(subDir)

    const err = await captureCoreError(() => cm.runStep('E1', evidenceCtx([okFile, subDir])))
    expect(err.code).toBe('STEP_FAILED')
    const snap = cm.getSnapshot()
    const e1 = snap.workflows.ir.phases.flatMap((p) => p.steps).find((s) => s.id === 'E1')!
    expect(e1.status).toBe('failed')
    expect(e1.lastError).toContain('keine reguläre Datei')
    // Teilimport der ersten Datei bleibt erhalten
    expect(snap.evidence.map((e) => e.originalName)).toEqual(['gut.txt'])

    // Ungewöhnlicher Originalname bleibt unverändert gespeichert
    const weirdName = 'Prüfbericht HOST-01 (final).log'
    const weirdFile = path.join(srcDir, weirdName)
    await fsp.writeFile(weirdFile, 'inhalt')
    const reapproved = await cm.approveStep('E1')
    expect(reapproved.workflows.ir.phases[0].steps[0].status).toBe('approved')
    const okRun = await cm.runStep('E1', evidenceCtx([weirdFile]))
    expect(okRun.snapshot.evidence.map((e) => e.originalName)).toContain(weirdName)
    // Keine Verzeichnis-Reste in tmp
    expect(await fsp.readdir(path.join(base, cm.getActiveCaseId()!, 'tmp'))).toEqual([])
  })

  it('bereinigt reservierte Dateinamen und Sonderzeichen', () => {
    expect(sanitizeFileName('CON')).toBe('_CON')
    expect(sanitizeFileName('con.txt')).toBe('_con.txt')
    expect(sanitizeFileName('PrN.log')).toBe('_PrN.log')
    expect(sanitizeFileName('AUX')).toBe('_AUX')
    expect(sanitizeFileName('NUL')).toBe('_NUL')
    for (const n of ['COM1', 'COM2', 'COM9', 'LPT1', 'LPT9']) {
      expect(sanitizeFileName(n)).toBe(`_${n}`)
      expect(sanitizeFileName(`${n.toLowerCase()}.dat`)).toBe(`_${n.toLowerCase()}.dat`)
    }
    expect(sanitizeFileName('COM0')).toBe('COM0')
    expect(sanitizeFileName('CONSOLE.txt')).toBe('CONSOLE.txt')
    expect(sanitizeFileName('name. . ')).toBe('name')
    expect(sanitizeFileName('trailing...   ')).toBe('trailing')
    expect(sanitizeFileName('a<b>c:d"e/f\\g|h?i*j')).toBe('a_b_c_d_e_f_g_h_i_j')
    expect(sanitizeFileName('steuer\x00zeichen\x1f.txt')).toBe('steuer_zeichen_.txt')
    expect(sanitizeFileName('')).toBe('datei')
    expect(sanitizeFileName(' . . ')).toBe('datei')
    expect(sanitizeFileName('Muster GmbH Bericht 2026-01-01.md')).toBe(
      'Muster GmbH Bericht 2026-01-01.md'
    )
    const longName = `${'a'.repeat(250)}.txt`
    expect(sanitizeFileName(longName).length).toBeLessThanOrEqual(200)
  })

  it('verbietet Exportziele innerhalb von casesDir, ohne Elternverzeichnis, mit NUL und Verzeichnisse', async () => {
    const parent = await makeTempDir()
    const base = path.join(parent, 'cases')
    const cm = makeManager(base)
    const { caseId, caseDir } = await createTestCase(cm)
    expect(caseId).toBeTruthy()
    const srcDir = await makeTempDir('secops-evidence-src-')
    const src = path.join(srcDir, 'daten.txt')
    await fsp.writeFile(src, 'Muster GmbH Evidence')
    await cm.approveStep('E1')
    const run = await cm.runStep('E1', evidenceCtx([src]))
    const evidenceId = run.snapshot.evidence[0].id
    const outDir = path.join(parent, 'out')
    await fsp.mkdir(outDir)

    const invalid = [
      path.join(caseDir, 'im-fall.bin'),
      path.join(caseDir, 'blobs', 'drinnen.bin'),
      path.join(caseDir, '..', caseId, 'x.bin'),
      base,
      path.join(base, 'neu.bin'),
      path.join(outDir, 'fehlt', 'datei.bin'),
      `${path.join(outDir, 'nul.bin')}\0x`,
      outDir
    ]
    for (const dest of invalid) {
      const err = await captureCoreError(() => cm.exportEvidence(evidenceId, dest))
      expect(err.code, dest).toBe('INVALID_EXPORT_PATH')
    }
    // Windows: Groß-/Kleinschreibung im Fallordnerpfad
    if (process.platform === 'win32') {
      const upperDest = path.join(caseDir.toUpperCase(), 'upper.bin')
      const err = await captureCoreError(() => cm.exportEvidence(evidenceId, upperDest))
      expect(err.code).toBe('INVALID_EXPORT_PATH')
    }
    // Direkte Report-/Audit-Exporte unterliegen derselben Regel
    expect(
      (await captureCoreError(() => cm.exportReport(path.join(caseDir, 'bericht.md')))).code
    ).toBe('INVALID_EXPORT_PATH')
    expect(
      (await captureCoreError(() => cm.exportAudit(path.join(caseDir, 'audit.json')))).code
    ).toBe('INVALID_EXPORT_PATH')
    // Gültiger Export funktioniert weiterhin; keine Temp-Dateien zurückgeblieben
    const valid = await cm.exportEvidence(evidenceId, path.join(outDir, 'ok.bin'))
    expect(await fsp.readFile(valid.path, 'utf8')).toBe('Muster GmbH Evidence')
    expect(await fsp.readdir(outDir)).toEqual(['ok.bin'])
    expect(await fsp.readdir(path.join(caseDir, 'tmp'))).toEqual([])
  })

  it('führt Report-Exporte über R/HR mit Picker, Abbruch, Pfadprüfung und Failed-Neufreigabe aus', async () => {
    const parent = await makeTempDir()
    const base = path.join(parent, 'cases')
    const outDir = path.join(parent, 'out')
    await fsp.mkdir(outDir)
    const cm = makeManager(base)
    const { caseId, caseDir } = await createTestCase(cm)

    // HR ist ohne Gate freigebbar; Abbruch verändert nichts
    await cm.approveStep('HR')
    const beforeCancel = cm.getSnapshot()
    let pickerOptions: any = null
    const canceled = await cm.runStep(
      'HR',
      reportCtx(null, (options) => {
        pickerOptions = options
      })
    )
    expect(canceled.canceled).toBe(true)
    expect(pickerOptions).toEqual({
      defaultPath: `bericht-${caseId.slice(0, 8)}-hardening.md`,
      filters: [{ name: 'Markdown', extensions: ['md'] }]
    })
    expect(canceled.snapshot.audit.count).toBe(beforeCancel.audit.count)
    const hrStep = canceled.snapshot.workflows.hardening.phases
      .flatMap((p) => p.steps)
      .find((s) => s.id === 'HR')!
    expect(hrStep.status).toBe('approved')
    expect(hrStep.approval?.consumedAt).toBeNull()

    // HR-Export in den Fallordner -> Step failed, keine Datei, STEP_FAILED
    const failPath = path.join(caseDir, 'bericht.md')
    const failed = await captureCoreError(() => cm.runStep('HR', reportCtx(failPath)))
    expect(failed.code).toBe('STEP_FAILED')
    await expect(fsp.access(failPath)).rejects.toThrow()
    const snapFail = cm.getSnapshot()
    const hrFailed = snapFail.workflows.hardening.phases
      .flatMap((p) => p.steps)
      .find((s) => s.id === 'HR')!
    expect(hrFailed.status).toBe('failed')
    expect(hrFailed.lastError).toContain('Fallordner')
    expect(snapFail.audit.recent[0].action).toBe('step.failed')

    // Neufreigabe + erfolgreicher Hardening-Report
    await cm.approveStep('HR')
    const hrDest = path.join(outDir, 'haertung.md')
    const hrRun = await cm.runStep('HR', reportCtx(hrDest))
    expect(hrRun.canceled).toBe(false)
    expect(hrRun.data?.path).toBe(path.resolve(hrDest))
    expect(hrRun.data?.sha256).toMatch(/^[0-9a-f]{64}$/)
    const hrContent = await fsp.readFile(hrDest, 'utf8')
    expect(hrContent).toContain('Vorher · Härtung')
    expect(hrContent).toContain('H1')
    expect(hrContent).not.toContain('B1 | YARA-Scan')
    const hrEntry = hrRun.snapshot.audit.recent.find((e) => e.action === 'report.exported')
    expect(hrEntry?.details).toEqual({
      mode: 'hardening',
      sha256: hrRun.data?.sha256,
      basename: 'haertung.md'
    })
    expect(
      hrRun.snapshot.workflows.hardening.phases[1].steps[0].status
    ).toBe('succeeded')

    // IR R ist ohne Gate blockiert
    expect(stepOfIr(cm.getSnapshot(), 'R').status).toBe('blocked')
    await fillGate0Valid(cm)
    await cm.decideGate0({ decision: 'approved', conditions: '' })
    await cm.approveStep('R')
    const irDest = path.join(outDir, 'bericht.md')
    let irOptions: any = null
    const irRun = await cm.runStep(
      'R',
      reportCtx(irDest, (options) => {
        irOptions = options
      })
    )
    expect(irOptions.defaultPath).toBe(`bericht-${caseId.slice(0, 8)}-ir.md`)
    expect(irRun.canceled).toBe(false)
    const irContent = await fsp.readFile(irDest, 'utf8')
    expect(irContent).toContain('Nachher · Incident Response')
    expect(irContent).toContain('Gate 0')
    const irEntry = irRun.snapshot.audit.recent.find((e) => e.action === 'report.exported')
    expect(irEntry?.details).toMatchObject({ mode: 'ir', basename: 'bericht.md' })
    expect((await cm.verifyAudit()).valid).toBe(true)

    // Succeeded ist wiederholbar: R erneut freigeben und aktualisierten Bericht exportieren.
    const reapprovedReport = await cm.approveStep('R')
    expect(stepOfIr(reapprovedReport, 'R').status).toBe('approved')
    const irRun2 = await cm.runStep('R', reportCtx(path.join(outDir, 'bericht-2.md')))
    expect(irRun2.canceled).toBe(false)
    expect(stepOfIr(irRun2.snapshot, 'R').status).toBe('succeeded')
    expect(
      await fsp.readFile(path.join(outDir, 'bericht-2.md'), 'utf8')
    ).toContain('Nachher · Incident Response')

    // exportReport (direkter IR-Export) entspricht previewReport und auditiert
    const preview = cm.previewReport()
    const directDest = path.join(outDir, 'direkt.md')
    const direct = await cm.exportReport(directDest)
    expect(await fsp.readFile(directDest, 'utf8')).toBe(preview)
    expect(direct.path).toBe(path.resolve(directDest))
    expect(direct.sha256).toMatch(/^[0-9a-f]{64}$/)
    const snapAfter = cm.getSnapshot()
    expect(snapAfter.audit.recent[0].action).toBe('report.exported')
    expect(snapAfter.audit.recent[0].details).toMatchObject({
      mode: 'ir',
      sha256: direct.sha256,
      basename: 'direkt.md'
    })
    // Fehlgeschlagener direkter Export ändert den Audit-Stand nicht
    const countBefore = snapAfter.audit.count
    expect(
      (await captureCoreError(() => cm.exportReport(path.join(caseDir, 'x.md')))).code
    ).toBe('INVALID_EXPORT_PATH')
    expect(cm.getSnapshot().audit.count).toBe(countBefore)
  })

  it('behält referenzierte Blobs beim Wiederöffnen und entfernt nur verwaiste', async () => {
    const srcDir = await makeTempDir('secops-evidence-src-')
    const base = await makeTempDir()
    const cm = makeManager(base)
    const { caseId, caseDir } = await createTestCase(cm)
    const file = path.join(srcDir, 'bleibt.txt')
    await fsp.writeFile(file, 'synthetischer Beweis')
    const { ids } = await importFiles(cm, [file])
    const id = ids.get('bleibt.txt')!
    await cm.lock()

    await fsp.writeFile(path.join(caseDir, 'blobs', 'verwaist.bin'), 'weg damit')
    await fsp.writeFile(path.join(caseDir, 'tmp', 'alt.tmp'), 'weg damit')
    await cm.openWithPassphrase(caseId, TEST_PASSPHRASE)
    const blobs = await fsp.readdir(path.join(caseDir, 'blobs'))
    expect(blobs).toEqual([`${id}.bin`])
    expect(await fsp.readdir(path.join(caseDir, 'tmp'))).toEqual([])
    const verified = await cm.verifyEvidence(id)
    expect(verified[0].ok).toBe(true)
    const orphan = cm.getSnapshot().audit.recent.find((e) => e.action === 'evidence.orphan_removed')
    expect(orphan?.details).toEqual({ count: 1 })
  })
})

function stepOfIr(snapshot: ReturnType<ReturnType<typeof makeManager>['getSnapshot']>, id: string) {
  return snapshot.workflows.ir.phases.flatMap((p) => p.steps).find((s) => s.id === id)!
}
