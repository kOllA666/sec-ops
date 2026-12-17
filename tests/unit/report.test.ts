import { promises as fsp } from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import type { StepRunContext } from '../../src/core/case-manager'
import type { CaseSnapshot } from '../../src/shared/types'
import { generateReportMarkdown, REPORT_WARNING } from '../../src/core/report'
import {
  TEST_PASSPHRASE,
  createTestCase,
  fillGate0Valid,
  makeManager,
  makeTempDir
} from './helpers'

function evidenceCtx(files: string[]): StepRunContext {
  return {
    async pickEvidenceFiles() {
      return files
    },
    async pickSavePath() {
      throw new Error('nicht erwartet')
    }
  }
}

describe('Bericht', () => {
  it('erzeugt einen deterministischen IR-Markdown-Bericht mit allen Pflichtinhalten', async () => {
    const srcDir = await makeTempDir('secops-report-src-')
    const base = await makeTempDir()
    const cm = makeManager(base, { actor: 'Operator Test' })
    const { caseId, recoveryKey } = await createTestCase(cm, {
      title: 'Muster GmbH IR-Fall',
      customer: 'Muster GmbH'
    })
    await cm.saveGate0Form({
      scopeDescription: 'Offline-Image HOST-01, Zeitraum 01.01.2026–02.01.2026',
      authorizer: 'Muster GmbH IT-Leitung',
      authorizationConfirmed: true,
      authorizationEvidence: 'Schriftliche Freigabe vom 03.01.2026',
      backupBeforeAccess: 'no',
      backupEvidence: 'Kein Nachweis vor Erstzugriff'
    })
    const conditions = 'Nur gescannte Wiederherstellung – "Ümlaut" 😀'
    await cm.decideGate0({ decision: 'approved_with_conditions', conditions })

    const evidenceFile = path.join(srcDir, 'HOST-01-speicher.bin')
    const content = Buffer.from('synthetischer Image-Ausschnitt HOST-01')
    await fsp.writeFile(evidenceFile, content)
    await cm.approveStep('E1')
    const importResult = await cm.runStep('E1', evidenceCtx([evidenceFile]))
    expect(importResult.canceled).toBe(false)
    const ev = importResult.snapshot.evidence[0]

    const snapshot = cm.getSnapshot()
    const report = cm.previewReport()
    expect(report).toBe(generateReportMarkdown(snapshot, 'ir'))
    expect(cm.previewReport()).toBe(report)

    // Pflicht-Hinweis
    expect(report).toContain(REPORT_WARNING)
    expect(report).toContain('> **KLARTEXT-EXPORT – enthält personenbezogene Daten; geschützt aufbewahren.**')

    // Kopfdaten
    expect(report).toContain('# Sec-Ops Bericht — Nachher · Incident Response')
    expect(report).toContain('Muster GmbH IR-Fall')
    expect(report).toContain('Muster GmbH')
    expect(report).toContain(caseId)
    expect(report).toContain(snapshot.header.createdAt)
    expect(report).toContain('2026.1')

    // Gate-0-Antworten + Entscheidung/Auflagen
    expect(report).toContain('Offline-Image HOST-01, Zeitraum 01.01.2026–02.01.2026')
    expect(report).toContain('Muster GmbH IT-Leitung')
    expect(report).toContain('Schriftliche Freigabe bestätigt:** ja')
    expect(report).toContain('Schriftliche Freigabe vom 03.01.2026')
    expect(report).toContain('Backup vor Erstzugriff:** nein')
    expect(report).toContain('Kein Nachweis vor Erstzugriff')
    expect(report).toContain('freigegeben mit Auflagen')
    expect(report).toContain(conditions)
    expect(report).toContain('Entschieden von:** Operator Test')
    expect(report).toContain('Entschieden am:**')

    // Evidence-Tabelle
    expect(report).toContain('| Name | Größe (Bytes) | SHA-256 | Importiert | Importiert von |')
    expect(report).toContain('HOST-01-speicher.bin')
    expect(report).toContain(String(content.length))
    expect(report).toContain(ev.sha256)
    expect(report).toContain(ev.importedAt)

    // Workflow-Schritte
    expect(report).toContain('## Workflow — Nachher · Incident Response (Version 2026.1)')
    expect(report).toContain('### Fallakte & Beweise')
    expect(report).toContain('Evidence importieren & hashen')
    expect(report).toContain('erfolgreich')
    expect(report).toContain('capability_planned')
    expect(report).toContain('N/A-Grund')
    expect(report).toContain('Fehler')
    const e1ApprovalId = snapshot.workflows.ir.phases[0].steps[0].approval!.id
    expect(report).toContain(e1ApprovalId) // Spalte Freigabe

    // Audit-Anker
    expect(report).toContain('## Audit-Anker')
    expect(report).toContain(`**Einträge:** ${snapshot.audit.count}`)
    expect(report).toContain(`**Head Seq:** ${snapshot.audit.headSeq}`)
    expect(report).toContain(snapshot.audit.headHash)

    // Keine Geheimnisse
    expect(report).not.toContain(TEST_PASSPHRASE)
    expect(report).not.toContain(recoveryKey)
    expect(report).not.toContain(recoveryKey.replace(/-/g, ''))

    // Keine Prototyp-Namen (zerlegt zusammengesetzt, um sie nicht zu reproduzieren)
    const forbidden = [
      'SH-' + 'Zerspanung',
      'AIDA' + '01',
      'DC' + '01',
      'DATEV' + '01',
      'EX' + '01',
      'Aki' + 'ra'
    ]
    for (const word of forbidden) {
      expect(report).not.toContain(word)
    }
  })

  it('erzeugt den Härtungsbericht nur mit dem Härtungs-Workflow', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    const { caseId } = await createTestCase(cm, {
      title: 'Muster GmbH Härtung',
      customer: 'Muster GmbH'
    })
    await fillGate0Valid(cm)
    await cm.decideGate0({ decision: 'approved', conditions: '' })
    await cm.approveStep('HR')
    const snapshot = cm.getSnapshot()
    const hardening = generateReportMarkdown(snapshot, 'hardening')
    expect(hardening).toContain('# Sec-Ops Bericht — Vorher · Härtung')
    expect(hardening).toContain('## Workflow — Vorher · Härtung (Version 2026.1)')
    expect(hardening).toContain('### H · Härtung')
    expect(hardening).toContain('M365/Exchange härten')
    expect(hardening).toContain('Härtungsbericht erstellen & exportieren')
    expect(hardening).toContain('freigegeben')
    expect(hardening).not.toContain('Evidence importieren & hashen')
    expect(hardening).not.toContain('B1 | YARA-Scan')
    expect(hardening).toContain(REPORT_WARNING)
    expect(hardening).toContain(caseId)
    // IR-Report enthält den Härtungs-Workflow nicht
    const ir = generateReportMarkdown(snapshot, 'ir')
    expect(ir).not.toContain('M365/Exchange härten')
    expect(ir).not.toContain('### H · Härtung')
  })

  it('maskiert Pipes/Zeilenumbrüche in Tabellenzellen und zeigt Fehler/N-A-Gründe', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    await createTestCase(cm)
    const snapshot = cm.getSnapshot()
    const crafted: CaseSnapshot = JSON.parse(JSON.stringify(snapshot))
    crafted.header.title = 'Titel | mit Pipe\nZeile'
    crafted.gate0.conditions = 'Auflage | eins\nAuflage zwei'
    crafted.evidence.push({
      id: 'ev-1',
      originalName: 'datei|name\nneu.txt',
      size: 12,
      sha256: 'a'.repeat(64),
      importedAt: '2026-01-01T00:00:00.000Z',
      importedBy: 'Tester'
    })
    const irPhase = crafted.workflows.ir.phases[0]
    irPhase.steps[0].status = 'failed'
    irPhase.steps[0].lastError = 'Fehler | Zeile\nFortsetzung'
    irPhase.steps[1].status = 'not_applicable'
    irPhase.steps[1].notApplicableReason = 'Nicht nötig | Grund'
    irPhase.steps[1].lastError = null
    const report = generateReportMarkdown(crafted, 'ir')

    expect(report).toContain('Titel \\| mit Pipe Zeile')
    for (const line of report.split('\n')) {
      if (line.includes('datei')) {
        expect(line).toContain('datei\\|name neu.txt')
        expect(line.split('|').length).toBeGreaterThanOrEqual(7)
      }
      if (line.includes('Zeile Fortsetzung')) {
        expect(line).toContain('Fehler \\| Zeile Fortsetzung')
      }
      if (line.includes('Nicht nötig')) {
        expect(line).toContain('Nicht nötig \\| Grund')
      }
    }
    expect(report).toContain('nicht anwendbar')
    expect(report).toContain('fehlgeschlagen')
    expect(report).toContain('Auflage \\| eins Auflage zwei')
    // Titel mit Pipe bleibt in Listenzeile, aber ohne rohen Umbruch im Wert
    expect(report).toContain('- **Titel:** Titel \\| mit Pipe Zeile')
  })
})
