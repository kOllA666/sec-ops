import { promises as fsp } from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import type { StepRunContext } from '../../src/core/case-manager'
import type { CaseSnapshot, StepView } from '../../src/shared/types'
import { canonicalJson, sha256Hex } from '../../src/core/canonical'
import { AUDIT_TRIGGER_SQL } from '../../src/core/database'
import {
  TEST_PASSPHRASE,
  captureCoreError,
  createTestCase,
  fillGate0Valid,
  makeManager,
  makeTempDir,
  mutateCaseDb
} from './helpers'

function allSteps(snapshot: CaseSnapshot): StepView[] {
  return [
    ...snapshot.workflows.ir.phases.flatMap((p) => p.steps),
    ...snapshot.workflows.hardening.phases.flatMap((p) => p.steps)
  ]
}

function stepOf(snapshot: CaseSnapshot, mode: 'ir' | 'hardening', id: string): StepView {
  const steps = snapshot.workflows[mode].phases.flatMap((p) => p.steps)
  const found = steps.find((s) => s.id === id)
  if (!found) throw new Error(`Schritt ${id} fehlt`)
  return found
}

function evidenceCtx(
  files: string[] | null,
  onPick?: () => void | Promise<void>
): StepRunContext {
  return {
    async pickEvidenceFiles() {
      if (onPick) await onPick()
      return files
    },
    async pickSavePath() {
      throw new Error('pickSavePath sollte nicht aufgerufen werden')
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
      throw new Error('pickEvidenceFiles sollte nicht aufgerufen werden')
    },
    async pickSavePath(options) {
      if (onPick) onPick(options)
      return destination
    }
  }
}

function noPickerCtx(): StepRunContext {
  return {
    async pickEvidenceFiles() {
      throw new Error('kein Picker erwartet')
    },
    async pickSavePath() {
      throw new Error('kein Picker erwartet')
    }
  }
}

describe('Workflow-Definitionen / Statusableitung', () => {
  it('pinnt die exakten Phasen, Schritte und Flags beider Workflows', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    await createTestCase(cm)
    const snap = cm.getSnapshot()

    const ir = snap.workflows.ir
    expect(ir.mode).toBe('ir')
    expect(ir.title).toBe('Nachher · Incident Response')
    expect(ir.version).toBe('2026.1')
    expect(ir.phases.map((p) => [p.id, p.title])).toEqual([
      ['case', 'Fallakte & Beweise'],
      ['scope', '0 · Scope & Freigabe'],
      ['prep', 'A · Vorbereitung'],
      ['detect', 'B1–B4 · Erkennung'],
      ['persist', 'B5 · Persistenz offline'],
      ['logs', 'B6 · Event-Logs'],
      ['hunt', 'B7 · Suchliste'],
      ['hash', 'B8–B9 · Hashes & Abbau'],
      ['report', 'Bericht & Freigabe']
    ])
    expect(ir.phases.map((p) => p.steps.map((s) => s.id))).toEqual([
      ['E1', 'E2'],
      ['G0'],
      ['A0', 'A1', 'A2', 'A3'],
      ['B1', 'B2', 'B3', 'B4'],
      ['B5a', 'B5b'],
      ['B6'],
      ['B7'],
      ['B8', 'B9'],
      ['R']
    ])
    const hard = snap.workflows.hardening
    expect(hard.mode).toBe('hardening')
    expect(hard.title).toBe('Vorher · Härtung')
    expect(hard.version).toBe('2026.1')
    expect(hard.phases.map((p) => [p.id, p.title])).toEqual([
      ['hard', 'H · Härtung'],
      ['report', 'Bericht']
    ])
    expect(hard.phases.map((p) => p.steps.map((s) => s.id))).toEqual([
      ['H1', 'H2', 'H3', 'H4'],
      ['HR']
    ])

    const e1 = stepOf(snap, 'ir', 'E1')
    expect(e1).toMatchObject({
      phaseId: 'case',
      title: 'Evidence importieren & hashen',
      capability: 'builtin',
      kind: 'evidence_import',
      approvalRequired: true,
      requiresGate: false,
      allowNotApplicable: false,
      runbookId: 'evidence',
      status: 'ready'
    })
    const e2 = stepOf(snap, 'ir', 'E2')
    expect(e2).toMatchObject({
      title: 'Audit-Log verifizieren',
      capability: 'builtin',
      kind: 'audit_verify',
      approvalRequired: true,
      requiresGate: false,
      runbookId: 'evidence',
      status: 'ready'
    })
    const g0 = stepOf(snap, 'ir', 'G0')
    expect(g0).toMatchObject({
      title: 'Gate 0 — Scope, Freigabe & Backup vor Erstzugriff',
      capability: 'builtin',
      kind: 'gate',
      approvalRequired: false,
      requiresGate: false,
      allowNotApplicable: false,
      runbookId: 'gate-0',
      status: 'ready',
      approval: null
    })

    const plannedIr = ['A0', 'A1', 'A2', 'A3', 'B1', 'B2', 'B3', 'B4', 'B5a', 'B5b', 'B6', 'B7', 'B8', 'B9']
    for (const id of plannedIr) {
      const s = stepOf(snap, 'ir', id)
      expect(s.capability, id).toBe('planned')
      expect(s.kind, id).toBe('tool')
      expect(s.approvalRequired, id).toBe(true)
      expect(s.requiresGate, id).toBe(true)
      expect(s.runbookId, id).toBe('ir-runbook')
      expect(s.status, id).toBe('blocked')
      expect(s.blockReason, id).toBe('capability_planned')
      expect(s.approval, id).toBeNull()
    }
    expect(stepOf(snap, 'ir', 'B5a').allowNotApplicable).toBe(false)
    expect(stepOf(snap, 'ir', 'B5b').allowNotApplicable).toBe(true)
    expect(stepOf(snap, 'ir', 'B5b').title).toBe('autorunsc — nur Variante B')
    expect(stepOf(snap, 'ir', 'A0').title).toBe('Scan-VM härten')
    expect(stepOf(snap, 'ir', 'A1').title).toBe('Mount verifizieren (read-only)')
    expect(stepOf(snap, 'ir', 'A2').title).toBe('YARA-Kompilat bauen')
    expect(stepOf(snap, 'ir', 'A3').title).toBe('Loki signaturfähig machen')
    expect(stepOf(snap, 'ir', 'B1').title).toBe('YARA-Scan')
    expect(stepOf(snap, 'ir', 'B2').title).toBe('Fehlerprotokoll auswerten')
    expect(stepOf(snap, 'ir', 'B3').title).toBe('Loki')
    expect(stepOf(snap, 'ir', 'B4').title).toBe('THOR Lite')
    expect(stepOf(snap, 'ir', 'B5a').title).toBe('Persistenz offline — Hive-Kopien')
    expect(stepOf(snap, 'ir', 'B6').title).toBe('Chainsaw hunt, gaps, shimcache & srum')
    expect(stepOf(snap, 'ir', 'B7').title).toBe('Suchliste prüfen (sigcheck, streams, Chainsaw)')
    expect(stepOf(snap, 'ir', 'B8').title).toBe('Hashes & Protokoll')
    expect(stepOf(snap, 'ir', 'B9').title).toBe('Abbau & Quell-Hash vergleichen')

    const r = stepOf(snap, 'ir', 'R')
    expect(r).toMatchObject({
      title: 'Bericht erstellen & exportieren',
      capability: 'builtin',
      kind: 'report_export',
      approvalRequired: true,
      requiresGate: true,
      runbookId: 'ir-runbook',
      status: 'blocked',
      blockReason: 'gate0'
    })

    for (const id of ['H1', 'H2', 'H3', 'H4']) {
      const s = stepOf(snap, 'hardening', id)
      expect(s.capability, id).toBe('planned')
      expect(s.kind, id).toBe('tool')
      expect(s.approvalRequired, id).toBe(true)
      expect(s.requiresGate, id).toBe(false)
      expect(s.runbookId, id).toBe('hardening-runbook')
      expect(s.status, id).toBe('blocked')
      expect(s.blockReason, id).toBe('capability_planned')
    }
    expect(stepOf(snap, 'hardening', 'HR')).toMatchObject({
      title: 'Härtungsbericht erstellen & exportieren',
      capability: 'builtin',
      kind: 'report_export',
      approvalRequired: true,
      requiresGate: false,
      runbookId: 'hardening-runbook',
      status: 'ready'
    })

    // Gate blockiert IR-abhängige Schritte, aber nicht E1/E2 noch Hardening
    expect(stepOf(snap, 'ir', 'A0').status).toBe('blocked')
    expect(stepOf(snap, 'ir', 'R').blockReason).toBe('gate0')
    expect(stepOf(snap, 'ir', 'E1').status).toBe('ready')
    expect(stepOf(snap, 'ir', 'E2').status).toBe('ready')
    expect(stepOf(snap, 'hardening', 'HR').status).toBe('ready')
  })
})

describe('Gate 0', () => {
  it('validiert Formular, trimmt Texte und invalidiert die Entscheidung bei geänderter Grundlage', async () => {
    const base = await makeTempDir()
    let tick = Date.parse('2026-06-01T08:00:00.000Z')
    const cm = makeManager(base, {
      now: () => new Date((tick += 1000))
    })
    await createTestCase(cm)

    const errs: Array<() => Promise<unknown>> = [
      () =>
        cm.saveGate0Form({
          scopeDescription: 123 as any,
          authorizer: 'A',
          authorizationConfirmed: true,
          authorizationEvidence: '',
          backupBeforeAccess: 'yes',
          backupEvidence: ''
        }),
      () =>
        cm.saveGate0Form({
          scopeDescription: 'S',
          authorizer: 'A',
          authorizationConfirmed: 'true' as any,
          authorizationEvidence: '',
          backupBeforeAccess: 'yes',
          backupEvidence: ''
        }),
      () =>
        cm.saveGate0Form({
          scopeDescription: 'S',
          authorizer: 'A',
          authorizationConfirmed: true,
          authorizationEvidence: '',
          backupBeforeAccess: 'maybe' as any,
          backupEvidence: ''
        }),
      () =>
        cm.saveGate0Form({
          scopeDescription: 'x'.repeat(5001),
          authorizer: 'A',
          authorizationConfirmed: true,
          authorizationEvidence: '',
          backupBeforeAccess: 'yes',
          backupEvidence: ''
        })
    ]
    for (const fn of errs) {
      expect((await captureCoreError(fn)).code).toBe('INVALID_INPUT')
    }

    const saved = await cm.saveGate0Form({
      scopeDescription: '  Scope HOST-01  ',
      authorizer: '  Muster GmbH IT  ',
      authorizationConfirmed: true,
      authorizationEvidence: '  Mail  ',
      backupBeforeAccess: 'yes',
      backupEvidence: '  Job 42  '
    })
    expect(saved.gate0).toMatchObject({
      scopeDescription: 'Scope HOST-01',
      authorizer: 'Muster GmbH IT',
      authorizationConfirmed: true,
      authorizationEvidence: 'Mail',
      backupBeforeAccess: 'yes',
      backupEvidence: 'Job 42',
      decision: 'open',
      conditions: '',
      decidedAt: null,
      decidedBy: null
    })
    expect(saved.gate0.updatedAt).toBeTruthy()
    expect(saved.gate0.updatedAt! >= saved.header.createdAt).toBe(true)
    expect(saved.audit.recent[0].action).toBe('gate0.form_saved')
    expect(saved.audit.recent[0].entityType).toBe('gate0')

    const decided = await cm.decideGate0({
      decision: 'approved_with_conditions',
      conditions: '  Nur gescannte Wiederherstellung  '
    })
    expect(decided.gate0.decision).toBe('approved_with_conditions')
    expect(decided.gate0.conditions).toBe('Nur gescannte Wiederherstellung')
    expect(decided.gate0.decidedAt).toBeTruthy()
    expect(decided.gate0.decidedAt! >= saved.gate0.updatedAt!).toBe(true)
    expect(decided.gate0.decidedBy).toBe('tester')
    expect(decided.audit.recent[0].action).toBe('gate0.decided')
    expect(decided.audit.recent[0].details).toEqual({
      decision: 'approved_with_conditions',
      conditions: 'Nur gescannte Wiederherstellung'
    })

    // Unveränderte Felder lassen die Entscheidung bestehen.
    const withoutChanges = await cm.saveGate0Form({
      scopeDescription: 'Scope HOST-01',
      authorizer: 'Muster GmbH IT',
      authorizationConfirmed: true,
      authorizationEvidence: 'Mail',
      backupBeforeAccess: 'yes',
      backupEvidence: 'Job 42'
    })
    expect(withoutChanges.gate0.decision).toBe('approved_with_conditions')
    expect(withoutChanges.gate0.conditions).toBe('Nur gescannte Wiederherstellung')
    expect(withoutChanges.gate0.decidedAt).toBe(decided.gate0.decidedAt)

    // Geänderte Grundlage -> Entscheidung wird ungültig. (Ersetzt bewusst die
    // frühere Testaussage, dass die Entscheidung trotz Formularänderung gültig bleibt.)
    const resaved = await cm.saveGate0Form({
      scopeDescription: 'Neuer Scope',
      authorizer: 'Muster GmbH IT',
      authorizationConfirmed: true,
      authorizationEvidence: '',
      backupBeforeAccess: 'no',
      backupEvidence: ''
    })
    expect(resaved.gate0.scopeDescription).toBe('Neuer Scope')
    expect(resaved.gate0.backupBeforeAccess).toBe('no')
    expect(resaved.gate0.decision).toBe('open')
    expect(resaved.gate0.conditions).toBe('')
    expect(resaved.gate0.decidedAt).toBeNull()
    expect(resaved.gate0.decidedBy).toBeNull()
    expect(resaved.audit.recent.some((e) => e.action === 'gate0.decision_invalidated')).toBe(true)
    expect(stepOf(resaved, 'ir', 'R')).toMatchObject({ status: 'blocked', blockReason: 'gate0' })
  })

  it('widerruft offene Freigaben Gate-abhängiger Schritte bei Formularänderung und Neuentscheidung', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    await createTestCase(cm)
    await fillGate0Valid(cm)
    await cm.decideGate0({ decision: 'approved', conditions: '' })

    const approved = await cm.approveStep('R')
    const rApproval = stepOf(approved, 'ir', 'R')
    expect(rApproval.status).toBe('approved')
    const oldApprovalId = rApproval.approval?.id
    expect(oldApprovalId).toBeTruthy()

    // Formularänderung nach Freigabe: Entscheidung ungültig + offene R-Freigabe widerrufen
    const changed = await cm.saveGate0Form({
      scopeDescription: 'Geänderter Scope',
      authorizer: 'Muster GmbH IT',
      authorizationConfirmed: true,
      authorizationEvidence: 'Mail',
      backupBeforeAccess: 'no',
      backupEvidence: ''
    })
    expect(changed.gate0.decision).toBe('open')
    const rAfterChange = stepOf(changed, 'ir', 'R')
    expect(rAfterChange.status).toBe('blocked')
    expect(rAfterChange.blockReason).toBe('gate0')
    expect(rAfterChange.approval).toBeNull()
    expect(
      changed.audit.recent.some(
        (e) =>
          e.action === 'approval.revoked' &&
          e.entityId === oldApprovalId &&
          (e.details as { reason?: string; stepId?: string }).reason === 'gate0_form_changed' &&
          (e.details as { stepId?: string }).stepId === 'R'
      )
    ).toBe(true)
    expect((await captureCoreError(() => cm.runStep('R', reportCtx('/tmp/out.md')))).code).toBe(
      'APPROVAL_REQUIRED'
    )

    // Auflagen-Freigabe -> R erneut freigeben -> Ablehnung widerruft die Freigabe
    await cm.decideGate0({
      decision: 'approved_with_conditions',
      conditions: 'Nur gescannte Wiederherstellung'
    })
    const reapproved = await cm.approveStep('R')
    expect(stepOf(reapproved, 'ir', 'R').status).toBe('approved')
    const newApprovalId = stepOf(reapproved, 'ir', 'R').approval?.id
    expect(newApprovalId).not.toBe(oldApprovalId)

    const rejected = await cm.decideGate0({ decision: 'rejected', conditions: 'Kein Backup' })
    expect(stepOf(rejected, 'ir', 'R').status).toBe('blocked')
    expect(stepOf(rejected, 'ir', 'R').blockReason).toBe('gate_rejected')
    expect(stepOf(rejected, 'ir', 'R').approval).toBeNull()
    expect(
      rejected.audit.recent.some(
        (e) =>
          e.action === 'approval.revoked' &&
          e.entityId === newApprovalId &&
          (e.details as { reason?: string }).reason === 'gate0_decision_changed'
      )
    ).toBe(true)

    // Formular wieder auf Backup=ja setzen (invalidiert die Ablehnung) und erneut freigeben;
    // die alte Freigabe lebt dabei nicht wieder auf.
    await fillGate0Valid(cm)
    const approvedAgain = await cm.decideGate0({ decision: 'approved', conditions: '' })
    const rAgain = stepOf(approvedAgain, 'ir', 'R')
    expect(rAgain.status).toBe('ready')
    expect(rAgain.approval).toBeNull()
  })

  it('erzwingt Pflichtfelder und Entscheidungsregeln', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    await createTestCase(cm)

    // Ohne Pflichtfelder keine Entscheidung
    for (const input of [
      { decision: 'approved' as const, conditions: '' },
      { decision: 'approved_with_conditions' as const, conditions: 'Auflage' },
      { decision: 'rejected' as const, conditions: 'Begründung' }
    ]) {
      const err = await captureCoreError(() => cm.decideGate0(input))
      expect(err.code).toBe('GATE0_INCOMPLETE')
    }

    // authorizationConfirmed=false / backup leer bleiben unvollständig
    await cm.saveGate0Form({
      scopeDescription: 'Scope',
      authorizer: 'Auftraggeber',
      authorizationConfirmed: false,
      authorizationEvidence: '',
      backupBeforeAccess: 'yes',
      backupEvidence: ''
    })
    expect(
      (await captureCoreError(() => cm.decideGate0({ decision: 'approved', conditions: '' }))).code
    ).toBe('GATE0_INCOMPLETE')
    await cm.saveGate0Form({
      scopeDescription: 'Scope',
      authorizer: 'Auftraggeber',
      authorizationConfirmed: true,
      authorizationEvidence: '',
      backupBeforeAccess: '',
      backupEvidence: ''
    })
    expect(
      (await captureCoreError(() => cm.decideGate0({ decision: 'approved', conditions: '' }))).code
    ).toBe('GATE0_INCOMPLETE')

    // Backup 'no' -> approved verboten, approved_with_conditions erlaubt
    await cm.saveGate0Form({
      scopeDescription: 'Scope',
      authorizer: 'Auftraggeber',
      authorizationConfirmed: true,
      authorizationEvidence: '',
      backupBeforeAccess: 'no',
      backupEvidence: ''
    })
    const noBackup = await captureCoreError(() =>
      cm.decideGate0({ decision: 'approved', conditions: '' })
    )
    expect(noBackup.code).toBe('GATE0_RULE_VIOLATION')
    expect(noBackup.message).toContain('Backup')
    expect(cm.getSnapshot().gate0.decision).toBe('open')

    // approved_with_conditions braucht nicht-leere Auflagen
    expect(
      (
        await captureCoreError(() =>
          cm.decideGate0({ decision: 'approved_with_conditions', conditions: '   ' })
        )
      ).code
    ).toBe('GATE0_RULE_VIOLATION')
    const withConditions = await cm.decideGate0({
      decision: 'approved_with_conditions',
      conditions: 'Nur gescannte Wiederherstellung'
    })
    expect(withConditions.gate0.decision).toBe('approved_with_conditions')
    expect(stepOf(withConditions, 'ir', 'R').status).toBe('ready')
    expect(stepOf(withConditions, 'ir', 'G0').status).toBe('succeeded')
    expect(stepOf(withConditions, 'ir', 'A0').status).toBe('blocked')
    expect(stepOf(withConditions, 'ir', 'A0').blockReason).toBe('capability_planned')

    // rejected braucht Begründung; erneutes Entscheiden ist erlaubt und auditiert
    expect(
      (await captureCoreError(() => cm.decideGate0({ decision: 'rejected', conditions: '' }))).code
    ).toBe('GATE0_RULE_VIOLATION')
    const rejected = await cm.decideGate0({
      decision: 'rejected',
      conditions: 'Keine schriftliche Freigabe'
    })
    expect(rejected.gate0.decision).toBe('rejected')
    expect(stepOf(rejected, 'ir', 'G0').status).toBe('blocked')
    expect(stepOf(rejected, 'ir', 'G0').blockReason).toBe('gate_rejected')
    expect(stepOf(rejected, 'ir', 'R').status).toBe('blocked')
    expect(stepOf(rejected, 'ir', 'R').blockReason).toBe('gate_rejected')
    expect(stepOf(rejected, 'ir', 'A0').status).toBe('blocked')
    expect(stepOf(rejected, 'ir', 'A0').blockReason).toBe('capability_planned')
    expect(stepOf(rejected, 'ir', 'E1').status).toBe('ready')
    expect(stepOf(rejected, 'ir', 'E2').status).toBe('ready')
    const decidedEvents = rejected.audit.recent.filter((e) => e.action === 'gate0.decided')
    expect(decidedEvents).toHaveLength(2)

    // backup 'yes' + approved
    await fillGate0Valid(cm, { backupBeforeAccess: 'yes' })
    const approved = await cm.decideGate0({ decision: 'approved', conditions: '' })
    expect(approved.gate0.decision).toBe('approved')
    expect(stepOf(approved, 'ir', 'R').status).toBe('ready')
    expect(stepOf(approved, 'ir', 'A0').status).toBe('blocked')
    expect(stepOf(approved, 'ir', 'A0').blockReason).toBe('capability_planned')
    expect(stepOf(approved, 'ir', 'G0').status).toBe('succeeded')

    // Zu lange Conditions werden abgelehnt
    expect(
      (
        await captureCoreError(() =>
          cm.decideGate0({ decision: 'rejected', conditions: 'x'.repeat(5001) })
        )
      ).code
    ).toBe('INVALID_INPUT')
    expect(
      (await captureCoreError(() => cm.decideGate0({ decision: 'open' as any, conditions: '' }))).code
    ).toBe('INVALID_INPUT')
  })
})

describe('Freigaben und Step-Ausführung', () => {
  it('gibt nur builtin-Schritte frei, bindet Hash/Version und blockiert geplante Schritte', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base, { actor: 'Operator A' })
    await createTestCase(cm)

    // Nicht freigebbar: gate, planned, unbekannt
    expect((await captureCoreError(() => cm.approveStep('G0'))).code).toBe('STEP_NOT_APPROVABLE')
    expect((await captureCoreError(() => cm.approveStep('A0'))).code).toBe('STEP_NOT_APPROVABLE')
    expect((await captureCoreError(() => cm.approveStep('H1'))).code).toBe('STEP_NOT_APPROVABLE')
    expect((await captureCoreError(() => cm.approveStep('B5b'))).code).toBe('STEP_NOT_APPROVABLE')
    expect((await captureCoreError(() => cm.approveStep('NOPE'))).code).toBe('STEP_NOT_FOUND')

    // Geplante Steps sind nie ausführbar (auch nach Gate-Freigabe)
    await fillGate0Valid(cm)
    await cm.decideGate0({ decision: 'approved', conditions: '' })
    for (const id of ['A0', 'B1', 'B5b', 'H1', 'G0']) {
      const err = await captureCoreError(() => cm.runStep(id, noPickerCtx()))
      expect(err.code, id).toBe('STEP_NOT_EXECUTABLE')
    }
    expect((await captureCoreError(() => cm.runStep('NOPE', noPickerCtx()))).code).toBe(
      'STEP_NOT_FOUND'
    )

    // R ist ohne Gate-Freigabe blockiert; HR nicht
    const base2 = await makeTempDir()
    const cm2 = makeManager(base2, { actor: 'Operator A' })
    await createTestCase(cm2)
    expect((await captureCoreError(() => cm2.approveStep('R'))).code).toBe('INVALID_STEP_STATE')
    const hrApproved = await cm2.approveStep('HR')
    expect(stepOf(hrApproved, 'hardening', 'HR').status).toBe('approved')
    expect((await captureCoreError(() => cm2.approveStep('HR'))).code).toBe('INVALID_STEP_STATE')

    // E1 freigeben -> Approval-Felder
    const approved = await cm.approveStep('E1')
    const e1 = stepOf(approved, 'ir', 'E1')
    expect(e1.status).toBe('approved')
    expect(e1.approval).not.toBeNull()
    expect(e1.approval?.stepId).toBe('E1')
    expect(e1.approval?.approvedBy).toBe('Operator A')
    expect(e1.approval?.workflowVersion).toBe('2026.1')
    expect(e1.approval?.definitionHash).toMatch(/^[0-9a-f]{64}$/)
    expect(e1.approval?.paramsHash).toBe(sha256Hex(canonicalJson({})))
    expect(e1.approval?.consumedAt).toBeNull()
    expect(e1.approval?.revokedAt).toBeNull()
    expect(approved.audit.recent[0].action).toBe('step.approved')
    expect(approved.audit.recent[0].entityId).toBe('E1')

    // Doppelte Freigabe im Status approved verboten
    expect((await captureCoreError(() => cm.approveStep('E1'))).code).toBe('INVALID_STEP_STATE')
  })

  it('ruft Picker vor Verbrauch der Freigabe auf und bricht bei Abbruch unverändert ab', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    await createTestCase(cm)

    // Ohne Freigabe wird kein Picker aufgerufen
    let pickerCalled = false
    const noApproval = await captureCoreError(() =>
      cm.runStep(
        'E1',
        evidenceCtx(['x'], () => {
          pickerCalled = true
        })
      )
    )
    expect(noApproval.code).toBe('APPROVAL_REQUIRED')
    expect(pickerCalled).toBe(false)

    await cm.approveStep('E1')
    const before = cm.getSnapshot()
    const middle = await cm.runStep(
      'E1',
      evidenceCtx(null, () => {
        const snap = cm.getSnapshot()
        const step = stepOf(snap, 'ir', 'E1')
        expect(step.status).toBe('approved')
        expect(step.approval?.consumedAt).toBeNull()
        expect(snap.audit.count).toBe(before.audit.count)
        expect(snap.audit.headHash).toBe(before.audit.headHash)
      })
    )
    expect(middle.canceled).toBe(true)
    expect(middle.snapshot.audit.count).toBe(before.audit.count)
    expect(stepOf(middle.snapshot, 'ir', 'E1').status).toBe('approved')
    expect(stepOf(middle.snapshot, 'ir', 'E1').approval?.consumedAt).toBeNull()
  })

  it('importiert Evidence über E1 mehrfach nach Neufreigabe und behandelt Fehlerfälle', async () => {
    const srcDir = await makeTempDir('secops-src-')
    const fileA = path.join(srcDir, 'beweis-a.txt')
    const fileB = path.join(srcDir, 'beweis-b.txt')
    await fsp.writeFile(fileA, 'synthetischer Inhalt HOST-01')
    await fsp.writeFile(fileB, 'zweite Datei Muster GmbH')

    const base = await makeTempDir()
    const cm = makeManager(base)
    const { caseId, caseDir } = await createTestCase(cm)
    const approved = await cm.approveStep('E1')

    const result = await cm.runStep('E1', evidenceCtx([fileA, fileB]))
    expect(result.canceled).toBe(false)
    expect(result.message).toBe('2 Datei(en) importiert.')
    expect(result.data).toEqual({ imported: 2 })
    expect(result.snapshot.evidence).toHaveLength(2)
    expect(result.snapshot.evidence.map((e) => e.originalName).sort()).toEqual([
      'beweis-a.txt',
      'beweis-b.txt'
    ])
    const e1 = stepOf(result.snapshot, 'ir', 'E1')
    expect(e1.status).toBe('succeeded')
    expect(e1.lastError).toBeNull()
    expect(e1.lastRunAt).not.toBeNull()
    expect(e1.approval?.consumedAt).not.toBeNull()
    expect(result.snapshot.audit.recent[0].action).toBe('step.succeeded')
    const actions = result.snapshot.audit.recent.map((e) => e.action)
    expect(actions).toContain('step.started')
    expect(actions.filter((a) => a === 'evidence.imported')).toHaveLength(2)
    expect(approved.audit.count).toBeLessThan(result.snapshot.audit.count)

    // Freigabe ist verbraucht -> kein erneuter Lauf ohne neue Freigabe.
    expect((await captureCoreError(() => cm.runStep('E1', evidenceCtx([fileA])))).code).toBe(
      'APPROVAL_REQUIRED'
    )
    // Succeeded ist wiederholbar: erneute Freigabe (neue ID), zweiter Import, Audit bleibt erhalten.
    const secondApproval = await cm.approveStep('E1')
    const secondStep = stepOf(secondApproval, 'ir', 'E1')
    expect(secondStep.status).toBe('approved')
    expect(secondStep.approval?.id).not.toBe(e1.approval?.id)
    expect(secondStep.approval?.consumedAt).toBeNull()
    const secondRun = await cm.runStep('E1', evidenceCtx([fileA]))
    expect(secondRun.canceled).toBe(false)
    expect(secondRun.message).toBe('1 Datei(en) importiert.')
    expect(secondRun.snapshot.evidence).toHaveLength(3)
    expect(stepOf(secondRun.snapshot, 'ir', 'E1').status).toBe('succeeded')
    expect(
      secondRun.snapshot.audit.recent.filter((e) => e.action === 'evidence.imported')
    ).toHaveLength(3)

    // Fehlerfall: fehlende Quelle -> Step failed, Freigabe verbraucht, STEP_FAILED
    const base2 = await makeTempDir()
    const cm2 = makeManager(base2)
    const c2 = await createTestCase(cm2)
    await cm2.approveStep('E1')
    const missing = path.join(srcDir, 'gibt-es-nicht.txt')
    const failed = await captureCoreError(() => cm2.runStep('E1', evidenceCtx([missing])))
    expect(failed.code).toBe('STEP_FAILED')
    const snapFailed = cm2.getSnapshot()
    const failedStep = stepOf(snapFailed, 'ir', 'E1')
    expect(failedStep.status).toBe('failed')
    expect(failedStep.lastError).toBe('Evidence-Quelle ist nicht lesbar.')
    expect(failedStep.lastError).not.toContain(srcDir)
    expect(failedStep.approval?.consumedAt).not.toBeNull()
    expect(snapFailed.audit.recent[0].action).toBe('step.failed')
    expect(snapFailed.evidence).toHaveLength(0)

    // failed -> Neufreigabe möglich, alte (konsumierte) Freigabe bleibt, neue ist aktiv
    const reapproved = await cm2.approveStep('E1')
    const reStep = stepOf(reapproved, 'ir', 'E1')
    expect(reStep.status).toBe('approved')
    expect(reStep.approval?.id).not.toBe(failedStep.approval?.id)
    expect(reStep.approval?.consumedAt).toBeNull()
    expect(reStep.lastError).toBe('Evidence-Quelle ist nicht lesbar.')
    const runAgain = await cm2.runStep('E1', evidenceCtx([fileA]))
    expect(runAgain.canceled).toBe(false)
    expect(stepOf(runAgain.snapshot, 'ir', 'E1').status).toBe('succeeded')
    expect(runAgain.snapshot.evidence).toHaveLength(1)

    // Definition-Pinning + Neustart: Definitionen kommen aus der DB
    await cm2.lock()
    const reopened = await cm2.openWithPassphrase(c2.caseId, TEST_PASSPHRASE)
    expect(reopened.workflows.ir.title).toBe('Nachher · Incident Response')
    expect(reopened.workflows.ir.phases[0].steps[0].id).toBe('E1')
    expect(stepOf(reopened, 'ir', 'E1').status).toBe('succeeded')
    expect(reopened.header.title).toBe('Muster GmbH Fall')
    expect(caseId).toBeTruthy()
    expect(caseDir).toBeTruthy()
  })

  it('führt audit_verify aus, schreibt audit.verified und markiert bei Tamper failed', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    await createTestCase(cm)
    await cm.approveStep('E2')
    const run = await cm.runStep('E2', noPickerCtx())
    expect(run.canceled).toBe(false)
    expect(run.data?.valid).toBe(true)
    expect(typeof run.data?.checked).toBe('number')
    expect(run.data?.headSeq).toBe(run.data?.checked)
    expect(run.data?.headHash).toMatch(/^[0-9a-f]{64}$/)
    expect(stepOf(run.snapshot, 'ir', 'E2').status).toBe('succeeded')
    // nach audit.verified + step.succeeded liegen 2 weitere Einträge nach dem geprüften Head
    expect(run.snapshot.audit.headSeq).toBe(Number(run.data?.headSeq) + 2)
    const verifiedEntry = run.snapshot.audit.recent.find((e) => e.action === 'audit.verified')
    expect(verifiedEntry).toBeTruthy()
    const verify = await cm.verifyAudit()
    expect(verify.valid).toBe(true)
    await cm.lock()

    // Audit-Tamper in frischem Fall -> E2 läuft auf failed
    const base2 = await makeTempDir()
    const cm2 = makeManager(base2)
    const c2 = await createTestCase(cm2)
    await cm2.lock()
    await mutateCaseDb(c2.caseDir, TEST_PASSPHRASE, ({ db }) => {
      db.run('DROP TRIGGER audit_log_no_update')
      db.run("UPDATE audit_log SET details_json = '{\"tampered\":true}' WHERE seq = 1")
      db.exec(AUDIT_TRIGGER_SQL)
    })
    await cm2.openWithPassphrase(c2.caseId, TEST_PASSPHRASE)
    await cm2.approveStep('E2')
    const err = await captureCoreError(() => cm2.runStep('E2', noPickerCtx()))
    expect(err.code).toBe('STEP_FAILED')
    const snap = cm2.getSnapshot()
    const e2 = stepOf(snap, 'ir', 'E2')
    expect(e2.status).toBe('failed')
    expect(e2.lastError).toMatch(/fehlgeschlagen/i)
    expect(snap.audit.recent[0].action).toBe('step.failed')
  })

  it('bindet Freigaben an Definition-Hash, Params-Hash und Workflow-Version', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    const { caseId, caseDir } = await createTestCase(cm)
    await cm.approveStep('E1')
    const oldHash = stepOf(cm.getSnapshot(), 'ir', 'E1').approval?.definitionHash
    await cm.lock()

    // Definition in gepinnter DB ändern -> neuer Definition-Hash, alte Freigabe ungültig
    await mutateCaseDb(caseDir, TEST_PASSPHRASE, ({ db }) => {
      const row = db.exec(
        "SELECT value FROM case_meta WHERE key = 'workflow_definition'"
      )[0].values[0][0] as string
      const defs = JSON.parse(row)
      const step = defs.ir.phases[0].steps.find((s: any) => s.id === 'E1')
      step.description = 'Geänderte Beschreibung durch DB-Pinning-Test'
      db.run("UPDATE case_meta SET value = ? WHERE key = 'workflow_definition'", [
        JSON.stringify(defs)
      ])
    })
    const reopened = await cm.openWithPassphrase(caseId, TEST_PASSPHRASE)
    const e1 = stepOf(reopened, 'ir', 'E1')
    expect(e1.description).toBe('Geänderte Beschreibung durch DB-Pinning-Test')
    expect(e1.status).toBe('ready')
    expect(e1.approval).toBeNull()
    expect((await captureCoreError(() => cm.runStep('E1', evidenceCtx([])))).code).toBe(
      'APPROVAL_REQUIRED'
    )
    const reapproved = await cm.approveStep('E1')
    expect(stepOf(reapproved, 'ir', 'E1').approval?.definitionHash).not.toBe(oldHash)
    await cm.lock()

    // params_hash manipulieren -> Bindung schlägt fehl
    await mutateCaseDb(caseDir, TEST_PASSPHRASE, ({ db }) => {
      db.run("UPDATE approvals SET params_hash = ? WHERE id = ?", [
        '0'.repeat(64),
        stepOf(reapproved, 'ir', 'E1').approval!.id
      ])
    })
    await cm.openWithPassphrase(caseId, TEST_PASSPHRASE)
    expect(stepOf(cm.getSnapshot(), 'ir', 'E1').status).toBe('ready')
    expect((await captureCoreError(() => cm.runStep('E1', evidenceCtx([])))).code).toBe(
      'APPROVAL_REQUIRED'
    )
    await cm.approveStep('E1')
    await cm.lock()

    // workflow_version manipulieren -> Bindung schlägt fehl
    await mutateCaseDb(caseDir, TEST_PASSPHRASE, ({ db }) => {
      db.run("UPDATE approvals SET workflow_version = '0.0' WHERE step_id = 'E1' AND revoked_at IS NULL")
    })
    await cm.openWithPassphrase(caseId, TEST_PASSPHRASE)
    expect(stepOf(cm.getSnapshot(), 'ir', 'E1').status).toBe('ready')
    expect((await captureCoreError(() => cm.runStep('E1', evidenceCtx([])))).code).toBe(
      'APPROVAL_REQUIRED'
    )
  })

  it('erlaubt not_applicable nur mit allowNotApplicable, Begründung und gültiger Freigabe', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    await createTestCase(cm)
    await fillGate0Valid(cm)
    await cm.decideGate0({ decision: 'approved', conditions: '' })

    await cm.approveStep('E1')
    const notAllowed = await captureCoreError(() => cm.markStepNotApplicable('E1', 'Nicht nötig'))
    expect(notAllowed.code).toBe('NOT_APPLICABLE_NOT_ALLOWED')
    expect(
      (await captureCoreError(() => cm.markStepNotApplicable('NOPE', 'Nicht nötig'))).code
    ).toBe('STEP_NOT_FOUND')

    // B5b erlaubt N/A, ist in Scheibe 1 aber geplant/blockiert und damit nicht freigebbar
    expect(
      (await captureCoreError(() => cm.markStepNotApplicable('B5b', ' ab '))).code
    ).toBe('INVALID_INPUT')
    expect(
      (await captureCoreError(() => cm.markStepNotApplicable('B5b', '   '))).code
    ).toBe('INVALID_INPUT')
    const noApproval = await captureCoreError(() =>
      cm.markStepNotApplicable('B5b', 'Nicht benötigt, da Variante A')
    )
    expect(noApproval.code).toBe('APPROVAL_REQUIRED')
    expect(stepOf(cm.getSnapshot(), 'ir', 'B5b').status).toBe('blocked')
    expect(stepOf(cm.getSnapshot(), 'ir', 'B5b').notApplicableReason).toBeNull()
  })
})
