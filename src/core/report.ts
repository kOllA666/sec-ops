import type {
  BackupAnswer,
  CaseSnapshot,
  GateDecision,
  PhaseView,
  StepStatus,
  StepView,
  WorkflowMode,
  WorkflowView
} from '../shared/types'

export const REPORT_WARNING =
  'KLARTEXT-EXPORT – enthält personenbezogene Daten; geschützt aufbewahren.'

function mdCell(value: string | null | undefined): string {
  if (value === null || value === undefined || value === '') return '—'
  return String(value)
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ')
}

function gateDecisionLabel(decision: GateDecision): string {
  switch (decision) {
    case 'open':
      return 'offen'
    case 'approved':
      return 'freigegeben'
    case 'approved_with_conditions':
      return 'freigegeben mit Auflagen'
    case 'rejected':
      return 'abgelehnt'
  }
}

function backupLabel(answer: BackupAnswer): string {
  switch (answer) {
    case 'yes':
      return 'ja'
    case 'no':
      return 'nein'
    case 'unknown':
      return 'unbekannt'
    case '':
      return '—'
  }
}

function statusLabel(status: StepStatus): string {
  switch (status) {
    case 'blocked':
      return 'blockiert'
    case 'ready':
      return 'bereit'
    case 'approved':
      return 'freigegeben'
    case 'running':
      return 'läuft'
    case 'succeeded':
      return 'erfolgreich'
    case 'failed':
      return 'fehlgeschlagen'
    case 'not_applicable':
      return 'nicht anwendbar'
  }
}

function modeLabel(mode: WorkflowMode): string {
  return mode === 'ir' ? 'Nachher · Incident Response' : 'Vorher · Härtung'
}

function approvalCell(step: StepView): string {
  const approval = step.approval
  if (!approval) return '—'
  let text = `${approval.id} · ${approval.approvedBy} · ${approval.approvedAt}`
  if (approval.consumedAt) text += ` · konsumiert ${approval.consumedAt}`
  if (approval.revokedAt) text += ` · widerrufen ${approval.revokedAt}`
  return text
}

function renderWorkflow(workflow: WorkflowView): string[] {
  const lines: string[] = []
  lines.push(`## Workflow — ${workflow.title} (Version ${workflow.version})`)
  lines.push('')
  for (const phase of workflow.phases as PhaseView[]) {
    lines.push(`### ${phase.title}`)
    lines.push('')
    lines.push(
      '| Schritt | Titel | Status | Blockgrund | Freigabe | N/A-Grund | Fehler | Letzter Lauf |'
    )
    lines.push('| --- | --- | --- | --- | --- | --- | --- | --- |')
    for (const step of phase.steps) {
      lines.push(
        `| ${mdCell(step.id)} | ${mdCell(step.title)} | ${mdCell(statusLabel(step.status))} | ${mdCell(
          step.blockReason
        )} | ${mdCell(approvalCell(step))} | ${mdCell(step.notApplicableReason)} | ${mdCell(
          step.lastError
        )} | ${mdCell(step.lastRunAt)} |`
      )
    }
    lines.push('')
  }
  return lines
}

/**
 * Erzeugt einen deterministischen Markdown-Bericht aus dem Snapshot.
 * Keine Geheimnisse, keine aktuellen Systemdaten außer den im Snapshot
 * enthaltenen absoluten Zeitstempeln.
 */
export function generateReportMarkdown(snapshot: CaseSnapshot, mode: WorkflowMode): string {
  const workflow = snapshot.workflows[mode]
  const lines: string[] = []
  const headTs = snapshot.audit.recent.length > 0 ? snapshot.audit.recent[0].ts : null

  lines.push(`# Sec-Ops Bericht — ${modeLabel(mode)}`)
  lines.push('')
  lines.push(`> **${REPORT_WARNING}**`)
  lines.push('')
  lines.push('## Falldaten')
  lines.push('')
  lines.push(`- **Fall-ID:** ${mdCell(snapshot.header.caseId)}`)
  lines.push(`- **Titel:** ${mdCell(snapshot.header.title)}`)
  lines.push(`- **Kunde:** ${mdCell(snapshot.header.customer)}`)
  lines.push(`- **Angelegt:** ${mdCell(snapshot.header.createdAt)}`)
  lines.push(`- **Workflow-Version:** ${mdCell(snapshot.header.workflowVersion)}`)
  lines.push(`- **Modus:** ${modeLabel(mode)}`)
  lines.push(`- **Stand (letzter Audit-Eintrag):** ${mdCell(headTs)}`)
  lines.push('')

  lines.push('## Gate 0 — Scope, Freigabe & Backup vor Erstzugriff')
  lines.push('')
  lines.push(`- **Entscheidung:** ${gateDecisionLabel(snapshot.gate0.decision)}`)
  lines.push(`- **Auflagen / Begründung:** ${mdCell(snapshot.gate0.conditions)}`)
  lines.push(`- **Entschieden am:** ${mdCell(snapshot.gate0.decidedAt)}`)
  lines.push(`- **Entschieden von:** ${mdCell(snapshot.gate0.decidedBy)}`)
  lines.push(`- **Scope / Auftrag:** ${mdCell(snapshot.gate0.scopeDescription)}`)
  lines.push(`- **Auftraggeber / Freigabe:** ${mdCell(snapshot.gate0.authorizer)}`)
  lines.push(
    `- **Schriftliche Freigabe bestätigt:** ${snapshot.gate0.authorizationConfirmed ? 'ja' : 'nein'}`
  )
  lines.push(`- **Nachweis Freigabe:** ${mdCell(snapshot.gate0.authorizationEvidence)}`)
  lines.push(
    `- **Backup vor Erstzugriff:** ${backupLabel(snapshot.gate0.backupBeforeAccess)}`
  )
  lines.push(`- **Nachweis Backup:** ${mdCell(snapshot.gate0.backupEvidence)}`)
  lines.push(`- **Zuletzt aktualisiert:** ${mdCell(snapshot.gate0.updatedAt)}`)
  lines.push('')

  lines.push('## Evidence')
  lines.push('')
  if (snapshot.evidence.length === 0) {
    lines.push('Keine Evidence importiert.')
  } else {
    lines.push('| Name | Größe (Bytes) | SHA-256 | Importiert | Importiert von |')
    lines.push('| --- | ---: | --- | --- | --- |')
    for (const ev of snapshot.evidence) {
      lines.push(
        `| ${mdCell(ev.originalName)} | ${ev.size} | ${mdCell(ev.sha256)} | ${mdCell(
          ev.importedAt
        )} | ${mdCell(ev.importedBy)} |`
      )
    }
  }
  lines.push('')

  lines.push(...renderWorkflow(workflow))

  lines.push('## Audit-Anker')
  lines.push('')
  lines.push(`- **Einträge:** ${snapshot.audit.count}`)
  lines.push(`- **Head Seq:** ${snapshot.audit.headSeq}`)
  lines.push(`- **Head Hash:** ${mdCell(snapshot.audit.headHash)}`)
  lines.push('')

  return lines.join('\n')
}
