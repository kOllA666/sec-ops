import { useState } from 'react'
import type { CaseSnapshot, Gate0State, StepView } from '../../../shared/types'
import { STATUS_LABEL, blockReasonLabel, errorMessage, formatDateTime } from '../lib/format'
import { Gate0Panel } from './Gate0Panel'
import { StatusBadge } from './ui'
import type { ConfirmRequest, ToastKind } from './ui'

interface StepDetailProps {
  step: StepView
  gate0: Gate0State
  onSnapshot: (snapshot: CaseSnapshot) => void
  onOpenRunbook: (runbookId: string) => void
  onError: (message: string) => void
  onToast: (kind: ToastKind, text: string) => void
  askConfirm: (request: ConfirmRequest) => Promise<boolean>
}

type StepBusy = 'approve' | 'run' | 'na' | null

const REPORT_CONFIRM_TEXT =
  'Bericht ist KLARTEXT und enthält personenbezogene Daten – Export bewusst bestätigen'

function runButtonLabel(step: StepView): string {
  if (step.kind === 'evidence_import') return 'Dateien auswählen & importieren'
  return 'Starten'
}

export function StepDetail({
  step,
  gate0,
  onSnapshot,
  onOpenRunbook,
  onError,
  onToast,
  askConfirm
}: StepDetailProps) {
  const [busy, setBusy] = useState<StepBusy>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [naReason, setNaReason] = useState('')

  const isBusy = busy !== null
  const blockLabel = blockReasonLabel(step.blockReason)

  async function handleApprove() {
    if (isBusy) return
    setBusy('approve')
    setActionError(null)
    setNotice(null)
    try {
      const snapshot = await window.secops.steps.approve({ stepId: step.id })
      onSnapshot(snapshot)
      onToast('ok', `Schritt ${step.id} freigegeben.`)
    } catch (err) {
      const message = errorMessage(err)
      setActionError(message)
      onError(message)
    } finally {
      setBusy(null)
    }
  }

  async function handleRun() {
    if (isBusy) return
    setActionError(null)
    setNotice(null)

    if (step.kind === 'report_export') {
      setBusy('run')
      const confirmed = await askConfirm({
        title: 'Bericht exportieren',
        message: REPORT_CONFIRM_TEXT,
        confirmLabel: 'OK',
        cancelLabel: 'Abbrechen'
      })
      if (!confirmed) {
        setBusy(null)
        return
      }
    }

    setBusy('run')
    try {
      const result = await window.secops.steps.run({ stepId: step.id })
      onSnapshot(result.snapshot)
      if (result.canceled) {
        setNotice('Abgebrochen – keine Änderung.')
        onToast('info', 'Abgebrochen – keine Änderung.')
      } else if (result.message) {
        setNotice(result.message)
        onToast('ok', result.message)
      } else {
        onToast('ok', `Schritt ${step.id} ausgeführt.`)
      }
    } catch (err) {
      const message = errorMessage(err)
      setActionError(message)
      onError(message)
      try {
        const snapshot = await window.secops.cases.getSnapshot()
        onSnapshot(snapshot)
      } catch (reloadErr) {
        onError(errorMessage(reloadErr))
      }
    } finally {
      setBusy(null)
    }
  }

  async function handleNotApplicable() {
    const reason = naReason.trim()
    if (reason === '' || isBusy) return
    setBusy('na')
    setActionError(null)
    setNotice(null)
    try {
      const snapshot = await window.secops.steps.markNotApplicable({ stepId: step.id, reason })
      onSnapshot(snapshot)
      setNaReason('')
      onToast('ok', `Schritt ${step.id} als nicht anwendbar markiert.`)
    } catch (err) {
      const message = errorMessage(err)
      setActionError(message)
      onError(message)
    } finally {
      setBusy(null)
    }
  }

  return (
    <div className="step-detail">
      <p className="detail-eyebrow">
        Schritt {step.id}
        {step.capability === 'planned' ? ' · Plugin folgt' : ''}
      </p>
      <h2 className="detail-title" data-testid="step-detail-title">
        {step.title}
      </h2>
      <div className="row detail-badges">
        <StatusBadge status={step.status} />
        {step.capability === 'planned' && <span className="badge badge-planned">Plugin folgt</span>}
        {step.capability === 'builtin' && step.approvalRequired && step.kind !== 'gate' && (
          <span className="badge badge-muted">Freigabe erforderlich</span>
        )}
      </div>

      {step.status === 'blocked' && (
        <div className="notice notice-warn">
          <strong>Blockiert:</strong> {blockLabel ?? 'ohne näheren Grund'}
          {step.capability === 'planned' ? ' – dieser Schritt ist in Scheibe 1 nicht ausführbar.' : '.'}
        </div>
      )}

      <p className="detail-desc">{step.description}</p>

      <dl className="kv">
        <dt>Tool</dt>
        <dd>
          <code className="mono break">{step.tool}</code>
        </dd>
        <dt>Status</dt>
        <dd>
          {STATUS_LABEL[step.status]}
          {step.status === 'blocked' && blockLabel ? ` – ${blockLabel}` : ''}
        </dd>
        {step.runbookId && (
          <>
            <dt>Runbook</dt>
            <dd>
              <button
                type="button"
                className="btn-sm"
                onClick={() => {
                  if (step.runbookId) onOpenRunbook(step.runbookId)
                }}
              >
                Runbook öffnen
              </button>
            </dd>
          </>
        )}
        {step.lastRunAt && (
          <>
            <dt>Letzter Lauf</dt>
            <dd>{formatDateTime(step.lastRunAt)}</dd>
          </>
        )}
        {step.status === 'not_applicable' && step.notApplicableReason && (
          <>
            <dt>Nicht anwendbar</dt>
            <dd className="pre-wrap">{step.notApplicableReason}</dd>
          </>
        )}
      </dl>

      {step.lastError && (
        <div className="inline-error" role="alert">
          <strong>Letzter Fehler:</strong> {step.lastError}
        </div>
      )}

      {step.kind === 'gate' ? (
        <Gate0Panel gate0={gate0} onSnapshot={onSnapshot} onError={onError} onToast={onToast} />
      ) : step.capability === 'planned' ? (
        <div className="notice">
          <strong>Plugin folgt:</strong> Dieser Schritt ist in Scheibe 1 nur dokumentiert. Es gibt
          keine Freigabe- oder Start-Aktion; die Ausführung folgt mit der Plugin-Anbindung in einer
          späteren Scheibe.
        </div>
      ) : (
        <>
          <section className="detail-section" aria-labelledby="step-approval-heading">
            <h3 id="step-approval-heading" className="detail-section-title">
              Freigabe
            </h3>
            {step.approval ? (
              <dl className="kv">
                <dt>Freigegeben am</dt>
                <dd>{formatDateTime(step.approval.approvedAt)}</dd>
                <dt>Freigegeben von</dt>
                <dd>{step.approval.approvedBy}</dd>
                <dt>Verbraucht</dt>
                <dd>
                  {step.approval.consumedAt
                    ? formatDateTime(step.approval.consumedAt)
                    : 'noch nicht verbraucht'}
                </dd>
                {step.approval.revokedAt && (
                  <>
                    <dt>Widerrufen</dt>
                    <dd>{formatDateTime(step.approval.revokedAt)}</dd>
                  </>
                )}
                <dt>Freigabe-ID</dt>
                <dd className="mono break small">{step.approval.id}</dd>
              </dl>
            ) : (
              <p className="hint">
                {step.approvalRequired
                  ? 'Noch keine Freigabe erteilt.'
                  : 'Keine gesonderte Freigabe vorhanden.'}
              </p>
            )}
          </section>

          <section className="detail-section" aria-labelledby="step-actions-heading">
            <h3 id="step-actions-heading" className="detail-section-title">
              Aktionen
            </h3>

            {actionError && (
              <div className="inline-error" role="alert" data-testid="step-action-error">
                {actionError}
              </div>
            )}
            {notice && (
              <div
                className={`notice ${notice === 'Abgebrochen – keine Änderung.' ? 'notice-info' : 'notice-ok'}`}
                role="status"
                data-testid="step-run-notice"
              >
                {notice}
              </div>
            )}

            {(step.status === 'ready' ||
              step.status === 'failed' ||
              (step.status === 'succeeded' && step.capability === 'builtin')) && (
              <button
                type="button"
                className="btn-primary btn-block"
                data-testid="step-approve-button"
                onClick={() => void handleApprove()}
                disabled={isBusy}
              >
                {busy === 'approve'
                  ? 'Gebe frei…'
                  : step.status === 'ready'
                    ? 'Freigeben'
                    : 'Erneut freigeben'}
              </button>
            )}

            {step.status === 'approved' && (
              <>
                <button
                  type="button"
                  className="btn-primary btn-block"
                  data-testid="step-run-button"
                  onClick={() => void handleRun()}
                  disabled={isBusy}
                >
                  {busy === 'run' ? 'Läuft…' : runButtonLabel(step)}
                </button>
                {step.kind === 'report_export' && (
                  <p className="hint u-mt-8">
                    Vor dem Export erscheint eine Bestätigung: Bericht ist KLARTEXT und enthält
                    personenbezogene Daten – Export bewusst bestätigen.
                  </p>
                )}
                {step.kind === 'evidence_import' && (
                  <p className="hint u-mt-8">
                    Öffnet den Dateidialog. Ausgewählte Dateien werden verschlüsselt in den
                    Fallordner kopiert und mit SHA-256 gehasht.
                  </p>
                )}
              </>
            )}

            {step.status === 'running' && (
              <p className="hint">
                Der Schritt läuft gerade. Aktionen sind erst nach Abschluss wieder verfügbar.
              </p>
            )}

            {step.status === 'succeeded' && (
              <div className="notice notice-ok">
                Erfolgreich abgeschlossen
                {step.lastRunAt ? ` am ${formatDateTime(step.lastRunAt)}` : ''}. Für einen
                erneuten Lauf (z. B. weitere Evidence oder aktualisierten Bericht) den Schritt
                erneut freigeben.
              </div>
            )}

            {step.status === 'not_applicable' && (
              <p className="hint">Als nicht anwendbar markiert – keine Aktion nötig.</p>
            )}

            {step.status === 'blocked' && (
              <p className="hint">
                Dieser Schritt ist blockiert.
                {blockLabel ? ` Grund: ${blockLabel}.` : ''}
              </p>
            )}

            {step.allowNotApplicable && step.status === 'approved' && (
              <div className="na-block">
                <label className="field-label" htmlFor={`na-reason-${step.id}`}>
                  Begründung, warum der Schritt nicht anwendbar ist
                </label>
                <textarea
                  id={`na-reason-${step.id}`}
                  data-testid="step-not-applicable-reason"
                  rows={2}
                  value={naReason}
                  onChange={(event) => setNaReason(event.target.value)}
                  placeholder="Kurz und nachvollziehbar begründen (wird im Audit-Log erfasst)"
                  disabled={isBusy}
                />
                <button
                  type="button"
                  data-testid="step-not-applicable-button"
                  onClick={() => void handleNotApplicable()}
                  disabled={isBusy || naReason.trim() === ''}
                >
                  {busy === 'na' ? 'Markiere…' : 'Als nicht anwendbar markieren'}
                </button>
              </div>
            )}
          </section>
        </>
      )}
    </div>
  )
}
