import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import type {
  BackupAnswer,
  CaseSnapshot,
  Gate0DecisionInput,
  Gate0FormInput,
  Gate0State
} from '../../../shared/types'
import { errorMessage, formatDateTime, gateDecisionLabel } from '../lib/format'
import type { ToastKind } from './ui'

interface Gate0PanelProps {
  gate0: Gate0State
  onSnapshot: (snapshot: CaseSnapshot) => void
  onError: (message: string) => void
  onToast: (kind: ToastKind, text: string) => void
}

type GateBusy = 'save' | 'approved' | 'conditions' | 'rejected' | null

function decisionTone(decision: Gate0State['decision']): string {
  switch (decision) {
    case 'approved':
      return 'badge-ok'
    case 'approved_with_conditions':
      return 'badge-warn'
    case 'rejected':
      return 'badge-danger'
    default:
      return 'badge-muted'
  }
}

export function Gate0Panel({ gate0, onSnapshot, onError, onToast }: Gate0PanelProps) {
  const [scopeDescription, setScopeDescription] = useState(gate0.scopeDescription)
  const [authorizer, setAuthorizer] = useState(gate0.authorizer)
  const [authorizationConfirmed, setAuthorizationConfirmed] = useState(gate0.authorizationConfirmed)
  const [authorizationEvidence, setAuthorizationEvidence] = useState(gate0.authorizationEvidence)
  const [backupBeforeAccess, setBackupBeforeAccess] = useState<BackupAnswer>(gate0.backupBeforeAccess)
  const [backupEvidence, setBackupEvidence] = useState(gate0.backupEvidence)
  const [conditions, setConditions] = useState(gate0.conditions)
  const [busy, setBusy] = useState<GateBusy>(null)
  const [error, setError] = useState<string | null>(null)

  // Nach Speichern/Entscheiden die Felder mit dem Stand aus dem Snapshot abgleichen.
  useEffect(() => {
    setScopeDescription(gate0.scopeDescription)
    setAuthorizer(gate0.authorizer)
    setAuthorizationConfirmed(gate0.authorizationConfirmed)
    setAuthorizationEvidence(gate0.authorizationEvidence)
    setBackupBeforeAccess(gate0.backupBeforeAccess)
    setBackupEvidence(gate0.backupEvidence)
    setConditions(gate0.conditions)
  }, [gate0])

  const isBusy = busy !== null

  function currentInput(): Gate0FormInput {
    return {
      scopeDescription,
      authorizer,
      authorizationConfirmed,
      authorizationEvidence,
      backupBeforeAccess,
      backupEvidence
    }
  }

  async function saveDraft() {
    if (isBusy) return
    setBusy('save')
    setError(null)
    try {
      const snapshot = await window.secops.gate.save(currentInput())
      onSnapshot(snapshot)
      onToast('ok', 'Gate-0-Entwurf gespeichert.')
    } catch (err) {
      const message = errorMessage(err)
      setError(message)
      onError(message)
    } finally {
      setBusy(null)
    }
  }

  async function decide(kind: 'approved' | 'conditions' | 'rejected') {
    if (isBusy) return
    const input = currentInput()
    setBusy(kind)
    setError(null)
    try {
      const saved = await window.secops.gate.save(input)
      onSnapshot(saved)
      let decisionInput: Gate0DecisionInput
      if (kind === 'approved') {
        decisionInput = { decision: 'approved', conditions: '' }
      } else if (kind === 'conditions') {
        decisionInput = { decision: 'approved_with_conditions', conditions }
      } else {
        decisionInput = { decision: 'rejected', conditions }
      }
      const decided = await window.secops.gate.decide(decisionInput)
      onSnapshot(decided)
      onToast(
        'ok',
        kind === 'approved'
          ? 'Gate 0 freigegeben.'
          : kind === 'conditions'
            ? 'Gate 0 mit Auflagen freigegeben.'
            : 'Gate 0 abgelehnt.'
      )
    } catch (err) {
      const message = errorMessage(err)
      setError(message)
      onError(message)
    } finally {
      setBusy(null)
    }
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    void saveDraft()
  }

  return (
    <div className="gate0">
      <dl className="kv gate-status">
        <dt>Entscheidung</dt>
        <dd>
          <span className={`badge ${decisionTone(gate0.decision)}`}>
            {gateDecisionLabel(gate0.decision)}
          </span>
        </dd>
        <dt>Entschieden am</dt>
        <dd>{gate0.decidedAt ? formatDateTime(gate0.decidedAt) : '–'}</dd>
        <dt>Entschieden von</dt>
        <dd>{gate0.decidedBy ?? '–'}</dd>
        <dt>Auflagen / Begründung</dt>
        <dd>{gate0.conditions ? <span className="pre-wrap">{gate0.conditions}</span> : '–'}</dd>
        <dt>Zuletzt gespeichert</dt>
        <dd>{gate0.updatedAt ? formatDateTime(gate0.updatedAt) : '–'}</dd>
      </dl>

      <form className="gate-form" onSubmit={handleSubmit} noValidate>
        <div className="field">
          <label htmlFor="gate-scope">Scope / Beschreibung</label>
          <textarea
            id="gate-scope"
            data-testid="gate-scope-input"
            rows={3}
            value={scopeDescription}
            onChange={(event) => setScopeDescription(event.target.value)}
            placeholder="Welche Systeme, Images und Zeiträume sind umfasst?"
            disabled={isBusy}
          />
        </div>
        <div className="field">
          <label htmlFor="gate-authorizer">Auftraggeber</label>
          <input
            id="gate-authorizer"
            type="text"
            data-testid="gate-authorizer-input"
            value={authorizer}
            onChange={(event) => setAuthorizer(event.target.value)}
            placeholder="Name / Rolle des Auftraggebers"
            autoComplete="off"
            disabled={isBusy}
          />
        </div>
        <div className="field">
          <div className="check-row">
            <input
              id="gate-auth-confirm"
              type="checkbox"
              data-testid="gate-auth-confirm-checkbox"
              checked={authorizationConfirmed}
              onChange={(event) => setAuthorizationConfirmed(event.target.checked)}
              disabled={isBusy}
            />
            <label htmlFor="gate-auth-confirm">Schriftliche Freigabe liegt vor</label>
          </div>
        </div>
        <div className="field">
          <label htmlFor="gate-auth-evidence">Nachweis-Referenz</label>
          <input
            id="gate-auth-evidence"
            type="text"
            data-testid="gate-authorization-evidence-input"
            value={authorizationEvidence}
            onChange={(event) => setAuthorizationEvidence(event.target.value)}
            placeholder="Ablageort / Referenz des schriftlichen Auftrags"
            autoComplete="off"
            disabled={isBusy}
          />
        </div>
        <div className="field">
          <label htmlFor="gate-backup">Backup vor Erstzugriff</label>
          <select
            id="gate-backup"
            data-testid="gate-backup-select"
            value={backupBeforeAccess}
            onChange={(event) => setBackupBeforeAccess(event.target.value as BackupAnswer)}
            disabled={isBusy}
          >
            <option value="">Bitte wählen</option>
            <option value="yes">Ja</option>
            <option value="no">Nein</option>
            <option value="unknown">Unbekannt</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="gate-backup-evidence">Backup-Nachweis</label>
          <input
            id="gate-backup-evidence"
            type="text"
            data-testid="gate-backup-evidence-input"
            value={backupEvidence}
            onChange={(event) => setBackupEvidence(event.target.value)}
            placeholder="Referenz auf Backup, Snapshot oder Wiederherstellungstest"
            autoComplete="off"
            disabled={isBusy}
          />
        </div>
        <div className="field">
          <label htmlFor="gate-conditions">Auflagen / Begründung</label>
          <textarea
            id="gate-conditions"
            data-testid="gate-conditions-input"
            rows={3}
            value={conditions}
            onChange={(event) => setConditions(event.target.value)}
            placeholder="Pflicht bei „Mit Auflagen freigeben“ und „Ablehnen“"
            disabled={isBusy}
          />
        </div>

        <div className="notice notice-info">
          {
            "Freigabe mit Auflagen/Ablehnung erfordert eine Begründung/Auflage; 'Freigegeben' nur bei Backup vor Erstzugriff = Ja."
          }
        </div>

        {error && (
          <div className="inline-error" role="alert" data-testid="gate-error">
            {error}
          </div>
        )}

        <div className="gate-actions">
          <button
            type="submit"
            data-testid="gate-save-button"
            disabled={isBusy}
          >
            {busy === 'save' ? 'Speichere…' : 'Entwurf speichern'}
          </button>
          <button
            type="button"
            className="btn-primary"
            data-testid="gate-decision-approved"
            onClick={() => void decide('approved')}
            disabled={isBusy}
          >
            {busy === 'approved' ? 'Gebe frei…' : 'Freigeben'}
          </button>
          <button
            type="button"
            data-testid="gate-decision-conditions"
            onClick={() => void decide('conditions')}
            disabled={isBusy}
          >
            {busy === 'conditions' ? 'Gebe frei…' : 'Mit Auflagen freigeben'}
          </button>
          <button
            type="button"
            className="btn-danger"
            data-testid="gate-decision-rejected"
            onClick={() => void decide('rejected')}
            disabled={isBusy}
          >
            {busy === 'rejected' ? 'Lehne ab…' : 'Ablehnen'}
          </button>
        </div>
      </form>
    </div>
  )
}
