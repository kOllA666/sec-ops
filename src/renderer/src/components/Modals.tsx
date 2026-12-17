import { useEffect, useId, useState } from 'react'
import type { FormEvent, ReactNode } from 'react'
import type { CaseSnapshot, CaseSummary, CreateCaseResult } from '../../../shared/types'
import { copyText, errorMessage, formatDateTime, shortId } from '../lib/format'
import type { ConfirmRequest } from './ui'

interface ModalFrameProps {
  title: string
  subtitle?: string
  wide?: boolean
  onClose?: () => void
  closeDisabled?: boolean
  children: ReactNode
}

function ModalFrame({
  title,
  subtitle,
  wide = false,
  onClose,
  closeDisabled = false,
  children
}: ModalFrameProps) {
  const titleId = useId()
  const canClose = Boolean(onClose) && !closeDisabled

  useEffect(() => {
    if (!canClose || !onClose) return
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') onClose?.()
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [canClose, onClose])

  return (
    <div
      className="modal-backdrop"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget && canClose && onClose) onClose()
      }}
    >
      <div
        className={`modal${wide ? ' modal-wide' : ''}`}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
      >
        <div className="modal-head">
          <div>
            <h2 className="modal-title" id={titleId}>
              {title}
            </h2>
            {subtitle && <p className="modal-sub">{subtitle}</p>}
          </div>
          {onClose && (
            <button
              type="button"
              className="modal-close"
              onClick={onClose}
              disabled={closeDisabled}
              aria-label="Dialog schließen"
            >
              ×
            </button>
          )}
        </div>
        {children}
      </div>
    </div>
  )
}

/* ------------------------------------------------------------------ */
/* Bestätigungsdialog (global)                                        */
/* ------------------------------------------------------------------ */

interface ConfirmModalProps extends ConfirmRequest {
  onConfirm: () => void
  onCancel: () => void
}

export function ConfirmModal({
  title,
  message,
  confirmLabel = 'OK',
  cancelLabel = 'Abbrechen',
  danger = false,
  onConfirm,
  onCancel
}: ConfirmModalProps) {
  const titleId = useId()

  useEffect(() => {
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') onCancel()
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [onCancel])

  return (
    <div
      className="modal-backdrop"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onCancel()
      }}
    >
      <div
        className="modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        data-testid="confirm-modal"
      >
        <div className="modal-head">
          <h2 className="modal-title" id={titleId}>
            {title}
          </h2>
        </div>
        <p className="confirm-message">{message}</p>
        <div className="modal-actions">
          <button type="button" onClick={onCancel} data-testid="confirm-cancel">
            {cancelLabel}
          </button>
          <button
            type="button"
            className={danger ? 'btn-danger' : 'btn-primary'}
            onClick={onConfirm}
            data-testid="confirm-ok"
          >
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  )
}

/* ------------------------------------------------------------------ */
/* Neuer Fall                                                         */
/* ------------------------------------------------------------------ */

interface CreateCaseModalProps {
  onClose: () => void
  onCreated: (result: CreateCaseResult) => void
}

export function CreateCaseModal({ onClose, onCreated }: CreateCaseModalProps) {
  const [title, setTitle] = useState('')
  const [customer, setCustomer] = useState('')
  const [passphrase, setPassphrase] = useState('')
  const [passphraseConfirm, setPassphraseConfirm] = useState('')
  const [enableDpapi, setEnableDpapi] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  function validate(): string | null {
    if (title.trim() === '') return 'Bitte gib eine Fallbezeichnung ein.'
    if (customer.trim() === '') return 'Bitte gib einen Kunden ein.'
    if (passphrase.length < 12) return 'Die Passphrase muss mindestens 12 Zeichen lang sein.'
    if (passphrase !== passphraseConfirm) return 'Die Passphrasen stimmen nicht überein.'
    return null
  }

  function clearPassphrases() {
    setPassphrase('')
    setPassphraseConfirm('')
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy) return
    const validation = validate()
    if (validation) {
      setError(validation)
      clearPassphrases()
      return
    }
    setBusy(true)
    setError(null)
    try {
      const result = await window.secops.cases.create({
        title: title.trim(),
        customer: customer.trim(),
        passphrase,
        enableDpapi
      })
      clearPassphrases()
      onCreated(result)
    } catch (err) {
      setError(errorMessage(err))
      clearPassphrases()
    } finally {
      setBusy(false)
    }
  }

  return (
    <ModalFrame
      title="Neuer Fall"
      subtitle="Lege einen verschlüsselten Fall im lokalen Fallordner an."
      onClose={onClose}
      closeDisabled={busy}
    >
      <form onSubmit={(event) => void handleSubmit(event)} noValidate>
        <div className="field">
          <label htmlFor="create-title">Titel (Fallbezeichnung)</label>
          <input
            id="create-title"
            type="text"
            data-testid="case-title-input"
            value={title}
            onChange={(event) => setTitle(event.target.value)}
            placeholder="z. B. IR-Fall Kunde Mai"
            autoFocus
            autoComplete="off"
            disabled={busy}
          />
        </div>
        <div className="field">
          <label htmlFor="create-customer">Kunde</label>
          <input
            id="create-customer"
            type="text"
            data-testid="case-customer-input"
            value={customer}
            onChange={(event) => setCustomer(event.target.value)}
            placeholder="Kundenname oder Kürzel"
            autoComplete="off"
            disabled={busy}
          />
        </div>
        <div className="field">
          <label htmlFor="create-passphrase">Passphrase</label>
          <input
            id="create-passphrase"
            type="password"
            data-testid="passphrase-input"
            value={passphrase}
            onChange={(event) => setPassphrase(event.target.value)}
            autoComplete="new-password"
            disabled={busy}
          />
          <p className="hint">
            Mindestens 12 Zeichen. Ohne Passphrase und ohne Recovery-Key ist kein Zugriff auf den
            Fall möglich.
          </p>
        </div>
        <div className="field">
          <label htmlFor="create-passphrase-confirm">Passphrase wiederholen</label>
          <input
            id="create-passphrase-confirm"
            type="password"
            data-testid="passphrase-confirm-input"
            value={passphraseConfirm}
            onChange={(event) => setPassphraseConfirm(event.target.value)}
            autoComplete="new-password"
            disabled={busy}
          />
        </div>
        <div className="field">
          <div className="check-row">
            <input
              id="create-dpapi"
              type="checkbox"
              data-testid="enable-dpapi-checkbox"
              checked={enableDpapi}
              onChange={(event) => setEnableDpapi(event.target.checked)}
              disabled={busy}
            />
            <label htmlFor="create-dpapi">
              Zusätzlich mit Windows-Anmeldung entsperren (DPAPI, optional)
            </label>
          </div>
          <p className="hint hint-indent">
            Nur explizit aktivieren: Der Fallschlüssel wird dann zusätzlich über Windows-DPAPI an
            dieses Windows-Konto auf dieser Maschine gebunden. Auf anderen Konten oder Maschinen
            brauchst du weiterhin Passphrase oder Recovery-Key.
          </p>
        </div>
        {error && (
          <div className="inline-error" role="alert" data-testid="create-case-error">
            {error}
          </div>
        )}
        <div className="modal-actions">
          <button type="button" onClick={onClose} disabled={busy}>
            Abbrechen
          </button>
          <button
            type="submit"
            className="btn-primary"
            data-testid="create-case-submit"
            disabled={busy}
          >
            {busy ? 'Erstelle Fall…' : 'Fall erstellen'}
          </button>
        </div>
      </form>
    </ModalFrame>
  )
}

/* ------------------------------------------------------------------ */
/* Recovery-Key nach Erstellung                                       */
/* ------------------------------------------------------------------ */

interface RecoveryModalProps {
  recoveryKey: string
  onConfirmed: () => void | Promise<void>
}

export function RecoveryModal({ recoveryKey, onConfirmed }: RecoveryModalProps) {
  const [confirmed, setConfirmed] = useState(false)
  const [busy, setBusy] = useState(false)
  const [copyState, setCopyState] = useState<'idle' | 'copied' | 'error'>('idle')

  async function handleConfirm() {
    if (busy || !confirmed) return
    setBusy(true)
    try {
      await onConfirmed()
    } finally {
      setBusy(false)
    }
  }

  async function handleCopy() {
    try {
      await copyText(recoveryKey)
      setCopyState('copied')
    } catch {
      setCopyState('error')
    }
  }

  return (
    <ModalFrame title="Recovery-Key sichern" wide>
      <div className="notice notice-danger">
        <strong>Wichtig:</strong> Dieser Recovery-Key wird nur einmal angezeigt. Ohne Passphrase
        und ohne Recovery-Key ist kein Zugriff auf den Fall mehr möglich – auch für uns nicht.
        Speichere ihn jetzt sicher offline (z. B. Passwortmanager oder ausgedruckt im Tresor).
      </div>
      <div className="recovery-key" data-testid="recovery-key-value">
        {recoveryKey}
      </div>
      <div className="row recovery-actions">
        <button
          type="button"
          className="btn-primary"
          data-testid="recovery-copy-button"
          onClick={() => void handleCopy()}
        >
          {copyState === 'copied' ? 'Kopiert' : 'Kopieren'}
        </button>
        <span className="hint" aria-live="polite">
          {copyState === 'copied'
            ? 'In die Zwischenablage kopiert.'
            : copyState === 'error'
              ? 'Kopieren fehlgeschlagen – bitte den Key manuell markieren und kopieren.'
              : 'Der Key wird nicht gespeichert und nicht protokolliert.'}
        </span>
      </div>
      <div className="check-row recovery-check">
        <input
          id="recovery-confirm"
          type="checkbox"
          data-testid="recovery-confirm-checkbox"
          checked={confirmed}
          onChange={(event) => setConfirmed(event.target.checked)}
        />
        <label htmlFor="recovery-confirm">Ich habe den Recovery-Key sicher offline gespeichert</label>
      </div>
      <div className="modal-actions">
        <button
          type="button"
          className="btn-primary"
          data-testid="recovery-confirm-button"
          disabled={!confirmed || busy}
          onClick={() => void handleConfirm()}
        >
          {busy ? 'Bestätige…' : 'Weiter zum Fall'}
        </button>
      </div>
    </ModalFrame>
  )
}

/* ------------------------------------------------------------------ */
/* Fall entsperren                                                    */
/* ------------------------------------------------------------------ */

interface UnlockModalProps {
  caseItem: CaseSummary
  onClose: () => void
  onUnlocked: (snapshot: CaseSnapshot) => void
}

type UnlockBusy = 'passphrase' | 'recovery' | 'dpapi' | null

export function UnlockModal({ caseItem, onClose, onUnlocked }: UnlockModalProps) {
  const [passphrase, setPassphrase] = useState('')
  const [recoveryKey, setRecoveryKey] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState<UnlockBusy>(null)
  const isBusy = busy !== null

  async function unlockWithPassphrase(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (isBusy) return
    if (passphrase === '') {
      setError('Bitte gib die Passphrase ein.')
      return
    }
    setBusy('passphrase')
    setError(null)
    try {
      const snapshot = await window.secops.cases.openWithPassphrase({
        caseId: caseItem.caseId,
        passphrase
      })
      setPassphrase('')
      onUnlocked(snapshot)
    } catch (err) {
      setError(errorMessage(err))
      setPassphrase('')
    } finally {
      setBusy(null)
    }
  }

  async function unlockWithRecovery(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (isBusy) return
    const trimmed = recoveryKey.trim()
    if (trimmed === '') {
      setError('Bitte gib den Recovery-Key ein.')
      return
    }
    setBusy('recovery')
    setError(null)
    try {
      const snapshot = await window.secops.cases.openWithRecovery({
        caseId: caseItem.caseId,
        recoveryKey: trimmed
      })
      setRecoveryKey('')
      onUnlocked(snapshot)
    } catch (err) {
      setError(errorMessage(err))
      setRecoveryKey('')
    } finally {
      setBusy(null)
    }
  }

  async function unlockWithDpapi() {
    if (isBusy) return
    setBusy('dpapi')
    setError(null)
    try {
      const snapshot = await window.secops.cases.openWithDpapi({ caseId: caseItem.caseId })
      onUnlocked(snapshot)
    } catch (err) {
      setError(errorMessage(err))
    } finally {
      setBusy(null)
    }
  }

  return (
    <ModalFrame
      title="Fall entsperren"
      subtitle={`Fall ${shortId(caseItem.caseId)} · erstellt am ${formatDateTime(caseItem.createdAt)}`}
      onClose={onClose}
      closeDisabled={isBusy}
    >
      {error && (
        <div className="inline-error" role="alert" data-testid="unlock-error">
          {error}
        </div>
      )}

      <section
        className="method-block"
        data-testid="open-method-passphrase"
        aria-labelledby="unlock-passphrase-heading"
      >
        <h3 id="unlock-passphrase-heading">Mit Passphrase entsperren</h3>
        <form onSubmit={(event) => void unlockWithPassphrase(event)} noValidate>
          <div className="method-row">
            <label className="sr-only" htmlFor="unlock-passphrase">
              Passphrase
            </label>
            <input
              id="unlock-passphrase"
              type="password"
              data-testid="open-passphrase-input"
              value={passphrase}
              onChange={(event) => setPassphrase(event.target.value)}
              placeholder="Passphrase"
              autoComplete="current-password"
              autoFocus
              disabled={isBusy}
            />
            <button
              type="submit"
              className="btn-primary"
              data-testid="open-passphrase-submit"
              disabled={isBusy}
            >
              {busy === 'passphrase' ? 'Entsperre…' : 'Mit Passphrase entsperren'}
            </button>
          </div>
        </form>
      </section>

      <section
        className="method-block"
        data-testid="open-method-recovery"
        aria-labelledby="unlock-recovery-heading"
      >
        <h3 id="unlock-recovery-heading">Mit Recovery-Key entsperren</h3>
        <form onSubmit={(event) => void unlockWithRecovery(event)} noValidate>
          <div className="method-row">
            <label className="sr-only" htmlFor="unlock-recovery">
              Recovery-Key
            </label>
            <input
              id="unlock-recovery"
              type="text"
              data-testid="open-recovery-input"
              value={recoveryKey}
              onChange={(event) => setRecoveryKey(event.target.value)}
              placeholder="Recovery-Key eingeben oder einfügen"
              autoComplete="off"
              spellCheck={false}
              disabled={isBusy}
            />
            <button type="submit" data-testid="open-recovery-submit" disabled={isBusy}>
              {busy === 'recovery' ? 'Entsperre…' : 'Mit Recovery-Key entsperren'}
            </button>
          </div>
        </form>
      </section>

      {caseItem.hasDpapiSlot && (
        <section className="method-block" aria-labelledby="unlock-dpapi-heading">
          <h3 id="unlock-dpapi-heading">Mit Windows-Anmeldung (DPAPI)</h3>
          <p className="hint">
            Nur auf dem Windows-Konto und der Maschine möglich, auf der der Fall mit DPAPI-Schutz
            erstellt wurde.
          </p>
          <div className="method-row method-row-top">
            <button
              type="button"
              data-testid="open-dpapi-button"
              onClick={() => void unlockWithDpapi()}
              disabled={isBusy}
            >
              {busy === 'dpapi' ? 'Entsperre…' : 'Mit Windows-Anmeldung (DPAPI) entsperren'}
            </button>
          </div>
        </section>
      )}

      <div className="modal-actions">
        <button
          type="button"
          data-testid="unlock-cancel-button"
          onClick={onClose}
          disabled={isBusy}
        >
          Abbrechen
        </button>
      </div>
    </ModalFrame>
  )
}

/* ------------------------------------------------------------------ */
/* Fall löschen                                                       */
/* ------------------------------------------------------------------ */

interface DeleteCaseModalProps {
  caseItem: CaseSummary
  onClose: () => void
  onDeleted: () => void
}

export function DeleteCaseModal({ caseItem, onClose, onDeleted }: DeleteCaseModalProps) {
  const [confirmation, setConfirmation] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const matches = confirmation === caseItem.caseId
  const canSubmit = matches && !busy

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!matches || busy) return
    setBusy(true)
    setError(null)
    try {
      await window.secops.cases.delete({ caseId: caseItem.caseId, confirmation })
      onDeleted()
    } catch (err) {
      setError(errorMessage(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <ModalFrame
      title="Fall löschen"
      subtitle={`Fall ${shortId(caseItem.caseId)} · erstellt am ${formatDateTime(caseItem.createdAt)}`}
      onClose={onClose}
      closeDisabled={busy}
    >
      <div className="notice notice-danger">
        Der Fallordner inklusive verschlüsselter Falldatenbank, Evidence und Audit-Log wird
        unwiderruflich gelöscht. Exportiere vorher alles Wichtige (Evidence, Audit-Log, Berichte) –
        eine Wiederherstellung ist danach nicht mehr möglich.
      </div>
      <form onSubmit={(event) => void handleSubmit(event)} noValidate>
        <div className="field">
          <label htmlFor="delete-confirm">
            Zur Bestätigung die vollständige Fall-ID exakt eintippen:
          </label>
          <code className="confirm-id mono">{caseItem.caseId}</code>
          <input
            id="delete-confirm"
            type="text"
            data-testid="delete-confirm-input"
            value={confirmation}
            onChange={(event) => setConfirmation(event.target.value)}
            placeholder="Fall-ID exakt eingeben"
            autoComplete="off"
            spellCheck={false}
            disabled={busy}
            autoFocus
          />
        </div>
        {error && (
          <div className="inline-error" role="alert">
            {error}
          </div>
        )}
        <div className="modal-actions">
          <button
            type="button"
            data-testid="delete-cancel-button"
            onClick={onClose}
            disabled={busy}
          >
            Abbrechen
          </button>
          <button
            type="submit"
            className="btn-danger"
            data-testid="delete-confirm-submit"
            disabled={!canSubmit}
          >
            {busy ? 'Lösche…' : 'Fall endgültig löschen'}
          </button>
        </div>
      </form>
    </ModalFrame>
  )
}
