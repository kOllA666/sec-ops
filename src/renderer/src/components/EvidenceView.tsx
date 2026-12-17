import { Fragment, useState } from 'react'
import type {
  CaseSnapshot,
  EvidenceVerifyResult,
  EvidenceView as EvidenceItem
} from '../../../shared/types'
import { errorMessage, formatBytes, formatDateTime } from '../lib/format'
import { CopyButton } from './ui'
import type { ToastKind } from './ui'

interface EvidenceViewProps {
  snapshot: CaseSnapshot
  onGoToImport: () => void
  onError: (message: string) => void
  onToast: (kind: ToastKind, text: string) => void
}

type RowBusy = 'verify' | 'export' | undefined

interface ExportOutcome {
  status: 'ok' | 'canceled' | 'error'
  path?: string
  message?: string
}

export function EvidenceView({ snapshot, onGoToImport, onError, onToast }: EvidenceViewProps) {
  const [verifyAllBusy, setVerifyAllBusy] = useState(false)
  const [rowBusy, setRowBusy] = useState<Record<string, RowBusy>>({})
  const [rowResults, setRowResults] = useState<Record<string, EvidenceVerifyResult>>({})
  const [rowErrors, setRowErrors] = useState<Record<string, string>>({})
  const [verifyAllResults, setVerifyAllResults] = useState<EvidenceVerifyResult[] | null>(null)
  const [exportResults, setExportResults] = useState<Record<string, ExportOutcome>>({})

  function setBusy(id: string, value: RowBusy) {
    setRowBusy((prev) => ({ ...prev, [id]: value }))
  }

  async function handleVerifyAll() {
    if (verifyAllBusy) return
    setVerifyAllBusy(true)
    try {
      const results = await window.secops.evidence.verify({})
      setVerifyAllResults(results)
      setRowResults((prev) => {
        const next = { ...prev }
        for (const result of results) next[result.evidenceId] = result
        return next
      })
      const failed = results.filter((result) => !result.ok).length
      onToast(
        failed === 0 ? 'ok' : 'error',
        failed === 0
          ? `Alle ${results.length} Evidence-Dateien OK.`
          : `${failed} von ${results.length} Evidence-Dateien fehlerhaft.`
      )
    } catch (err) {
      const message = errorMessage(err)
      onError(message)
      onToast('error', message)
    } finally {
      setVerifyAllBusy(false)
    }
  }

  async function handleVerifyOne(item: EvidenceItem) {
    if (verifyAllBusy || rowBusy[item.id] !== undefined) return
    setBusy(item.id, 'verify')
    setRowErrors((prev) => {
      if (!(item.id in prev)) return prev
      const next = { ...prev }
      delete next[item.id]
      return next
    })
    try {
      const results = await window.secops.evidence.verify({ evidenceId: item.id })
      if (results.length > 0) {
        setRowResults((prev) => {
          const next = { ...prev }
          for (const result of results) next[result.evidenceId] = result
          return next
        })
        setVerifyAllResults((prev) =>
          prev
            ? prev.map(
                (existing) =>
                  results.find((result) => result.evidenceId === existing.evidenceId) ?? existing
              )
            : prev
        )
      }
      const result = results.find((entry) => entry.evidenceId === item.id) ?? results[0]
      if (result) {
        onToast(
          result.ok ? 'ok' : 'error',
          result.ok
            ? `${item.originalName}: OK`
            : `${item.originalName}: Prüfung fehlgeschlagen`
        )
      }
    } catch (err) {
      const message = errorMessage(err)
      setRowErrors((prev) => ({ ...prev, [item.id]: message }))
      onError(message)
    } finally {
      setBusy(item.id, undefined)
    }
  }

  async function handleExport(item: EvidenceItem) {
    if (verifyAllBusy || rowBusy[item.id] !== undefined) return
    setBusy(item.id, 'export')
    setRowErrors((prev) => {
      if (!(item.id in prev)) return prev
      const next = { ...prev }
      delete next[item.id]
      return next
    })
    try {
      const result = await window.secops.evidence.export({ evidenceId: item.id })
      if (result.canceled) {
        setExportResults((prev) => ({ ...prev, [item.id]: { status: 'canceled' } }))
        onToast('info', 'Export abgebrochen – keine Datei geschrieben.')
      } else {
        setExportResults((prev) => ({
          ...prev,
          [item.id]: { status: 'ok', path: result.path }
        }))
        onToast('ok', 'Evidence exportiert (Klartext).')
      }
    } catch (err) {
      const message = errorMessage(err)
      setExportResults((prev) => ({
        ...prev,
        [item.id]: { status: 'error', message }
      }))
      onError(message)
    } finally {
      setBusy(item.id, undefined)
    }
  }

  return (
    <div className="stack">
      <div className="view-head">
        <div>
          <h2>Evidence</h2>
          <p className="view-sub">
            {snapshot.evidence.length} Datei(en) im Fall · Import nur über den freigegebenen
            Workflow-Schritt E1 (mehrfach möglich, jede Runde neu freigeben).
          </p>
        </div>
        <div className="row">
          {snapshot.evidence.length > 0 && (
            <button
              type="button"
              className="btn-primary"
              data-testid="evidence-import-link"
              onClick={onGoToImport}
            >
              Weitere Evidence importieren (E1)
            </button>
          )}
          <button
            type="button"
            data-testid="evidence-verify-all-button"
            onClick={() => void handleVerifyAll()}
            disabled={verifyAllBusy}
          >
            {verifyAllBusy ? 'Prüfe…' : 'Alle prüfen'}
          </button>
        </div>
      </div>

      <div className="notice notice-warn">
        <strong>Hinweis zu Exporten:</strong> Export erzeugt Klartext außerhalb des Fallordners.
        Exportiere nur an geschützte Ziele und verwahre die Dateien sicher.
      </div>

      {snapshot.evidence.length === 0 ? (
        <div className="empty-state">
          <strong>Noch keine Evidence importiert</strong>
          <p>
            Evidence wird ausschließlich über den freigegebenen Workflow-Schritt E1
            (Evidence-Import) hinzugefügt – jede Datei wird verschlüsselt in den Fallordner kopiert
            und mit SHA-256 gehasht.
          </p>
          <button
            type="button"
            className="btn-primary"
            data-testid="evidence-import-link"
            onClick={onGoToImport}
          >
            Zum Evidence-Import (Schritt E1)
          </button>
        </div>
      ) : (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th>Name</th>
                <th>Größe</th>
                <th>SHA-256</th>
                <th>Importiert</th>
                <th>Aktionen</th>
              </tr>
            </thead>
            <tbody>
              {snapshot.evidence.map((item) => {
                const verifyResult = rowResults[item.id]
                const exportOutcome = exportResults[item.id]
                const rowError = rowErrors[item.id]
                const busy = rowBusy[item.id]
                return (
                  <Fragment key={item.id}>
                    <tr data-testid="evidence-row" data-evidence-id={item.id}>
                      <td>
                        <strong>{item.originalName}</strong>
                      </td>
                      <td className="nowrap">{formatBytes(item.size)}</td>
                      <td>
                        <div className="hash-cell">
                          <code className="mono break small">{item.sha256}</code>
                          <CopyButton text={item.sha256} label="SHA kopieren" />
                        </div>
                      </td>
                      <td>
                        <div>{formatDateTime(item.importedAt)}</div>
                        <div className="muted small">von {item.importedBy}</div>
                      </td>
                      <td>
                        <div className="row row-tight">
                          <button
                            type="button"
                            className="btn-sm"
                            data-testid="evidence-verify-button"
                            onClick={() => void handleVerifyOne(item)}
                            disabled={verifyAllBusy || busy !== undefined}
                          >
                            {busy === 'verify' ? 'Prüfe…' : 'Prüfen'}
                          </button>
                          <button
                            type="button"
                            className="btn-sm"
                            data-testid="evidence-export-button"
                            onClick={() => void handleExport(item)}
                            disabled={verifyAllBusy || busy !== undefined}
                          >
                            {busy === 'export' ? 'Exportiere…' : 'Exportieren'}
                          </button>
                        </div>
                      </td>
                    </tr>
                    {(verifyResult || exportOutcome || rowError) && (
                      <tr className="evidence-subrow">
                        <td colSpan={5}>
                          {verifyResult && (
                            <div
                              className={verifyResult.ok ? 'verify-result ok' : 'verify-result bad'}
                              role="status"
                            >
                              <strong>{verifyResult.ok ? 'OK' : 'Fehler'}</strong>
                              {verifyResult.ok
                                ? ' – Hash und Größe stimmen.'
                                : ` – ${verifyResult.error ?? 'Hash oder Größe weicht ab.'}`}
                              {!verifyResult.ok && (
                                <div className="hash-detail mono small">
                                  <div>
                                    erwartet:{' '}
                                    <span className="break">{verifyResult.expectedSha256}</span>
                                  </div>
                                  {verifyResult.actualSha256 && (
                                    <div>
                                      gefunden:{' '}
                                      <span className="break">{verifyResult.actualSha256}</span>
                                    </div>
                                  )}
                                  {verifyResult.sizeMatches === false && (
                                    <div>Größe weicht ab.</div>
                                  )}
                                </div>
                              )}
                            </div>
                          )}
                          {rowError && (
                            <div className="inline-error" role="alert">
                              {rowError}
                            </div>
                          )}
                          {exportOutcome &&
                            (exportOutcome.status === 'ok' ? (
                              <div className="notice notice-info">
                                Exportiert nach:{' '}
                                <code className="mono break">
                                  {exportOutcome.path ?? '– (kein Pfad übergeben)'}
                                </code>{' '}
                                <span className="muted small">
                                  (Klartext außerhalb des Fallordners)
                                </span>
                              </div>
                            ) : exportOutcome.status === 'canceled' ? (
                              <div className="notice">
                                Export abgebrochen – keine Datei geschrieben.
                              </div>
                            ) : (
                              <div className="inline-error" role="alert">
                                Export fehlgeschlagen: {exportOutcome.message}
                              </div>
                            ))}
                        </td>
                      </tr>
                    )}
                  </Fragment>
                )
              })}
            </tbody>
          </table>
        </div>
      )}

      {verifyAllResults && (
        <section className="panel" aria-labelledby="verify-all-title">
          <h3 id="verify-all-title" className="section-title-sm">
            Ergebnis „Alle prüfen“
          </h3>
          {verifyAllResults.length === 0 ? (
            <p className="hint">Keine Ergebnisse zurückgeliefert.</p>
          ) : (
            <ul className="result-list">
              {verifyAllResults.map((result, index) => {
                const item = snapshot.evidence.find(
                  (candidate) => candidate.id === result.evidenceId
                )
                return (
                  <li
                    key={`${result.evidenceId}-${index}`}
                    className={result.ok ? 'result-item result-ok' : 'result-item result-bad'}
                  >
                    <strong>{result.ok ? 'OK' : 'Fehler'}</strong> ·{' '}
                    {item ? item.originalName : result.evidenceId}
                    {!result.ok && (
                      <span> – {result.error ?? 'Hash oder Größe weicht ab.'}</span>
                    )}
                  </li>
                )
              })}
            </ul>
          )}
        </section>
      )}
    </div>
  )
}
