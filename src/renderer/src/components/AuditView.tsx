import { useState } from 'react'
import type {
  AuditEntryView,
  AuditExportResult,
  AuditVerifyResult,
  CaseSnapshot
} from '../../../shared/types'
import { errorMessage, formatDateTime, jsonCompact } from '../lib/format'
import { CopyButton } from './ui'
import type { ToastKind } from './ui'

interface AuditViewProps {
  snapshot: CaseSnapshot
  onSnapshot: (snapshot: CaseSnapshot) => void
  onError: (message: string) => void
  onToast: (kind: ToastKind, text: string) => void
}

function entityLabel(entry: AuditEntryView): string {
  if (entry.entityType && entry.entityId) return `${entry.entityType}:${entry.entityId}`
  return entry.entityType ?? entry.entityId ?? '–'
}

export function AuditView({ snapshot, onSnapshot, onError, onToast }: AuditViewProps) {
  const [verifying, setVerifying] = useState(false)
  const [exporting, setExporting] = useState(false)
  const [verifyResult, setVerifyResult] = useState<AuditVerifyResult | null>(null)
  const [exportResult, setExportResult] = useState<AuditExportResult | null>(null)
  const [exportNotice, setExportNotice] = useState<string | null>(null)

  const entries = [...snapshot.audit.recent].sort((a, b) => b.seq - a.seq)

  async function handleVerify() {
    if (verifying) return
    setVerifying(true)
    try {
      const result = await window.secops.audit.verify()
      setVerifyResult(result)
      onToast(
        result.valid ? 'ok' : 'error',
        result.valid ? 'Audit-Kette gültig.' : 'Audit-Kette ungültig!'
      )
      try {
        const reloaded = await window.secops.cases.getSnapshot()
        onSnapshot(reloaded)
      } catch (reloadErr) {
        onError(errorMessage(reloadErr))
      }
    } catch (err) {
      const message = errorMessage(err)
      onError(message)
      onToast('error', message)
    } finally {
      setVerifying(false)
    }
  }

  async function handleExport() {
    if (exporting) return
    setExporting(true)
    setExportNotice(null)
    try {
      const result = await window.secops.audit.export()
      if (result.canceled) {
        setExportNotice('Export abgebrochen – keine Datei geschrieben.')
        onToast('info', 'Export abgebrochen – keine Datei geschrieben.')
      } else {
        setExportResult(result)
        onToast('ok', 'Audit-Log exportiert (Klartext).')
      }
    } catch (err) {
      const message = errorMessage(err)
      onError(message)
      onToast('error', message)
    } finally {
      setExporting(false)
    }
  }

  const anchorSeq = exportResult?.headSeq ?? snapshot.audit.headSeq
  const anchorHash = exportResult?.headHash ?? snapshot.audit.headHash

  return (
    <div className="stack">
      <div className="view-head">
        <div>
          <h2>Audit-Log</h2>
          <p className="view-sub">HMAC-gesicherte Hashkette aller Aktionen dieses Falls.</p>
        </div>
        <div className="row">
          <button
            type="button"
            data-testid="audit-verify-button"
            onClick={() => void handleVerify()}
            disabled={verifying}
          >
            {verifying ? 'Prüfe…' : 'Audit-Kette prüfen'}
          </button>
          <button
            type="button"
            data-testid="audit-export-button"
            onClick={() => void handleExport()}
            disabled={exporting}
          >
            {exporting ? 'Exportiere…' : 'Audit exportieren'}
          </button>
        </div>
      </div>

      <section className="panel" aria-label="Audit-Kopf">
        <dl className="kv audit-head-kv">
          <dt>Einträge</dt>
          <dd>{snapshot.audit.count}</dd>
          <dt>Head-Seq</dt>
          <dd className="mono">{snapshot.audit.headSeq}</dd>
          <dt>Head-Hash</dt>
          <dd>
            <span className="row row-tight">
              <code className="mono break small">{snapshot.audit.headHash || '–'}</code>
              {snapshot.audit.headHash && (
                <CopyButton text={snapshot.audit.headHash} label="Head-Hash kopieren" />
              )}
            </span>
          </dd>
        </dl>
      </section>

      <div className="notice notice-warn">
        HMAC-Hashkette und Append-only-Trigger schützen gegen Manipulation ohne Schlüssel. Wer den
        Fallschlüssel besitzt, kann Trigger entfernen und die Kette neu berechnen. Tail-Kürzung
        oder Rollback auf ältere Stände sind nur mit externem Anker (exportierter Audit-Kopf)
        erkennbar – Export separat verwahren.
      </div>

      <div className="notice notice-info">
        <strong>Export ist Klartext.</strong> Der Export liegt außerhalb des Fallordners und
        enthält die Audit-Einträge samt Anker (Head-Seq und Head-Hash). Bewahre ihn separat und
        geschützt auf.
      </div>

      {verifyResult && (
        <div
          className={`notice ${verifyResult.valid ? 'notice-ok' : 'notice-danger'}`}
          role="status"
          data-testid="audit-result"
        >
          <div>
            <strong>
              {verifyResult.valid ? 'Audit-Kette gültig' : 'Audit-Kette ungültig'}
            </strong>{' '}
            · geprüft: {verifyResult.checked} Einträge
          </div>
          <div>
            Head-Seq: <span className="mono">{verifyResult.headSeq}</span> · Head-Hash:{' '}
            <code className="mono break small">{verifyResult.headHash}</code>
          </div>
          {verifyResult.error && <div>Fehler: {verifyResult.error}</div>}
          <div className="small muted">
            {verifyResult.recorded
              ? 'Prüfergebnis wurde im Audit-Log vermerkt.'
              : 'Prüfergebnis wurde nicht im Audit-Log vermerkt.'}
          </div>
        </div>
      )}

      {exportNotice && (
        <div className="notice" role="status">
          {exportNotice}
        </div>
      )}

      {exportResult && (
        <div className="notice notice-ok" role="status" data-testid="audit-export-result">
          <div>
            <strong>Audit-Log exportiert (Klartext):</strong>{' '}
            <code className="mono break">{exportResult.path ?? '– (kein Pfad übergeben)'}</code>
          </div>
          <div>
            Anker: Head-Seq <span className="mono">{anchorSeq}</span> · Head-Hash{' '}
            <code className="mono break small">{anchorHash}</code>
          </div>
          <div className="small muted">
            Diesen Anker separat vom Fallordner verwahren – nur damit sind Tail-Kürzung oder
            Rollback erkennbar.
          </div>
        </div>
      )}

      <section aria-labelledby="audit-entries-title">
        <h3 id="audit-entries-title" className="section-title-sm">
          Letzte Einträge (neueste zuerst)
        </h3>
        <ol className="audit-list" data-testid="audit-entries">
          {entries.map((entry) => (
            <li key={`${entry.seq}-${entry.hash}`} className="audit-entry">
              <div className="audit-entry-head">
                <span className="audit-seq">#{entry.seq}</span>
                <span className="muted">{formatDateTime(entry.ts)}</span>
                <span className="badge badge-muted">{entry.actor}</span>
                <strong>{entry.action}</strong>
                <span className="muted">· {entityLabel(entry)}</span>
                <span className="mono small muted" title={entry.hash}>
                  Hash {entry.hash.slice(0, 12)}…
                </span>
              </div>
              <div className="audit-details">{jsonCompact(entry.details)}</div>
            </li>
          ))}
        </ol>
        {entries.length === 0 && <p className="hint">Noch keine Audit-Einträge vorhanden.</p>}
      </section>
    </div>
  )
}
