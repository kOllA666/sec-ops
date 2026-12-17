import type { AppInfo, CaseSummary } from '../../../shared/types'
import { formatDateTime, shortId } from '../lib/format'
import { LogoBadge } from './ui'

interface CaseListProps {
  appInfo: AppInfo | null
  cases: CaseSummary[]
  loading: boolean
  onRefresh: () => void
  onNewCase: () => void
  onOpenCase: (caseItem: CaseSummary) => void
  onDeleteCase: (caseItem: CaseSummary) => void
}

export function CaseList({
  appInfo,
  cases,
  loading,
  onRefresh,
  onNewCase,
  onOpenCase,
  onDeleteCase
}: CaseListProps) {
  return (
    <div className="start-page">
      <header className="start-header">
        <LogoBadge size="lg" />
        <div>
          <h1 className="brand-title">SEC-OPS Harness</h1>
          <p className="brand-sub">
            Security Incident Response &amp; Härtung – lokal, offline, nachvollziehbar.
          </p>
        </div>
      </header>

      <main className="start-main">
        <section className="panel" aria-labelledby="cases-heading">
          <div className="section-head">
            <div>
              <h2 id="cases-heading" className="section-title">
                Fälle
              </h2>
              <p className="view-sub">
                Fallordner:{' '}
                <span className="mono break">{appInfo ? appInfo.casesDir : 'wird geladen…'}</span>
                {appInfo ? ` · Version ${appInfo.version}` : ''}
              </p>
            </div>
            <div className="row">
              <button
                type="button"
                data-testid="cases-refresh-button"
                onClick={onRefresh}
                disabled={loading}
              >
                {loading ? 'Aktualisiere…' : 'Aktualisieren'}
              </button>
              <button
                type="button"
                className="btn-primary"
                data-testid="new-case-button"
                onClick={onNewCase}
              >
                Neuer Fall
              </button>
            </div>
          </div>

          {cases.length === 0 ? (
            loading ? (
              <div className="empty-state">
                <p>Fälle werden geladen…</p>
              </div>
            ) : (
              <div className="empty-state">
                <strong>Noch keine Fälle vorhanden</strong>
                <p>
                  Lege einen neuen Fall an, um Evidence zu importieren, Freigaben zu dokumentieren
                  und Berichte zu erstellen. Alle Daten bleiben verschlüsselt in deinem lokalen
                  Fallordner – ohne Cloud und ohne Telemetrie.
                </p>
                <p className="small">
                  Nach dem Anlegen wird der Fall für die laufende Sitzung entsperrt und der
                  Recovery-Key einmalig angezeigt. Nach dem Sperren oder einem Neustart brauchst du
                  die Passphrase, den Recovery-Key oder – falls aktiviert – die Windows-Anmeldung
                  (DPAPI).
                </p>
              </div>
            )
          ) : (
            <div className="case-list">
              {cases.map((caseItem) => (
                <div
                  className="case-row"
                  key={caseItem.caseId}
                  data-testid="case-row"
                  data-case-id={caseItem.caseId}
                >
                  <div className="case-id" title={caseItem.caseId}>
                    {shortId(caseItem.caseId)}
                  </div>
                  <div className="case-meta">
                    <span>Erstellt: {formatDateTime(caseItem.createdAt)}</span>
                    {caseItem.unlocked && <span className="badge badge-ok">entsperrt</span>}
                    {caseItem.hasDpapiSlot && <span className="badge badge-dpapi">DPAPI</span>}
                  </div>
                  <div className="case-actions">
                    <button
                      type="button"
                      className="btn-primary"
                      data-testid="open-case-button"
                      onClick={() => onOpenCase(caseItem)}
                    >
                      Öffnen
                    </button>
                    <button
                      type="button"
                      className="btn-danger"
                      data-testid="delete-case-button"
                      onClick={() => onDeleteCase(caseItem)}
                    >
                      Löschen
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>

        <p className="start-foot muted small">
          Entsperrte Fälle liegen nur im Arbeitsspeicher. „Fall sperren“ entlädt den Schlüssel; die
          verschlüsselten Daten bleiben im lokalen Fallordner.
        </p>
      </main>
    </div>
  )
}
