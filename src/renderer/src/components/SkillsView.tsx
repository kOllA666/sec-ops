import type { SkillDoc } from '../../../shared/types'

interface SkillsViewProps {
  docs: SkillDoc[] | null
  loading: boolean
  error: string | null
  selectedId: string | null
  onSelect: (id: string) => void
  onRetry: () => void
}

function categoryLabel(category: SkillDoc['category']): string {
  return category === 'runbook' ? 'Runbook' : 'Skill'
}

function categoryTone(category: SkillDoc['category']): string {
  return category === 'runbook' ? 'badge-info' : 'badge-accent'
}

export function SkillsView({
  docs,
  loading,
  error,
  selectedId,
  onSelect,
  onRetry
}: SkillsViewProps) {
  const effectiveDoc =
    docs && docs.length > 0
      ? (docs.find((doc) => doc.id === selectedId) ?? docs[0])
      : null
  const missingSelected = Boolean(
    docs && selectedId && !docs.some((doc) => doc.id === selectedId)
  )

  return (
    <div className="stack">
      <div className="view-head">
        <div>
          <h2>Skills &amp; Runbooks</h2>
          <p className="view-sub">
            Kuratierte, statische Runbooks und Skills – offline und ohne Falldaten.
          </p>
        </div>
      </div>

      {error && (
        <div className="inline-error" role="alert">
          <span>Dokumente konnten nicht geladen werden: {error}</span>{' '}
          <button type="button" className="btn-sm" onClick={onRetry} disabled={loading}>
            {loading ? 'Lade…' : 'Erneut laden'}
          </button>
        </div>
      )}

      {!docs && loading && (
        <div className="empty-state">
          <p>Runbooks und Skills werden geladen…</p>
        </div>
      )}
      {!docs && !loading && !error && (
        <div className="empty-state">
          <p>Keine Dokumente geladen.</p>
        </div>
      )}
      {docs && docs.length === 0 && (
        <div className="empty-state">
          <p>Keine Runbooks oder Skills verfügbar.</p>
        </div>
      )}

      {docs && docs.length > 0 && (
        <div className="skills-grid">
          <aside className="col-box" aria-label="Dokumente">
            <h3 className="col-title">Dokumente ({docs.length})</h3>
            <div className="skill-list">
              {docs.map((doc) => {
                const selected = effectiveDoc?.id === doc.id
                return (
                  <button
                    key={doc.id}
                    type="button"
                    data-testid={`skill-doc-${doc.id}`}
                    className={`skill-item${selected ? ' selected' : ''}`}
                    aria-pressed={selected}
                    onClick={() => onSelect(doc.id)}
                  >
                    <span className={`badge ${categoryTone(doc.category)}`}>
                      {categoryLabel(doc.category)}
                    </span>
                    <span className="skill-item-title">{doc.title}</span>
                    <span className="skill-item-summary">{doc.summary}</span>
                  </button>
                )
              })}
            </div>
          </aside>

          <article className="col-box skill-viewer" aria-live="polite">
            {missingSelected && effectiveDoc && (
              <div className="notice">
                Hinweis: Das angeforderte Dokument „{selectedId}“ ist nicht verfügbar – angezeigt
                wird „{effectiveDoc.title}“.
              </div>
            )}
            {effectiveDoc ? (
              <>
                <div className="row row-between skill-viewer-head">
                  <h3 className="detail-title skill-title">{effectiveDoc.title}</h3>
                  <span className={`badge ${categoryTone(effectiveDoc.category)}`}>
                    {categoryLabel(effectiveDoc.category)}
                  </span>
                </div>
                <p className="detail-desc">{effectiveDoc.summary}</p>
                <pre className="skill-content" data-testid="skill-content">
                  {effectiveDoc.content}
                </pre>
              </>
            ) : (
              <p className="hint">Wähle links ein Dokument aus.</p>
            )}
          </article>
        </div>
      )}
    </div>
  )
}
