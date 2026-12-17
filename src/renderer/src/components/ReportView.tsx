import { useCallback, useEffect, useRef, useState } from 'react'
import type { WorkflowMode } from '../../../shared/types'
import { errorMessage } from '../lib/format'

interface ReportViewProps {
  onGoToStep: (mode: WorkflowMode, phaseId: string, stepId: string) => void
  onError: (message: string) => void
}

export function ReportView({ onGoToStep, onError }: ReportViewProps) {
  const [markdown, setMarkdown] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [hintHighlighted, setHintHighlighted] = useState(false)
  const autoLoadedRef = useRef(false)
  const exportHintRef = useRef<HTMLElement | null>(null)

  const loadPreview = useCallback(async () => {
    setLoading(true)
    setLoadError(null)
    try {
      const result = await window.secops.report.preview()
      setMarkdown(result.markdown)
    } catch (err) {
      const message = errorMessage(err)
      setLoadError(message)
      onError(message)
    } finally {
      setLoading(false)
    }
  }, [onError])

  useEffect(() => {
    if (autoLoadedRef.current) return
    autoLoadedRef.current = true
    void loadPreview()
  }, [loadPreview])

  function showExportHint() {
    setHintHighlighted(true)
    const node = exportHintRef.current
    if (node && typeof node.scrollIntoView === 'function') {
      node.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
    }
  }

  return (
    <div className="stack">
      <div className="view-head">
        <div>
          <h2>Bericht</h2>
          <p className="view-sub">
            Markdown-Vorschau des Berichts (Klartext). Export nur über den freigegebenen
            Workflow-Schritt.
          </p>
        </div>
        <div className="row">
          <button
            type="button"
            data-testid="report-refresh-button"
            onClick={() => void loadPreview()}
            disabled={loading}
          >
            {loading ? 'Lade…' : 'Vorschau aktualisieren'}
          </button>
          <button
            type="button"
            className="btn-primary"
            data-testid="report-export-button"
            onClick={showExportHint}
          >
            Bericht exportieren
          </button>
        </div>
      </div>

      <div className="notice notice-warn">
        <strong>Hinweis:</strong> Berichte sind KLARTEXT und enthalten personenbezogene Daten. Der
        Export erfolgt ausschließlich über den freigegebenen Workflow-Schritt (Freigeben → Starten)
        und liegt außerhalb des Fallordners.
      </div>

      <section
        ref={exportHintRef}
        className={`panel export-hint${hintHighlighted ? ' highlight' : ''}`}
        aria-labelledby="report-export-hint-title"
      >
        <h3 id="report-export-hint-title" className="section-title-sm">
          Bericht exportieren – über den Workflow
        </h3>
        <p>
          Der direkte Export ist hier bewusst nicht möglich. Wechsle zum Berichtsschritt im
          Arbeitsablauf, gib ihn frei und starte ihn: Dort wirst du vor dem Export noch einmal
          ausdrücklich auf den Klartext-Charakter hingewiesen. Der Export läuft ausschließlich über
          den freigegebenen Workflow-Schritt.
        </p>
        <div className="row">
          <button
            type="button"
            className="btn-primary"
            data-testid="report-export-link-ir"
            onClick={() => onGoToStep('ir', 'report', 'R')}
          >
            Zum Berichtsschritt
          </button>
          <button
            type="button"
            data-testid="report-export-link-hardening"
            onClick={() => onGoToStep('hardening', 'report', 'HR')}
          >
            Zum Härtungsbericht
          </button>
        </div>
      </section>

      {loadError && (
        <div className="inline-error" role="alert">
          Vorschau konnte nicht geladen werden: {loadError}
        </div>
      )}
      {loading && <p className="hint">Vorschau wird geladen…</p>}

      <pre className="report-preview" data-testid="report-preview">
        {markdown ?? ''}
      </pre>
    </div>
  )
}
