import { useState } from 'react'
import type { AppInfo, LlmStatus } from '../../../shared/types'

interface SettingsViewProps {
  appInfo: AppInfo | null
  llmStatus: LlmStatus | null
  onRefreshLlmStatus: () => Promise<void>
}

export function SettingsView({ appInfo, llmStatus, onRefreshLlmStatus }: SettingsViewProps) {
  const [refreshing, setRefreshing] = useState(false)

  async function handleRefresh() {
    if (refreshing) return
    setRefreshing(true)
    try {
      await onRefreshLlmStatus()
    } finally {
      setRefreshing(false)
    }
  }

  return (
    <div className="stack">
      <div className="view-head">
        <div>
          <h2>Einstellungen</h2>
          <p className="view-sub">
            App-Informationen, LLM-Status und ehrliche Hinweise zum Funktionsumfang.
          </p>
        </div>
      </div>

      <section className="panel" aria-labelledby="settings-app-title">
        <h3 id="settings-app-title" className="section-title-sm">
          Anwendung
        </h3>
        <dl className="kv">
          <dt>Version</dt>
          <dd>{appInfo ? appInfo.version : '–'}</dd>
          <dt>Plattform</dt>
          <dd>{appInfo ? appInfo.platform : '–'}</dd>
          <dt>Cases-Ordner</dt>
          <dd>
            <code className="mono break">{appInfo ? appInfo.casesDir : '–'}</code>
          </dd>
        </dl>
      </section>

      <section className="panel" aria-labelledby="settings-llm-title">
        <div className="row row-between">
          <h3 id="settings-llm-title" className="section-title-sm">
            LLM / Advisor
          </h3>
          <button
            type="button"
            className="btn-sm"
            onClick={() => void handleRefresh()}
            disabled={refreshing}
          >
            {refreshing ? 'Aktualisiere…' : 'Status aktualisieren'}
          </button>
        </div>
        <div className="stack-sm" data-testid="settings-llm-status">
          {llmStatus ? (
            <>
              <div className="row row-tight">
                <span className={`badge ${llmStatus.configured ? 'badge-ok' : 'badge-muted'}`}>
                  {llmStatus.configured ? 'konfiguriert' : 'nicht konfiguriert'}
                </span>
                <span className="muted small">Anbieter: {llmStatus.provider ?? '–'}</span>
              </div>
              <p className="hint">{llmStatus.note}</p>
            </>
          ) : (
            <p className="hint">LLM-Status wird geladen…</p>
          )}
        </div>
      </section>

      <section className="panel" aria-labelledby="settings-notes-title">
        <h3 id="settings-notes-title" className="section-title-sm">
          Hinweise zu Scheibe 1
        </h3>
        <ul className="settings-list">
          <li>
            <strong>Lokal &amp; offline:</strong> Alle Falldaten, Evidence und Berichte bleiben auf
            dieser Maschine. Keine Telemetrie, keine Cloud, keine Netzwerkverbindungen.
          </li>
          <li>
            <strong>Verschlüsselung ruhend:</strong> Falldatenbank und Evidence werden im lokalen
            Fallordner verschlüsselt abgelegt (AES-256-GCM; Fallschlüssel über Passphrase/Argon2id,
            optional Windows-DPAPI).
          </li>
          <li>
            <strong>Datenbank im Speicher:</strong> Die entschlüsselte Falldatenbank liegt nur im
            Arbeitsspeicher, solange der Fall entsperrt ist. „Fall sperren“ entlädt den Schlüssel.
          </li>
          <li>
            <strong>Audit-Grenze:</strong> Die HMAC-Hashkette und Append-only-Trigger erkennen
            Manipulation ohne Schlüssel; wer den Fallschlüssel besitzt, kann die Kette neu
            berechnen. Tail-Kürzung oder Rollback auf ältere Stände sind nur mit externem Anker
            (exportierter Audit-Kopf) erkennbar.
          </li>
          <li>
            <strong>Schlüssel &amp; DPAPI:</strong> Windows-DPAPI ist Komfort für dieses
            Windows-Konto auf dieser Maschine und schützt nicht gegen Schadcode im selben Konto.
            Passphrase-Wechsel/Rotation und automatische Sperre bei Inaktivität fehlen in Scheibe 1.
          </li>
          <li>
            <strong>Exporte sind Klartext:</strong> Berichte, Evidence-Exporte und Audit-Exporte
            liegen außerhalb des Fallordners im Klartext und müssen separat geschützt werden.
          </li>
          <li>
            <strong>Noch nicht enthalten:</strong> Externe Scan-Tools (z. B. YARA, Loki, THOR,
            Chainsaw) und ein LLM/Advisor sind in Scheibe 1 nicht angebunden. Geplante
            Tool-Schritte sind als „Plugin folgt“ markiert und nicht ausführbar.
          </li>
        </ul>
      </section>
    </div>
  )
}
