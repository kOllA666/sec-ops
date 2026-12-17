import type {
  CaseSnapshot,
  PhaseView,
  StepView,
  WorkflowMode
} from '../../../shared/types'
import { blockReasonLabel } from '../lib/format'
import {
  defaultPhaseForMode,
  summarizePhase,
  type WorkflowNav
} from '../lib/workflow'
import { StepDetail } from './StepDetail'
import { StatusBadge } from './ui'
import type { ConfirmRequest, ToastKind } from './ui'

interface WorkflowViewProps {
  snapshot: CaseSnapshot
  nav: WorkflowNav
  onSelectMode: (mode: WorkflowMode) => void
  onSelectPhase: (phase: PhaseView) => void
  onSelectStep: (stepId: string) => void
  onSnapshot: (snapshot: CaseSnapshot) => void
  onOpenRunbook: (runbookId: string) => void
  onError: (message: string) => void
  onToast: (kind: ToastKind, text: string) => void
  askConfirm: (request: ConfirmRequest) => Promise<boolean>
}

export function WorkflowView({
  snapshot,
  nav,
  onSelectMode,
  onSelectPhase,
  onSelectStep,
  onSnapshot,
  onOpenRunbook,
  onError,
  onToast,
  askConfirm
}: WorkflowViewProps) {
  const workflow = snapshot.workflows[nav.mode]
  const activePhase =
    workflow.phases.find((phase) => phase.id === nav.phaseId) ??
    workflow.phases.find(
      (phase) => nav.stepId !== null && phase.steps.some((step) => step.id === nav.stepId)
    ) ??
    defaultPhaseForMode(workflow, nav.mode)
  const selectedStep: StepView | null =
    activePhase && nav.stepId
      ? (activePhase.steps.find((step) => step.id === nav.stepId) ?? null)
      : null

  return (
    <div className="workflow">
      <div className="workflow-bar">
        <div>
          <h2 className="workflow-title">{workflow.title}</h2>
          <p className="view-sub">
            Version {workflow.version} ·{' '}
            {nav.mode === 'ir' ? 'Nachher · Incident Response' : 'Vorher · Härtung'}
          </p>
        </div>
        <div className="mode-toggle" role="group" aria-label="Workflow-Modus">
          <button
            type="button"
            data-testid="mode-ir"
            aria-pressed={nav.mode === 'ir'}
            onClick={() => {
              if (nav.mode !== 'ir') onSelectMode('ir')
            }}
          >
            Nachher · IR
          </button>
          <button
            type="button"
            data-testid="mode-hardening"
            aria-pressed={nav.mode === 'hardening'}
            onClick={() => {
              if (nav.mode !== 'hardening') onSelectMode('hardening')
            }}
          >
            Vorher · Härtung
          </button>
        </div>
      </div>

      <div className="workflow-grid">
        <aside className="col-box col-phases" aria-label="Phasen">
          <h3 className="col-title">Phasen</h3>
          <div className="phase-list">
            {workflow.phases.map((phase) => {
              const summary = summarizePhase(phase)
              const active = activePhase?.id === phase.id
              return (
                <button
                  key={phase.id}
                  type="button"
                  data-testid={`phase-${phase.id}`}
                  className={`phase-item${active ? ' active' : ''}`}
                  aria-current={active ? 'true' : undefined}
                  onClick={() => onSelectPhase(phase)}
                >
                  <span className="phase-main">
                    <span className={`status-dot ${summary.dotClass}`} aria-hidden="true" />
                    {phase.title}
                  </span>
                  {phase.subtitle && <span className="phase-sub">{phase.subtitle}</span>}
                  <span className="phase-summary">{summary.text}</span>
                </button>
              )
            })}
          </div>
        </aside>

        <section className="col-steps" aria-label="Schritte">
          {activePhase ? (
            <>
              <div className="steps-head">
                <h3 className="steps-head-title">{activePhase.title}</h3>
                {activePhase.subtitle && <p className="view-sub">{activePhase.subtitle}</p>}
              </div>
              {activePhase.steps.length === 0 ? (
                <div className="empty-state">
                  <p>Diese Phase enthält keine Schritte.</p>
                </div>
              ) : (
                <div className="step-list">
                  {activePhase.steps.map((step) => {
                    const selected = selectedStep?.id === step.id
                    const reason = blockReasonLabel(step.blockReason)
                    return (
                      <button
                        key={step.id}
                        type="button"
                        className={`step-card${selected ? ' selected' : ''}`}
                        data-testid={`step-card-${step.id}`}
                        aria-pressed={selected}
                        onClick={() => onSelectStep(step.id)}
                      >
                        <span className="step-card-top">
                          <span className="step-id">{step.id}</span>
                          <span className="step-card-title">{step.title}</span>
                          <span className="step-card-badges">
                            {step.capability === 'planned' && (
                              <span className="badge badge-planned">Plugin folgt</span>
                            )}
                            <StatusBadge status={step.status} />
                          </span>
                        </span>
                        <span className="step-card-desc">{step.description}</span>
                        <span className="step-card-foot">
                          <span className="step-card-tool">{step.tool}</span>
                          {step.status === 'blocked' && reason && (
                            <span className="step-card-reason">{reason}</span>
                          )}
                        </span>
                      </button>
                    )
                  })}
                </div>
              )}
              {activePhase.steps.length > 0 && !selectedStep && (
                <p className="hint u-mt-8">
                  Wähle einen Schritt aus, um rechts Details und Aktionen zu sehen.
                </p>
              )}
            </>
          ) : (
            <div className="empty-state">
              <p>Dieser Workflow enthält keine Phasen.</p>
            </div>
          )}
        </section>

        <aside className="col-box col-detail" aria-label="Schrittdetails und Freigabe">
          {selectedStep ? (
            <StepDetail
              key={`${nav.mode}-${selectedStep.id}`}
              step={selectedStep}
              gate0={snapshot.gate0}
              onSnapshot={onSnapshot}
              onOpenRunbook={onOpenRunbook}
              onError={onError}
              onToast={onToast}
              askConfirm={askConfirm}
            />
          ) : (
            <div className="detail-empty">
              <h3 className="col-title">Schrittdetails</h3>
              <p className="hint">
                Wähle einen Schritt aus der mittleren Spalte, um Details, Freigaben und Aktionen zu
                sehen.
              </p>
            </div>
          )}
        </aside>
      </div>
    </div>
  )
}
