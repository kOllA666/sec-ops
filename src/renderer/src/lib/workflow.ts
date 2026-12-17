import type {
  CaseSnapshot,
  PhaseView,
  StepStatus,
  WorkflowMode,
  WorkflowView
} from '../../../shared/types'

export interface WorkflowNav {
  mode: WorkflowMode
  phaseId: string
  stepId: string | null
}

export function defaultPhaseForMode(
  workflow: WorkflowView,
  mode: WorkflowMode
): PhaseView | undefined {
  if (mode === 'ir') {
    return workflow.phases.find((phase) => phase.id === 'case') ?? workflow.phases[0]
  }
  return workflow.phases[0]
}

export function initialWorkflowNav(snapshot: CaseSnapshot, mode: WorkflowMode): WorkflowNav {
  const workflow = snapshot.workflows[mode]
  const phase = defaultPhaseForMode(workflow, mode)
  return {
    mode,
    phaseId: phase?.id ?? '',
    stepId: phase?.steps[0]?.id ?? null
  }
}

export interface PhaseSummary {
  dotClass: string
  text: string
}

export function summarizePhase(phase: PhaseView): PhaseSummary {
  const total = phase.steps.length
  if (total === 0) return { dotClass: '', text: 'Keine Schritte' }

  const counts: Record<StepStatus, number> = {
    blocked: 0,
    ready: 0,
    approved: 0,
    running: 0,
    succeeded: 0,
    failed: 0,
    not_applicable: 0
  }
  for (const step of phase.steps) counts[step.status] += 1

  const done = counts.succeeded + counts.not_applicable
  const parts = [`${done}/${total} erledigt`]
  if (counts.failed > 0) parts.push(`${counts.failed} fehlgeschlagen`)
  if (counts.running > 0) parts.push(`${counts.running} läuft`)
  if (counts.blocked > 0) parts.push(`${counts.blocked} blockiert`)
  if (counts.approved > 0) parts.push(`${counts.approved} freigegeben`)
  else if (counts.ready > 0) parts.push(`${counts.ready} bereit`)

  let dotClass = ''
  if (counts.failed > 0) dotClass = 'dot-bad'
  else if (counts.running > 0) dotClass = 'dot-run'
  else if (counts.blocked > 0) dotClass = 'dot-blocked'
  else if (done === total) dotClass = 'dot-done'
  else if (counts.approved > 0 || counts.ready > 0) dotClass = 'dot-active'

  return { dotClass, text: parts.join(' · ') }
}
