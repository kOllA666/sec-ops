import { useCallback, useEffect, useRef, useState } from 'react'
import type {
  AppInfo,
  CaseSnapshot,
  LlmStatus,
  PhaseView,
  SkillDoc,
  WorkflowMode
} from '../../../shared/types'
import { errorMessage, shortId } from '../lib/format'
import { initialWorkflowNav, type WorkflowNav } from '../lib/workflow'
import { AuditView } from './AuditView'
import { EvidenceView } from './EvidenceView'
import { ReportView } from './ReportView'
import { SettingsView } from './SettingsView'
import { SkillsView } from './SkillsView'
import { WorkflowView } from './WorkflowView'
import { LogoBadge } from './ui'
import type { ConfirmRequest, ToastKind } from './ui'

type TabId = 'workflow' | 'evidence' | 'audit' | 'report' | 'skills' | 'settings'
type SkillsStatus = 'idle' | 'loading' | 'ready' | 'error'

const TABS: ReadonlyArray<{ id: TabId; label: string }> = [
  { id: 'workflow', label: 'Arbeitsablauf' },
  { id: 'evidence', label: 'Evidence' },
  { id: 'audit', label: 'Audit-Log' },
  { id: 'report', label: 'Bericht' },
  { id: 'skills', label: 'Skills & Runbooks' },
  { id: 'settings', label: 'Einstellungen' }
]

interface WorkspaceProps {
  snapshot: CaseSnapshot
  appInfo: AppInfo | null
  llmStatus: LlmStatus | null
  onSnapshot: (snapshot: CaseSnapshot) => void
  onLocked: () => void
  onError: (message: string) => void
  onToast: (kind: ToastKind, text: string) => void
  onRefreshLlmStatus: () => Promise<void>
  askConfirm: (request: ConfirmRequest) => Promise<boolean>
}

export function Workspace({
  snapshot,
  appInfo,
  llmStatus,
  onSnapshot,
  onLocked,
  onError,
  onToast,
  onRefreshLlmStatus,
  askConfirm
}: WorkspaceProps) {
  const [activeTab, setActiveTab] = useState<TabId>('workflow')
  const [nav, setNav] = useState<WorkflowNav>(() => initialWorkflowNav(snapshot, 'ir'))
  const [locking, setLocking] = useState(false)

  const [selectedSkillId, setSelectedSkillId] = useState<string | null>(null)
  const [skillDocs, setSkillDocs] = useState<SkillDoc[] | null>(null)
  const [skillsStatus, setSkillsStatus] = useState<SkillsStatus>('idle')
  const [skillsError, setSkillsError] = useState<string | null>(null)
  const skillsAutoLoadRef = useRef(false)

  const loadSkills = useCallback(async () => {
    setSkillsStatus('loading')
    setSkillsError(null)
    try {
      const docs = await window.secops.skills.list()
      setSkillDocs(docs)
      setSkillsStatus('ready')
    } catch (err) {
      const message = errorMessage(err)
      setSkillsError(message)
      setSkillsStatus('error')
      onError(message)
    }
  }, [onError])

  useEffect(() => {
    if (activeTab !== 'skills') return
    if (skillsAutoLoadRef.current) return
    skillsAutoLoadRef.current = true
    void loadSkills()
  }, [activeTab, loadSkills])

  async function handleLock() {
    if (locking) return
    setLocking(true)
    try {
      await window.secops.cases.lock()
      onLocked()
    } catch (err) {
      onError(errorMessage(err))
    } finally {
      setLocking(false)
    }
  }

  const goToStep = useCallback((mode: WorkflowMode, phaseId: string, stepId: string) => {
    setNav({ mode, phaseId, stepId })
    setActiveTab('workflow')
  }, [])

  const openRunbook = useCallback((runbookId: string) => {
    setSelectedSkillId(runbookId)
    setActiveTab('skills')
  }, [])

  function handleSelectMode(mode: WorkflowMode) {
    setNav(initialWorkflowNav(snapshot, mode))
  }

  function handleSelectPhase(phase: PhaseView) {
    setNav((prev) => ({
      ...prev,
      phaseId: phase.id,
      stepId: phase.steps[0]?.id ?? null
    }))
  }

  function handleSelectStep(stepId: string) {
    setNav((prev) => ({ ...prev, stepId }))
  }

  return (
    <div className="workspace">
      <header className="ws-header">
        <LogoBadge size="sm" />
        <div className="ws-case">
          <span className="ws-brand-kicker">SEC-OPS Harness</span>
          <h1 className="ws-case-title">{snapshot.header.title}</h1>
          <div className="ws-case-sub">
            <span>
              Kunde: <strong>{snapshot.header.customer}</strong>
            </span>
            <span aria-hidden="true">·</span>
            <span>
              Fall-ID:{' '}
              <span className="mono" title={snapshot.header.caseId}>
                {shortId(snapshot.header.caseId)}
              </span>
            </span>
            {snapshot.hasDpapiSlot && <span className="badge badge-dpapi">DPAPI</span>}
          </div>
        </div>
        <div className="ws-header-actions">
          <button
            type="button"
            className="btn-danger"
            data-testid="lock-case-button"
            onClick={() => void handleLock()}
            disabled={locking}
          >
            {locking ? 'Sperre…' : 'Fall sperren'}
          </button>
        </div>
      </header>

      <nav className="tabs" role="tablist" aria-label="Fallbereiche">
        {TABS.map((tab) => (
          <button
            key={tab.id}
            type="button"
            role="tab"
            id={`tab-${tab.id}`}
            aria-selected={activeTab === tab.id}
            aria-controls={`panel-${tab.id}`}
            className="tab"
            data-testid={`tab-${tab.id}`}
            onClick={() => setActiveTab(tab.id)}
          >
            {tab.label}
          </button>
        ))}
      </nav>

      <main className="ws-body">
        <div
          id={`panel-${activeTab}`}
          role="tabpanel"
          aria-labelledby={`tab-${activeTab}`}
          className="ws-panel"
        >
          {activeTab === 'workflow' && (
            <WorkflowView
              snapshot={snapshot}
              nav={nav}
              onSelectMode={handleSelectMode}
              onSelectPhase={handleSelectPhase}
              onSelectStep={handleSelectStep}
              onSnapshot={onSnapshot}
              onOpenRunbook={openRunbook}
              onError={onError}
              onToast={onToast}
              askConfirm={askConfirm}
            />
          )}
          {activeTab === 'evidence' && (
            <EvidenceView
              snapshot={snapshot}
              onGoToImport={() => goToStep('ir', 'case', 'E1')}
              onError={onError}
              onToast={onToast}
            />
          )}
          {activeTab === 'audit' && (
            <AuditView
              snapshot={snapshot}
              onSnapshot={onSnapshot}
              onError={onError}
              onToast={onToast}
            />
          )}
          {activeTab === 'report' && <ReportView onGoToStep={goToStep} onError={onError} />}
          {activeTab === 'skills' && (
            <SkillsView
              docs={skillDocs}
              loading={skillsStatus === 'loading'}
              error={skillsError}
              selectedId={selectedSkillId}
              onSelect={setSelectedSkillId}
              onRetry={() => void loadSkills()}
            />
          )}
          {activeTab === 'settings' && (
            <SettingsView
              appInfo={appInfo}
              llmStatus={llmStatus}
              onRefreshLlmStatus={onRefreshLlmStatus}
            />
          )}
        </div>
      </main>
    </div>
  )
}
