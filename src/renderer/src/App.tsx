import { useCallback, useEffect, useRef, useState } from 'react'
import type {
  AppInfo,
  CaseSnapshot,
  CaseSummary,
  CreateCaseResult,
  LlmStatus
} from '../../shared/types'
import { CaseList } from './components/CaseList'
import {
  ConfirmModal,
  CreateCaseModal,
  DeleteCaseModal,
  RecoveryModal,
  UnlockModal
} from './components/Modals'
import { Workspace } from './components/Workspace'
import type { ConfirmRequest, ToastKind } from './components/ui'
import { errorMessage } from './lib/format'

interface ToastState {
  id: number
  kind: ToastKind
  text: string
}

interface PendingCreated {
  recoveryKey: string
  snapshot: CaseSnapshot
}

interface ConfirmState extends ConfirmRequest {
  resolve: (ok: boolean) => void
}

export default function App() {
  const [appInfo, setAppInfo] = useState<AppInfo | null>(null)
  const [llmStatus, setLlmStatus] = useState<LlmStatus | null>(null)
  const [cases, setCases] = useState<CaseSummary[]>([])
  const [casesLoading, setCasesLoading] = useState(true)
  const [snapshot, setSnapshot] = useState<CaseSnapshot | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [toast, setToast] = useState<ToastState | null>(null)

  const [createOpen, setCreateOpen] = useState(false)
  const [pendingCreated, setPendingCreated] = useState<PendingCreated | null>(null)
  const [unlockCase, setUnlockCase] = useState<CaseSummary | null>(null)
  const [deleteCase, setDeleteCase] = useState<CaseSummary | null>(null)
  const [confirm, setConfirm] = useState<ConfirmState | null>(null)

  const bootedRef = useRef(false)
  const toastCounterRef = useRef(0)
  const confirmResolverRef = useRef<((ok: boolean) => void) | null>(null)

  const showError = useCallback((message: string) => {
    setError(message)
  }, [])

  const showToast = useCallback((kind: ToastKind, text: string) => {
    toastCounterRef.current += 1
    setToast({ id: toastCounterRef.current, kind, text })
    if (kind === 'ok') setError(null)
  }, [])

  useEffect(() => {
    if (!toast) return
    const id = toast.id
    const timer = window.setTimeout(
      () => {
        setToast((current) => (current && current.id === id ? null : current))
      },
      toast.kind === 'error' ? 6500 : 5000
    )
    return () => window.clearTimeout(timer)
  }, [toast])

  const refreshCases = useCallback(async () => {
    setCasesLoading(true)
    try {
      const list = await window.secops.cases.list()
      setCases(list)
    } catch (err) {
      setError(errorMessage(err))
    } finally {
      setCasesLoading(false)
    }
  }, [])

  useEffect(() => {
    if (bootedRef.current) return
    bootedRef.current = true
    async function loadInitial() {
      const errors: string[] = []
      const [infoResult, llmResult, startupResult] = await Promise.allSettled([
        window.secops.app.getInfo(),
        window.secops.app.getLlmStatus(),
        window.secops.cases.getStartupState()
      ])
      if (infoResult.status === 'fulfilled') setAppInfo(infoResult.value)
      else errors.push(errorMessage(infoResult.reason))
      if (llmResult.status === 'fulfilled') setLlmStatus(llmResult.value)
      else errors.push(errorMessage(llmResult.reason))
      if (startupResult.status === 'fulfilled') {
        const startup = startupResult.value
        if (startup.snapshot && startup.pendingRecoveryKey !== null) {
          // Renderer-Reload vor Bestätigung des Recovery-Keys: Modal erneut zeigen.
          setPendingCreated({
            recoveryKey: startup.pendingRecoveryKey,
            snapshot: startup.snapshot
          })
        } else if (startup.snapshot) {
          // Renderer-Reload/-Crash bei entsperrtem Fall: Arbeitsbereich wiederherstellen.
          setSnapshot(startup.snapshot)
        }
      } else {
        errors.push(errorMessage(startupResult.reason))
      }
      try {
        const list = await window.secops.cases.list()
        setCases(list)
      } catch (err) {
        errors.push(errorMessage(err))
      } finally {
        setCasesLoading(false)
      }
      if (errors.length > 0) setError(errors.join(' · '))
    }
    void loadInitial()
  }, [])

  const refreshLlmStatus = useCallback(async () => {
    try {
      const status = await window.secops.app.getLlmStatus()
      setLlmStatus(status)
    } catch (err) {
      setError(errorMessage(err))
    }
  }, [])

  const askConfirm = useCallback((request: ConfirmRequest) => {
    return new Promise<boolean>((resolve) => {
      confirmResolverRef.current?.(false)
      confirmResolverRef.current = resolve
      setConfirm({ ...request, resolve })
    })
  }, [])

  function settleConfirm(ok: boolean) {
    if (!confirm) return
    const current = confirm
    confirmResolverRef.current = null
    setConfirm(null)
    current.resolve(ok)
  }

  function handleCreated(result: CreateCaseResult) {
    setCreateOpen(false)
    setPendingCreated({ recoveryKey: result.recoveryKey, snapshot: result.snapshot })
  }

  async function handleRecoveryConfirmed() {
    const created = pendingCreated
    if (!created) return
    try {
      await window.secops.cases.confirmRecoveryKey()
    } catch (err) {
      showError(errorMessage(err))
      return
    }
    // Recovery-Key sofort aus dem React-State entfernen.
    setPendingCreated(null)
    setSnapshot(created.snapshot)
    showToast('ok', 'Fall erstellt und entsperrt.')
    void refreshCases()
  }

  function handleUnlocked(unlockedSnapshot: CaseSnapshot) {
    setUnlockCase(null)
    setSnapshot(unlockedSnapshot)
  }

  function handleLocked() {
    setSnapshot(null)
    showToast('info', 'Fall gesperrt.')
    void refreshCases()
  }

  function handleDeleted() {
    setDeleteCase(null)
    showToast('ok', 'Fall gelöscht.')
    void refreshCases()
  }

  return (
    <div className="app-root">
      {error && (
        <div className="error-banner" role="alert" data-testid="error-banner">
          <span>{error}</span>
          <button
            type="button"
            onClick={() => setError(null)}
            aria-label="Fehlermeldung schließen"
          >
            ×
          </button>
        </div>
      )}

      {snapshot ? (
        <Workspace
          snapshot={snapshot}
          appInfo={appInfo}
          llmStatus={llmStatus}
          onSnapshot={setSnapshot}
          onLocked={handleLocked}
          onError={showError}
          onToast={showToast}
          onRefreshLlmStatus={refreshLlmStatus}
          askConfirm={askConfirm}
        />
      ) : (
        <CaseList
          appInfo={appInfo}
          cases={cases}
          loading={casesLoading}
          onRefresh={() => void refreshCases()}
          onNewCase={() => setCreateOpen(true)}
          onOpenCase={(caseItem) => setUnlockCase(caseItem)}
          onDeleteCase={(caseItem) => setDeleteCase(caseItem)}
        />
      )}

      {toast && (
        <div
          className={`toast toast-${toast.kind}`}
          role={toast.kind === 'error' ? 'alert' : 'status'}
          data-testid="toast"
        >
          {toast.text}
        </div>
      )}

      {createOpen && (
        <CreateCaseModal onClose={() => setCreateOpen(false)} onCreated={handleCreated} />
      )}
      {pendingCreated && (
        <RecoveryModal
          recoveryKey={pendingCreated.recoveryKey}
          onConfirmed={handleRecoveryConfirmed}
        />
      )}
      {unlockCase && (
        <UnlockModal
          caseItem={unlockCase}
          onClose={() => setUnlockCase(null)}
          onUnlocked={handleUnlocked}
        />
      )}
      {deleteCase && (
        <DeleteCaseModal
          caseItem={deleteCase}
          onClose={() => setDeleteCase(null)}
          onDeleted={handleDeleted}
        />
      )}
      {confirm && (
        <ConfirmModal
          title={confirm.title}
          message={confirm.message}
          confirmLabel={confirm.confirmLabel}
          cancelLabel={confirm.cancelLabel}
          danger={confirm.danger}
          onConfirm={() => settleConfirm(true)}
          onCancel={() => settleConfirm(false)}
        />
      )}
    </div>
  )
}
