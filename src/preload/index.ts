import { contextBridge, ipcRenderer } from 'electron'
import { IPC } from '../shared/api'
import type { SecOpsApi } from '../shared/api'
import type { IpcResult } from '../shared/types'

async function invoke<T>(channel: string, payload?: unknown): Promise<T> {
  const result = (await ipcRenderer.invoke(channel, payload)) as IpcResult<T>
  if (!result || typeof result !== 'object' || !('ok' in result)) {
    throw new Error('Ungültige Antwort vom Hauptprozess.')
  }
  if (!result.ok) {
    const error = new Error(result.error.message)
    error.name = result.error.code ? `SecOpsError(${result.error.code})` : 'SecOpsError'
    throw error
  }
  return result.value
}

const api: SecOpsApi = {
  app: {
    getInfo: () => invoke(IPC.appInfo),
    getLlmStatus: () => invoke(IPC.appLlmStatus)
  },
  cases: {
    list: () => invoke(IPC.casesList),
    create: (input) => invoke(IPC.casesCreate, input),
    openWithPassphrase: (input) => invoke(IPC.casesOpenPassphrase, input),
    openWithRecovery: (input) => invoke(IPC.casesOpenRecovery, input),
    openWithDpapi: (input) => invoke(IPC.casesOpenDpapi, input),
    lock: () => invoke(IPC.casesLock),
    delete: (input) => invoke(IPC.casesDelete, input),
    getStartupState: () => invoke(IPC.casesStartupState),
    confirmRecoveryKey: () => invoke(IPC.casesConfirmRecoveryKey),
    getSnapshot: () => invoke(IPC.caseSnapshot)
  },
  gate: {
    save: (input) => invoke(IPC.gateSave, input),
    decide: (input) => invoke(IPC.gateDecide, input)
  },
  steps: {
    approve: (input) => invoke(IPC.stepsApprove, input),
    run: (input) => invoke(IPC.stepsRun, input),
    markNotApplicable: (input) => invoke(IPC.stepsNotApplicable, input)
  },
  evidence: {
    verify: (input) => invoke(IPC.evidenceVerify, input),
    export: (input) => invoke(IPC.evidenceExport, input)
  },
  audit: {
    verify: () => invoke(IPC.auditVerify),
    export: () => invoke(IPC.auditExport)
  },
  report: {
    preview: () => invoke(IPC.reportPreview)
  },
  skills: {
    list: () => invoke(IPC.skillsList)
  }
}

contextBridge.exposeInMainWorld('secops', api)
