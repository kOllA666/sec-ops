import { useState } from 'react'
import type { StepStatus } from '../../../shared/types'
import logoUrl from '../assets/logo-dnw.png'
import { STATUS_LABEL, copyText } from '../lib/format'

export type ToastKind = 'ok' | 'error' | 'info'

export interface ConfirmRequest {
  title: string
  message: string
  confirmLabel?: string
  cancelLabel?: string
  danger?: boolean
}

const STATUS_TONE: Record<StepStatus, string> = {
  blocked: 'badge-warn',
  ready: 'badge-info',
  approved: 'badge-accent',
  running: 'badge-warn',
  succeeded: 'badge-ok',
  failed: 'badge-danger',
  not_applicable: 'badge-muted'
}

export function LogoBadge({ size = 'md' }: { size?: 'sm' | 'md' | 'lg' }) {
  return (
    <span className={`logo-badge logo-badge-${size}`}>
      <img src={logoUrl} alt="DNW Logo" />
    </span>
  )
}

export function StatusBadge({ status }: { status: StepStatus }) {
  return <span className={`badge ${STATUS_TONE[status]}`}>{STATUS_LABEL[status]}</span>
}

interface CopyButtonProps {
  text: string
  label?: string
  testId?: string
}

export function CopyButton({ text, label = 'Kopieren', testId }: CopyButtonProps) {
  const [state, setState] = useState<'idle' | 'copied' | 'error'>('idle')

  async function handleCopy() {
    try {
      await copyText(text)
      setState('copied')
    } catch {
      setState('error')
    }
  }

  return (
    <button
      type="button"
      className="btn-ghost btn-sm"
      onClick={() => void handleCopy()}
      data-testid={testId}
    >
      {state === 'copied' ? 'Kopiert' : state === 'error' ? 'Kopieren fehlgeschlagen' : label}
    </button>
  )
}
