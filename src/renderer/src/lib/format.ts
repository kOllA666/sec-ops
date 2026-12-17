import type { GateDecision, StepStatus } from '../../../shared/types'

export const STATUS_LABEL: Record<StepStatus, string> = {
  blocked: 'blockiert',
  ready: 'bereit',
  approved: 'freigegeben',
  running: 'läuft',
  succeeded: 'erfolgreich',
  failed: 'fehlgeschlagen',
  not_applicable: 'nicht anwendbar'
}

export function blockReasonLabel(reason: string | null | undefined): string | null {
  if (!reason) return null
  switch (reason) {
    case 'gate0':
      return 'Gate 0 offen'
    case 'gate_rejected':
      return 'Gate 0 abgelehnt'
    case 'capability_planned':
      return 'Plugin folgt'
    default:
      return reason
  }
}

export function gateDecisionLabel(decision: GateDecision): string {
  switch (decision) {
    case 'open':
      return 'offen'
    case 'approved':
      return 'freigegeben'
    case 'approved_with_conditions':
      return 'freigegeben mit Auflagen'
    case 'rejected':
      return 'abgelehnt'
  }
}

const dateTimeFormatter = new Intl.DateTimeFormat('de-DE', {
  day: '2-digit',
  month: '2-digit',
  year: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit'
})

export function formatDateTime(value: string | null | undefined): string {
  if (!value) return '–'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return dateTimeFormatter.format(date)
}

export function formatBytes(size: number): string {
  if (!Number.isFinite(size) || size < 0) return '–'
  if (size < 1024) return `${size} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  let value = size / 1024
  let unitIndex = 0
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024
    unitIndex += 1
  }
  const formatted = new Intl.NumberFormat('de-DE', {
    maximumFractionDigits: value >= 100 ? 0 : 1
  }).format(value)
  return `${formatted} ${units[unitIndex]}`
}

export function errorMessage(err: unknown): string {
  const raw = err instanceof Error ? err.message : typeof err === 'string' ? err : ''
  const firstLine = raw.split(/\r?\n\s+at\s+/)[0]?.trim() ?? ''
  return firstLine || 'Unbekannter Fehler.'
}

export async function copyText(text: string): Promise<void> {
  if (
    typeof navigator === 'undefined' ||
    !navigator.clipboard ||
    typeof navigator.clipboard.writeText !== 'function'
  ) {
    throw new Error('Zwischenablage ist nicht verfügbar.')
  }
  await navigator.clipboard.writeText(text)
}

export function shortId(caseId: string): string {
  return caseId.slice(0, 8)
}

export function jsonCompact(details: unknown): string {
  if (details === undefined) return '–'
  try {
    return JSON.stringify(details) ?? '–'
  } catch {
    return String(details)
  }
}
