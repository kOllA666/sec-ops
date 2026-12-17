import { spawn, type ChildProcess } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { CoreError } from './errors'

export interface ToolSpec {
  id: string
  /** Absoluter Pfad zur ausführbaren Datei; muss existieren. */
  executable: string
  maxArgs?: number
  timeoutMs?: number
  cwd?: string
  maxArgLength?: number
  maxOutputBytes?: number
}

export interface ToolRunResult {
  exitCode: number | null
  signal: string | null
  stdout: string
  stderr: string
  timedOut: boolean
  truncated: boolean
  durationMs: number
}

const DEFAULT_MAX_ARGS = 128
const DEFAULT_MAX_ARG_LENGTH = 4096
const DEFAULT_TIMEOUT_MS = 30_000
const DEFAULT_MAX_OUTPUT_BYTES = 1024 * 1024

const ALLOWED_ENV_KEYS = ['SystemRoot', 'WINDIR', 'TEMP', 'TMP']

/** Baut eine strikt allowgelistete Umgebung ohne Tokens/Secrets aus process.env. */
export function buildAllowedToolEnv(source: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {}
  const keys = Object.keys(source)
  for (const wanted of ALLOWED_ENV_KEYS) {
    const found = keys.find((k) => k.toLowerCase() === wanted.toLowerCase())
    if (found !== undefined) {
      const value = source[found]
      if (value !== undefined) env[wanted] = value
    }
  }
  return env
}

/**
 * Windows ergänzt beim Erzeugen eines Prozesses fehlende Standardvariablen
 * (u.a. PATH, USERPROFILE, LOGONSERVER) aus dem Benutzerprofil/Elternprozess.
 * Um kein Eltern-Environment durchsickern zu lassen, werden diese Namen
 * explizit auf leere Werte gesetzt; die eigentliche Allowlist bleibt die
 * vier erlaubten Schlüssel.
 */
function buildSpawnEnv(): NodeJS.ProcessEnv {
  const env = buildAllowedToolEnv()
  if (process.platform === 'win32') {
    const windowsInjected = [
      'COMSPEC',
      'HOMEDRIVE',
      'HOMEPATH',
      'LOGONSERVER',
      'PATH',
      'PATHEXT',
      'PROMPT',
      'SYSTEMDRIVE',
      'USERDOMAIN',
      'USERNAME',
      'USERPROFILE'
    ]
    for (const key of windowsInjected) {
      env[key] = ''
    }
  }
  return env
}

function validateExecutable(executable: unknown): string {
  if (typeof executable !== 'string' || executable.length === 0) {
    throw new CoreError('INVALID_TOOL_SPEC', 'Tool-Spezifikation ist ungültig.')
  }
  if (executable.includes('\0') || !path.isAbsolute(executable)) {
    throw new CoreError('INVALID_TOOL_SPEC', 'Tool-Programm muss ein absoluter Pfad sein.')
  }
  let stat: fs.Stats
  try {
    stat = fs.statSync(executable)
  } catch {
    throw new CoreError('TOOL_NOT_FOUND', 'Tool-Programm wurde nicht gefunden.')
  }
  if (!stat.isFile()) {
    throw new CoreError('TOOL_NOT_FOUND', 'Tool-Programm wurde nicht gefunden.')
  }
  return executable
}

function validateSpec(spec: ToolSpec): void {
  if (!spec || typeof spec !== 'object') {
    throw new CoreError('INVALID_TOOL_SPEC', 'Tool-Spezifikation ist ungültig.')
  }
  if (typeof spec.id !== 'string' || spec.id.trim().length === 0) {
    throw new CoreError('INVALID_TOOL_SPEC', 'Tool-ID fehlt.')
  }
  validateExecutable(spec.executable)
  for (const field of ['maxArgs', 'timeoutMs', 'maxArgLength', 'maxOutputBytes'] as const) {
    const value = spec[field]
    if (value !== undefined) {
      if (typeof value !== 'number' || !Number.isInteger(value) || value < 1) {
        throw new CoreError('INVALID_TOOL_SPEC', `Ungültiger Wert für ${field}.`)
      }
    }
  }
  if (spec.cwd !== undefined) {
    if (
      typeof spec.cwd !== 'string' ||
      spec.cwd.length === 0 ||
      spec.cwd.includes('\0') ||
      !path.isAbsolute(spec.cwd)
    ) {
      throw new CoreError('INVALID_TOOL_SPEC', 'Arbeitsverzeichnis muss ein absoluter Pfad sein.')
    }
    let stat: fs.Stats
    try {
      stat = fs.statSync(spec.cwd)
    } catch {
      throw new CoreError('INVALID_TOOL_SPEC', 'Arbeitsverzeichnis existiert nicht.')
    }
    if (!stat.isDirectory()) {
      throw new CoreError('INVALID_TOOL_SPEC', 'Arbeitsverzeichnis existiert nicht.')
    }
  }
}

function validateArgs(spec: ToolSpec, args: unknown): string[] {
  if (!Array.isArray(args)) {
    throw new CoreError('INVALID_TOOL_ARGS', 'Argumente müssen als Liste übergeben werden.')
  }
  const maxArgs = spec.maxArgs ?? DEFAULT_MAX_ARGS
  if (args.length > maxArgs) {
    throw new CoreError('INVALID_TOOL_ARGS', `Zu viele Argumente (maximal ${maxArgs}).`)
  }
  const maxArgLength = spec.maxArgLength ?? DEFAULT_MAX_ARG_LENGTH
  const out: string[] = []
  for (const arg of args) {
    if (typeof arg !== 'string') {
      throw new CoreError('INVALID_TOOL_ARGS', 'Alle Argumente müssen Zeichenketten sein.')
    }
    if (arg.includes('\0')) {
      throw new CoreError('INVALID_TOOL_ARGS', 'Argumente dürfen keine NUL-Bytes enthalten.')
    }
    if (arg.length > maxArgLength) {
      throw new CoreError('INVALID_TOOL_ARGS', 'Argument überschreitet die Längenbegrenzung.')
    }
    out.push(arg)
  }
  return out
}

function killProcessTree(child: ChildProcess): void {
  const pid = child.pid
  if (!pid) {
    try {
      child.kill()
    } catch {
      /* ignore */
    }
    return
  }
  if (process.platform === 'win32') {
    const systemRoot = process.env.SystemRoot || process.env.WINDIR || 'C:\\Windows'
    const taskkill = path.join(systemRoot, 'System32', 'taskkill.exe')
    try {
      const killer = spawn(taskkill, ['/PID', String(pid), '/T', '/F'], {
        shell: false,
        windowsHide: true,
        stdio: 'ignore'
      })
      killer.on('error', () => {
        try {
          child.kill()
        } catch {
          /* ignore */
        }
      })
      const fallback = setTimeout(() => {
        try {
          if (child.exitCode === null && child.signalCode === null) child.kill()
        } catch {
          /* ignore */
        }
      }, 1500)
      if (typeof fallback.unref === 'function') fallback.unref()
    } catch {
      try {
        child.kill()
      } catch {
        /* ignore */
      }
    }
  } else {
    try {
      // POSIX: detached gestartete Prozessgruppe komplett beenden, sonst direkter Kill.
      process.kill(-pid, 'SIGKILL')
    } catch {
      try {
        child.kill('SIGKILL')
      } catch {
        /* ignore */
      }
    }
  }
}

/**
 * Führt ausschließlich das übergebene allowgelistete Tool aus.
 * - kein Shell-Aufruf (shell:false), Argumente bleiben reine argv-Einträge
 * - strikt allowgelistete Umgebung
 * - getrennte stdout/stderr-Erfassung mit Größenlimit
 * - Timeout beendet den Prozessbaum
 */
export async function runAllowedTool(spec: ToolSpec, args: string[]): Promise<ToolRunResult> {
  validateSpec(spec)
  const argv = validateArgs(spec, args)
  const timeoutMs = spec.timeoutMs ?? DEFAULT_TIMEOUT_MS
  const maxOutputBytes = spec.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES
  const env = buildSpawnEnv()

  return await new Promise<ToolRunResult>((resolve, reject) => {
    const startedAt = Date.now()
    let settled = false
    let timedOut = false
    let truncated = false
    const outChunks: Buffer[] = []
    const errChunks: Buffer[] = []
    let outBytes = 0
    let errBytes = 0
    let timeoutTimer: NodeJS.Timeout | null = null

    let child: ChildProcess
    try {
      child = spawn(spec.executable, argv, {
        shell: false,
        windowsHide: true,
        env,
        cwd: spec.cwd,
        detached: process.platform !== 'win32',
        stdio: ['ignore', 'pipe', 'pipe']
      })
    } catch {
      reject(new CoreError('TOOL_EXEC_FAILED', 'Tool konnte nicht gestartet werden.'))
      return
    }

    const appendLimited = (
      chunks: Buffer[],
      currentBytes: number,
      chunk: Buffer
    ): number => {
      const remaining = maxOutputBytes - currentBytes
      if (remaining <= 0) {
        if (chunk.length > 0) truncated = true
        return currentBytes
      }
      if (chunk.length > remaining) {
        chunks.push(chunk.subarray(0, remaining))
        truncated = true
        return maxOutputBytes
      }
      chunks.push(chunk)
      return currentBytes + chunk.length
    }

    child.stdout?.on('data', (data: Buffer | string) => {
      const chunk = typeof data === 'string' ? Buffer.from(data, 'utf8') : data
      outBytes = appendLimited(outChunks, outBytes, chunk)
    })
    child.stderr?.on('data', (data: Buffer | string) => {
      const chunk = typeof data === 'string' ? Buffer.from(data, 'utf8') : data
      errBytes = appendLimited(errChunks, errBytes, chunk)
    })

    const cleanup = (): void => {
      if (timeoutTimer) {
        clearTimeout(timeoutTimer)
        timeoutTimer = null
      }
    }

    const finish = (exitCode: number | null, signal: string | null): void => {
      if (settled) return
      settled = true
      cleanup()
      resolve({
        exitCode,
        signal,
        stdout: Buffer.concat(outChunks).toString('utf8'),
        stderr: Buffer.concat(errChunks).toString('utf8'),
        timedOut,
        truncated,
        durationMs: Date.now() - startedAt
      })
    }

    child.once('error', () => {
      if (settled) return
      settled = true
      cleanup()
      reject(new CoreError('TOOL_EXEC_FAILED', 'Tool konnte nicht gestartet werden.'))
    })

    child.once('close', (code, signal) => {
      finish(code, signal)
    })

    timeoutTimer = setTimeout(() => {
      if (settled) return
      timedOut = true
      killProcessTree(child)
    }, timeoutMs)
  })
}

/** Allowlist-Registry: nur registrierte Tools sind über die Registry ausführbar. */
export class ToolRegistry {
  private readonly specs = new Map<string, ToolSpec>()

  constructor(initial: ToolSpec[] = []) {
    for (const spec of initial) this.register(spec)
  }

  register(spec: ToolSpec): ToolSpec {
    validateSpec(spec)
    if (this.specs.has(spec.id)) {
      throw new CoreError('INVALID_TOOL_SPEC', 'Tool-ID ist bereits registriert.')
    }
    const copy: ToolSpec = { ...spec }
    this.specs.set(copy.id, copy)
    return { ...copy }
  }

  get(id: string): ToolSpec | undefined {
    const spec = this.specs.get(id)
    return spec ? { ...spec } : undefined
  }

  list(): ToolSpec[] {
    return [...this.specs.values()].map((spec) => ({ ...spec }))
  }

  async run(id: string, args: string[]): Promise<ToolRunResult> {
    const spec = this.specs.get(id)
    if (!spec) {
      throw new CoreError('TOOL_NOT_ALLOWED', 'Tool ist nicht allowlisted.')
    }
    return await runAllowedTool(spec, args)
  }
}
