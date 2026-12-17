import { fileURLToPath } from 'node:url'
import os from 'node:os'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { CoreError } from '../../src/core/errors'
import {
  ToolRegistry,
  buildAllowedToolEnv,
  runAllowedTool,
  type ToolSpec
} from '../../src/core/tool-runner'
import { captureCoreError } from './helpers'

const fixturePath = fileURLToPath(new URL('../fixtures/echo-tool.mjs', import.meta.url))
const nodeExe = process.execPath

function nodeSpec(overrides: Partial<ToolSpec> = {}): ToolSpec {
  return {
    id: 'node-fixture',
    executable: nodeExe,
    timeoutMs: 10_000,
    ...overrides
  }
}

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return (err as NodeJS.ErrnoException).code !== 'ESRCH'
  }
}

async function waitForDead(pid: number, timeoutMs = 3000): Promise<void> {
  const start = Date.now()
  while (Date.now() - start < timeoutMs) {
    if (!isAlive(pid)) return
    await new Promise((resolve) => setTimeout(resolve, 50))
  }
}

describe('Tool-Runner-Fundament', () => {
  it('gibt argv unverändert weiter; Shell-Metazeichen bleiben reine Argumente', async () => {
    const args = [
      fixturePath,
      'echo',
      '&',
      '|',
      '$(echo shell-injection)',
      ';',
      '`whoami`',
      'a > b',
      'x && y',
      'einfach'
    ]
    const result = await runAllowedTool(nodeSpec(), args)
    expect(result.exitCode).toBe(0)
    expect(result.timedOut).toBe(false)
    expect(result.truncated).toBe(false)
    expect(result.stderr).toBe('')
    const parsed = JSON.parse(result.stdout)
    expect(parsed.argv).toEqual(args.slice(2))
  })

  it('allowlistet die Umgebung strikt und leakt keine Tokens aus process.env', async () => {
    const tokenKey = 'SECOPS_TEST_SECRET_TOKEN'
    const previous = process.env[tokenKey]
    process.env[tokenKey] = 'super-geheim-token-123'
    try {
      const result = await runAllowedTool(nodeSpec(), [fixturePath, 'env'])
      expect(result.exitCode).toBe(0)
      const parsed = JSON.parse(result.stdout)
      expect(parsed.env[tokenKey]).toBeUndefined()
      expect(JSON.stringify(parsed)).not.toContain('super-geheim-token-123')
      // Die vier erlaubten Variablen sind gesetzt
      expect(parsed.env.SystemRoot).toBe(process.env.SystemRoot)
      expect(parsed.env.TEMP).toBe(process.env.TEMP)
      // Kein Eltern-PATH/Profil-Leak (Windows ergänzt fehlende Standardvariablen;
      // diese werden explizit geleert).
      expect(parsed.env.PATH === undefined || parsed.env.PATH === '').toBe(true)
      expect(parsed.env.Path === undefined || parsed.env.Path === '').toBe(true)
      expect(parsed.env.USERPROFILE === undefined || parsed.env.USERPROFILE === '').toBe(true)
      const profile = process.env.USERPROFILE || os.homedir()
      if (profile && profile.length > 2) {
        expect(JSON.stringify(parsed).toLowerCase()).not.toContain(profile.toLowerCase())
      }
    } finally {
      if (previous === undefined) delete process.env[tokenKey]
      else process.env[tokenKey] = previous
    }

    const env = buildAllowedToolEnv({
      SystemRoot: 'C:\\Windows',
      windir: 'C:\\Windows',
      TEMP: 'C:\\Temp',
      TMP: 'C:\\Temp2',
      PATH: 'C:\\boese',
      SECOPS_TOKEN: 'leak'
    })
    expect(Object.keys(env).sort()).toEqual(['SystemRoot', 'TEMP', 'TMP', 'WINDIR'].sort())
    expect(env.WINDIR).toBe('C:\\Windows')
    expect(env.PATH).toBeUndefined()
    expect(env.SECOPS_TOKEN).toBeUndefined()
  })

  it('trennt stdout/stderr und liefert Exit-Codes', async () => {
    const result = await runAllowedTool(nodeSpec(), [fixturePath, 'exit-code', '3'])
    expect(result.exitCode).toBe(3)
    expect(result.signal).toBeNull()
    expect(result.stdout).toBe('stdout-data')
    expect(result.stderr).toBe('stderr-data')
    expect(result.timedOut).toBe(false)
    expect(result.truncated).toBe(false)
    expect(result.durationMs).toBeGreaterThanOrEqual(0)

    const ok = await runAllowedTool(nodeSpec(), [fixturePath, 'exit', '0', 'a', 'b'])
    expect(ok.exitCode).toBe(0)
    expect(ok.stdout).toBe('OUT:0,a,b')
    expect(ok.stderr).toBe('ERR:0,a,b')
  })

  it('begrenzt die Ausgabegröße und setzt truncated', async () => {
    const result = await runAllowedTool(
      nodeSpec({ maxOutputBytes: 1000 }),
      [fixturePath, 'flood', '5000']
    )
    expect(result.exitCode).toBe(0)
    expect(result.truncated).toBe(true)
    expect(result.stdout).toBe('a'.repeat(1000))
    expect(result.stderr).toBe('b'.repeat(1000))

    const small = await runAllowedTool(
      nodeSpec({ maxOutputBytes: 1000 }),
      [fixturePath, 'flood', '10']
    )
    expect(small.truncated).toBe(false)
    expect(small.stdout).toBe('a'.repeat(10))
    expect(small.stderr).toBe('b'.repeat(10))
  })

  it('beendet bei Timeout den Prozessbaum und setzt timedOut', async () => {
    const result = await runAllowedTool(
      nodeSpec({ timeoutMs: 400 }),
      [fixturePath, 'hang']
    )
    expect(result.timedOut).toBe(true)
    expect(result.durationMs).toBeGreaterThanOrEqual(300)
    expect(result.durationMs).toBeLessThan(10_000)
    const info = JSON.parse(result.stdout.trim())
    expect(typeof info.pid).toBe('number')
    expect(typeof info.childPid).toBe('number')
    await waitForDead(info.pid)
    await waitForDead(info.childPid)
    expect(isAlive(info.pid)).toBe(false)
    expect(isAlive(info.childPid)).toBe(false)
  })

  it('validiert Argumente, Executable und cwd', async () => {
    const spec = nodeSpec({ maxArgs: 2, maxArgLength: 10 })
    const tooMany = await captureCoreError(() =>
      runAllowedTool(spec, [fixturePath, 'echo', 'x'])
    )
    expect(tooMany.code).toBe('INVALID_TOOL_ARGS')

    const nul = await captureCoreError(() => runAllowedTool(nodeSpec(), [fixturePath, 'a\0b']))
    expect(nul.code).toBe('INVALID_TOOL_ARGS')

    const nonString = await captureCoreError(() =>
      runAllowedTool(nodeSpec(), [fixturePath, 123 as any])
    )
    expect(nonString.code).toBe('INVALID_TOOL_ARGS')

    const tooLong = await captureCoreError(() =>
      runAllowedTool(spec, [fixturePath, 'echo', '12345678901'])
    )
    expect(tooLong.code).toBe('INVALID_TOOL_ARGS')

    const relative = await captureCoreError(() =>
      runAllowedTool(nodeSpec({ executable: 'node' }), [])
    )
    expect(relative.code).toBe('INVALID_TOOL_SPEC')

    const missing = await captureCoreError(() =>
      runAllowedTool(
        nodeSpec({ executable: path.join(path.dirname(fixturePath), 'gibt-es-nicht.exe') }),
        []
      )
    )
    expect(missing.code).toBe('TOOL_NOT_FOUND')

    const badCwd = await captureCoreError(() =>
      runAllowedTool(
        nodeSpec({ cwd: path.join(path.dirname(fixturePath), 'kein-verzeichnis') }),
        []
      )
    )
    expect(badCwd.code).toBe('INVALID_TOOL_SPEC')

    const nonAbsoluteCwd = await captureCoreError(() =>
      runAllowedTool(nodeSpec({ cwd: 'relativ' }), [])
    )
    expect(nonAbsoluteCwd.code).toBe('INVALID_TOOL_SPEC')

    const invalidTimeout = await captureCoreError(() =>
      runAllowedTool(nodeSpec({ timeoutMs: 0 }), [])
    )
    expect(invalidTimeout.code).toBe('INVALID_TOOL_SPEC')
  })

  it('führt nur registrierte Tools über die Allowlist-Registry aus', async () => {
    const registry = new ToolRegistry()
    const spec = nodeSpec({ id: 'fixture' })
    const registered = registry.register(spec)
    expect(registered.id).toBe('fixture')
    expect(registry.get('fixture')).toEqual(spec)
    expect(registry.list()).toEqual([spec])
    const dup = await captureCoreError(async () => registry.register(spec))
    expect(dup).toBeInstanceOf(CoreError)
    expect(dup.code).toBe('INVALID_TOOL_SPEC')

    const result = await registry.run('fixture', [fixturePath, 'exit', '0'])
    expect(result.exitCode).toBe(0)
    expect(result.stdout).toBe('OUT:0')

    const denied = await captureCoreError(() => registry.run('nicht-registriert', []))
    expect(denied.code).toBe('TOOL_NOT_ALLOWED')

    const invalid = await captureCoreError(async () =>
      new ToolRegistry().register({
        id: 'x',
        executable: path.join(path.dirname(fixturePath), 'fehlt.exe')
      })
    )
    expect(invalid.code).toBe('TOOL_NOT_FOUND')
  })
})
