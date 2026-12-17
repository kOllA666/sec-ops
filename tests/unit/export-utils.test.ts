import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import fs from 'node:fs'
import { promises as fsp } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { resolveSafeExportPath, writeFileAtomic } from '../../src/core/export-utils'

describe('export-utils', () => {
  let root: string
  let casesDir: string
  let caseDir: string
  let outsideDir: string

  beforeEach(async () => {
    root = await fsp.mkdtemp(path.join(os.tmpdir(), 'secops-export-'))
    casesDir = path.join(root, 'cases')
    caseDir = path.join(casesDir, '11111111-1111-4111-8111-111111111111')
    outsideDir = path.join(root, 'outside')
    await fsp.mkdir(caseDir, { recursive: true })
    await fsp.mkdir(outsideDir, { recursive: true })
  })

  afterEach(async () => {
    await fsp.rm(root, { recursive: true, force: true }).catch(() => undefined)
  })

  it('rejects destinations inside casesDir', () => {
    expect(() => resolveSafeExportPath(path.join(casesDir, 'export.md'), casesDir)).toThrow(
      /Fallordner/
    )
    expect(() => resolveSafeExportPath(path.join(caseDir, 'export.md'), casesDir)).toThrow(
      /Fallordner/
    )
  })

  it.skipIf(process.platform !== 'win32')(
    'rejects destinations inside casesDir even with different casing',
    () => {
      const upper = path.join(casesDir, 'EXPORT.MD').toUpperCase()
      expect(() => resolveSafeExportPath(upper, casesDir)).toThrow(/Fallordner/)
    }
  )

  it('allows destinations outside casesDir', () => {
    const dest = path.join(outsideDir, 'export.md')
    expect(resolveSafeExportPath(dest, casesDir)).toBe(path.resolve(dest))
  })

  it('rejects missing target directories and existing directories', async () => {
    expect(() =>
      resolveSafeExportPath(path.join(outsideDir, 'missing', 'export.md'), casesDir)
    ).toThrow(/Zielverzeichnis/)
    const dirTarget = path.join(outsideDir, 'target-dir')
    await fsp.mkdir(dirTarget)
    expect(() => resolveSafeExportPath(dirTarget, casesDir)).toThrow(/Verzeichnis/)
  })

  it('rejects a junction/symlink parent that resolves into casesDir', () => {
    const link = path.join(outsideDir, 'link-into-cases')
    fs.symlinkSync(casesDir, link, process.platform === 'win32' ? 'junction' : 'dir')
    expect(() => resolveSafeExportPath(path.join(link, 'export.md'), casesDir)).toThrow(
      /Fallordner/
    )
  })

  it('writes atomically outside casesDir and leaves no temp files', async () => {
    const dest = path.join(outsideDir, 'report.md')
    const resolved = await writeFileAtomic(dest, casesDir, 'INHALT')
    expect(resolved).toBe(path.resolve(dest))
    expect(await fsp.readFile(dest, 'utf8')).toBe('INHALT')
    const leftovers = (await fsp.readdir(outsideDir)).filter((name) => name.endsWith('.tmp'))
    expect(leftovers).toEqual([])
  })
})
