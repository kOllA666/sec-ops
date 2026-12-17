import fs from 'node:fs'
import { promises as fsp } from 'node:fs'
import type { FileHandle } from 'node:fs/promises'
import path from 'node:path'
import { randomBytes } from 'node:crypto'
import { CoreError } from './errors'

function comparablePath(p: string): string {
  return process.platform === 'win32' ? p.toLowerCase() : p
}

function isInsideDir(parent: string, child: string): boolean {
  const rel = path.relative(comparablePath(parent), comparablePath(child))
  return (
    rel === '' ||
    (rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel))
  )
}

function realPathOrResolved(p: string): string {
  try {
    return fs.realpathSync.native(p)
  } catch {
    return path.resolve(p)
  }
}

/**
 * Prüft ein Exportziel:
 * - kein NUL-Byte, nicht leer
 * - liegt NICHT innerhalb von casesDir (Windows: case-insensitiv)
 * - auch über Junctions/Symlinks (realpath) nicht in casesDir
 * - Elternverzeichnis existiert und ist ein Verzeichnis
 */
export function resolveSafeExportPath(destinationPath: string, casesDir: string): string {
  if (typeof destinationPath !== 'string' || destinationPath.length === 0) {
    throw new CoreError('INVALID_EXPORT_PATH', 'Exportpfad ist leer oder ungültig.')
  }
  if (destinationPath.includes('\0')) {
    throw new CoreError('INVALID_EXPORT_PATH', 'Exportpfad enthält ungültige Zeichen.')
  }
  const resolvedDest = path.resolve(destinationPath)
  const resolvedCases = path.resolve(casesDir)
  if (isInsideDir(resolvedCases, resolvedDest)) {
    throw new CoreError(
      'INVALID_EXPORT_PATH',
      'Exportpfad darf nicht innerhalb des Fallordners liegen.'
    )
  }
  const parent = path.dirname(resolvedDest)
  let parentStat: fs.Stats
  try {
    parentStat = fs.statSync(parent)
  } catch {
    throw new CoreError('INVALID_EXPORT_PATH', 'Zielverzeichnis existiert nicht.')
  }
  if (!parentStat.isDirectory()) {
    throw new CoreError('INVALID_EXPORT_PATH', 'Zielverzeichnis existiert nicht.')
  }
  const realCases = realPathOrResolved(resolvedCases)
  const realParent = realPathOrResolved(parent)
  if (isInsideDir(realCases, realParent)) {
    throw new CoreError(
      'INVALID_EXPORT_PATH',
      'Exportpfad darf nicht innerhalb des Fallordners liegen.'
    )
  }
  // Ziel darf kein existierendes Verzeichnis sein und nicht über einen Link in casesDir zeigen.
  try {
    const destStat = fs.statSync(resolvedDest)
    if (destStat.isDirectory()) {
      throw new CoreError('INVALID_EXPORT_PATH', 'Exportpfad verweist auf ein Verzeichnis.')
    }
    if (isInsideDir(realCases, fs.realpathSync.native(resolvedDest))) {
      throw new CoreError(
        'INVALID_EXPORT_PATH',
        'Exportpfad darf nicht innerhalb des Fallordners liegen.'
      )
    }
  } catch (err) {
    if (err instanceof CoreError) throw err
    // ENOENT o.ä. ist in Ordnung: Datei wird neu angelegt.
  }
  return resolvedDest
}

/** Schreibt eine Datei atomar über eine Temp-Datei im Zielverzeichnis + fsync + rename. */
export async function writeFileAtomic(
  destinationPath: string,
  casesDir: string,
  data: Buffer | string
): Promise<string> {
  const resolved = resolveSafeExportPath(destinationPath, casesDir)
  const dir = path.dirname(resolved)
  const base = path.basename(resolved)
  const tempPath = path.join(dir, `.${base}.${randomBytes(6).toString('hex')}.tmp`)
  let handle: FileHandle | null = null
  let tempExists = false
  try {
    handle = await fsp.open(tempPath, 'wx', 0o600)
    tempExists = true
    await handle.writeFile(data)
    await handle.sync()
    await handle.close()
    handle = null
    // Erneute Prüfung unmittelbar vor dem Rename (verkleinert TOCTOU-Fenster).
    resolveSafeExportPath(resolved, casesDir)
    await fsp.rename(tempPath, resolved)
    tempExists = false
    return resolved
  } catch (err) {
    if (handle) {
      try {
        await handle.close()
      } catch {
        /* ignore */
      }
    }
    if (tempExists) {
      try {
        await fsp.unlink(tempPath)
      } catch {
        /* ignore */
      }
    }
    if (err instanceof CoreError) throw err
    throw new CoreError('EXPORT_FAILED', 'Datei konnte nicht geschrieben werden.')
  }
}

export async function removeFileBestEffort(filePath: string): Promise<void> {
  try {
    await fsp.unlink(filePath)
  } catch {
    /* ignore */
  }
}
