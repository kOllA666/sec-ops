import { promises as fsp, type Stats } from 'node:fs'
import type { FileHandle } from 'node:fs/promises'
import path from 'node:path'
import { createHash, randomBytes } from 'node:crypto'
import { aesGcmDecrypt, aesGcmEncrypt, decodeBase64Strict } from './crypto'
import { CoreError } from './errors'
import { resolveSafeExportPath } from './export-utils'

/**
 * Magic laut Spezifikation: "SECOPS_EVIDENCE_V1\n" (tatsächlich 19 Bytes;
 * die Spezifikation nennt irrtümlich 20 Bytes). Header = Magic + 4B noncePrefix.
 */
export const EVIDENCE_MAGIC = Buffer.from('SECOPS_EVIDENCE_V1\n', 'utf8')
export const EVIDENCE_NONCE_PREFIX_BYTES = 4
export const EVIDENCE_HEADER_LENGTH = EVIDENCE_MAGIC.length + EVIDENCE_NONCE_PREFIX_BYTES
const TAG_BYTES = 16
const MAX_CHUNK_LENGTH = 64 * 1024 * 1024

export interface WrappedEvidenceKey {
  iv: string
  ciphertext: string
  tag: string
}

export function wrapEvidenceKey(
  evidenceWrapKey: Buffer,
  caseId: string,
  evidenceId: string,
  contentKey: Buffer
): WrappedEvidenceKey {
  const iv = randomBytes(12)
  const aad = Buffer.from(`secops-evidence-key-v1|${caseId}|${evidenceId}`, 'utf8')
  const { ciphertext, tag } = aesGcmEncrypt(evidenceWrapKey, iv, contentKey, aad)
  return {
    iv: iv.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
    tag: tag.toString('base64')
  }
}

export function unwrapEvidenceKey(
  evidenceWrapKey: Buffer,
  caseId: string,
  evidenceId: string,
  wrapped: WrappedEvidenceKey
): Buffer {
  const iv = decodeBase64Strict(wrapped.iv)
  const ciphertext = decodeBase64Strict(wrapped.ciphertext)
  const tag = decodeBase64Strict(wrapped.tag)
  if (!iv || !ciphertext || !tag || iv.length !== 12 || tag.length !== 16 || ciphertext.length !== 32) {
    throw new CoreError('EVIDENCE_INTEGRITY', 'Evidence-Schlüssel konnte nicht entschlüsselt werden.')
  }
  try {
    const aad = Buffer.from(`secops-evidence-key-v1|${caseId}|${evidenceId}`, 'utf8')
    const key = aesGcmDecrypt(evidenceWrapKey, iv, ciphertext, tag, aad)
    if (key.length !== 32) throw new Error('bad key length')
    return key
  } catch {
    throw new CoreError('EVIDENCE_INTEGRITY', 'Evidence-Schlüssel konnte nicht entschlüsselt werden.')
  }
}

async function writeAll(handle: FileHandle, data: Buffer): Promise<void> {
  let offset = 0
  while (offset < data.length) {
    const { bytesWritten } = await handle.write(data, offset, data.length - offset)
    if (bytesWritten <= 0) throw new Error('write failed')
    offset += bytesWritten
  }
}

async function readExact(handle: FileHandle, length: number, position: number): Promise<Buffer> {
  if (length === 0) return Buffer.alloc(0)
  const buf = Buffer.alloc(length)
  let offset = 0
  while (offset < length) {
    const { bytesRead } = await handle.read(buf, offset, length - offset, position + offset)
    if (bytesRead === 0) throw new Error('unexpected EOF')
    offset += bytesRead
  }
  return buf
}

export interface EncryptEvidenceInput {
  sourcePath: string
  caseDir: string
  caseId: string
  evidenceId: string
  contentKey: Buffer
  chunkSize: number
}

export interface EncryptedEvidenceInfo {
  blobName: string
  originalName: string
  sourceName: string
  size: number
  sha256: string
}

/**
 * Kopiert eine Quelle chunkweise verschlüsselt nach blobs/<evidenceId>.bin.
 * Format: Header (Magic + 4B noncePrefix), danach je Chunk:
 * 4B uint32BE ciphertextLength || ciphertext || 16B GCM-Tag.
 */
export async function encryptEvidenceFile(
  input: EncryptEvidenceInput
): Promise<EncryptedEvidenceInfo> {
  const { sourcePath, caseDir, caseId, evidenceId, contentKey, chunkSize } = input
  if (!Number.isInteger(chunkSize) || chunkSize < 1 || chunkSize > MAX_CHUNK_LENGTH) {
    throw new CoreError('INVALID_INPUT', 'Ungültige Chunk-Größe.')
  }

  let before: Stats
  try {
    before = await fsp.lstat(sourcePath)
  } catch {
    throw new CoreError('EVIDENCE_SOURCE_INVALID', 'Evidence-Quelle ist nicht lesbar.')
  }
  if (before.isSymbolicLink() || !before.isFile()) {
    throw new CoreError(
      'EVIDENCE_SOURCE_INVALID',
      'Evidence-Quelle ist keine reguläre Datei (Symlinks sind nicht erlaubt).'
    )
  }

  let sourceHandle: FileHandle | null = null
  let tmpHandle: FileHandle | null = null
  let tmpPath: string | null = null
  let renamed = false

  try {
    try {
      sourceHandle = await fsp.open(sourcePath, 'r')
    } catch {
      throw new CoreError('EVIDENCE_SOURCE_INVALID', 'Evidence-Quelle ist nicht lesbar.')
    }

    const tmpDir = path.join(caseDir, 'tmp')
    const blobsDir = path.join(caseDir, 'blobs')
    await fsp.mkdir(tmpDir, { recursive: true })
    await fsp.mkdir(blobsDir, { recursive: true })
    tmpPath = path.join(tmpDir, `ev-${evidenceId}-${randomBytes(6).toString('hex')}.tmp`)
    try {
      tmpHandle = await fsp.open(tmpPath, 'wx', 0o600)
    } catch {
      throw new CoreError('EVIDENCE_IMPORT_FAILED', 'Evidence konnte nicht gespeichert werden.')
    }
    const tmp = tmpHandle

    const noncePrefix = randomBytes(EVIDENCE_NONCE_PREFIX_BYTES)
    await writeAll(tmp, Buffer.concat([EVIDENCE_MAGIC, noncePrefix]))

    const hash = createHash('sha256')
    let totalSize = 0
    let chunkIndex = 0

    const writeChunk = async (plain: Buffer, isFinal: boolean): Promise<void> => {
      const nonce = Buffer.alloc(12)
      noncePrefix.copy(nonce, 0, 0, EVIDENCE_NONCE_PREFIX_BYTES)
      nonce.writeBigUInt64BE(BigInt(chunkIndex), EVIDENCE_NONCE_PREFIX_BYTES)
      const aad = Buffer.from(
        `secops-evidence-v1|${caseId}|${evidenceId}|${chunkIndex}|${isFinal ? '1' : '0'}`,
        'utf8'
      )
      const { ciphertext, tag } = aesGcmEncrypt(contentKey, nonce, plain, aad)
      const lenBuf = Buffer.alloc(4)
      lenBuf.writeUInt32BE(plain.length, 0)
      try {
        await writeAll(tmp, lenBuf)
        await writeAll(tmp, ciphertext)
        await writeAll(tmp, tag)
      } catch {
        throw new CoreError('EVIDENCE_IMPORT_FAILED', 'Evidence konnte nicht gespeichert werden.')
      }
      chunkIndex++
    }

    const buf = Buffer.alloc(chunkSize)
    let pending: Buffer | null = null
    let offset = 0
    while (true) {
      let bytesRead: number
      try {
        const res = await sourceHandle.read(buf, 0, chunkSize, offset)
        bytesRead = res.bytesRead
      } catch {
        throw new CoreError('EVIDENCE_SOURCE_INVALID', 'Evidence-Quelle ist nicht lesbar.')
      }
      if (bytesRead === 0) break
      offset += bytesRead
      const chunk = Buffer.from(buf.subarray(0, bytesRead))
      hash.update(chunk)
      totalSize += bytesRead
      if (pending !== null) {
        await writeChunk(pending, false)
      }
      pending = chunk
    }
    if (pending === null) {
      // Leere Datei: ein finaler Chunk mit 0 Bytes.
      await writeChunk(Buffer.alloc(0), true)
    } else {
      await writeChunk(pending, true)
    }

    try {
      await sourceHandle.close()
    } catch {
      /* ignore */
    }
    sourceHandle = null

    let after: Stats
    try {
      after = await fsp.lstat(sourcePath)
    } catch {
      throw new CoreError(
        'EVIDENCE_SOURCE_INVALID',
        'Evidence-Quelle hat sich während des Imports geändert.'
      )
    }
    if (
      after.isSymbolicLink() ||
      !after.isFile() ||
      after.size !== before.size ||
      after.mtimeMs !== before.mtimeMs ||
      totalSize !== before.size ||
      totalSize !== after.size
    ) {
      throw new CoreError(
        'EVIDENCE_SOURCE_INVALID',
        'Evidence-Quelle hat sich während des Imports geändert.'
      )
    }

    try {
      await tmp.sync()
      await tmp.close()
    } catch {
      throw new CoreError('EVIDENCE_IMPORT_FAILED', 'Evidence konnte nicht gespeichert werden.')
    }
    tmpHandle = null

    const blobName = `${evidenceId}.bin`
    const finalPath = path.join(blobsDir, blobName)
    try {
      await fsp.rename(tmpPath, finalPath)
    } catch {
      throw new CoreError('EVIDENCE_IMPORT_FAILED', 'Evidence konnte nicht gespeichert werden.')
    }
    renamed = true
    tmpPath = null

    const baseName = path.basename(sourcePath)
    return {
      blobName,
      originalName: baseName,
      sourceName: baseName,
      size: totalSize,
      sha256: hash.digest('hex')
    }
  } finally {
    if (sourceHandle) {
      try {
        await sourceHandle.close()
      } catch {
        /* ignore */
      }
    }
    if (tmpHandle) {
      try {
        await tmpHandle.close()
      } catch {
        /* ignore */
      }
    }
    if (!renamed && tmpPath) {
      try {
        await fsp.unlink(tmpPath)
      } catch {
        /* ignore */
      }
    }
  }
}

export interface EvidenceBlobCheck {
  ok: boolean
  actualSha256?: string
  actualSize?: number
  sizeMatches?: boolean
  error?: string
}

export interface DecryptEvidenceInput {
  blobPath: string
  contentKey: Buffer
  caseId: string
  evidenceId: string
  expectedSha256: string
  expectedSize: number
  writeHandle?: FileHandle
}

/**
 * Entschlüsselt und prüft einen Evidence-Blob. Erkennt Header-Manipulation,
 * Byte-/Tag-Manipulation, Truncate, Append, Chunk-Umordnung und Blob-Tausch.
 */
export async function decryptEvidenceBlob(input: DecryptEvidenceInput): Promise<EvidenceBlobCheck> {
  const { blobPath, contentKey, caseId, evidenceId, expectedSha256, expectedSize, writeHandle } =
    input
  let handle: FileHandle
  try {
    handle = await fsp.open(blobPath, 'r')
  } catch {
    return { ok: false, error: 'Evidence-Datei ist nicht lesbar.' }
  }
  try {
    const stat = await handle.stat()
    const fileSize = stat.size
    if (fileSize < EVIDENCE_HEADER_LENGTH) {
      return { ok: false, error: 'Evidence-Datei ist beschädigt (Header unvollständig).' }
    }
    const header = await readExact(handle, EVIDENCE_HEADER_LENGTH, 0)
    const magic = header.subarray(0, EVIDENCE_MAGIC.length)
    if (!magic.equals(EVIDENCE_MAGIC)) {
      return { ok: false, error: 'Evidence-Datei ist beschädigt (ungültiger Header).' }
    }
    const noncePrefix = header.subarray(EVIDENCE_MAGIC.length, EVIDENCE_HEADER_LENGTH)
    if (fileSize === EVIDENCE_HEADER_LENGTH) {
      return { ok: false, error: 'Evidence-Datei ist beschädigt (keine Chunks vorhanden).' }
    }

    const hash = createHash('sha256')
    let totalSize = 0
    let chunkIndex = 0
    let offset = EVIDENCE_HEADER_LENGTH

    while (offset < fileSize) {
      if (fileSize - offset < 4 + TAG_BYTES) {
        return {
          ok: false,
          error: `Evidence-Datei ist beschädigt (Chunk ${chunkIndex} abgeschnitten).`
        }
      }
      const lenBuf = await readExact(handle, 4, offset)
      offset += 4
      const ctLen = lenBuf.readUInt32BE(0)
      if (ctLen > MAX_CHUNK_LENGTH) {
        return {
          ok: false,
          error: `Evidence-Datei ist beschädigt (ungültige Chunk-Länge in Chunk ${chunkIndex}).`
        }
      }
      if (fileSize - offset < ctLen + TAG_BYTES) {
        return {
          ok: false,
          error: `Evidence-Datei ist beschädigt (Chunk ${chunkIndex} abgeschnitten).`
        }
      }
      const ciphertext = await readExact(handle, ctLen, offset)
      offset += ctLen
      const tag = await readExact(handle, TAG_BYTES, offset)
      offset += TAG_BYTES
      const isFinal = offset === fileSize

      const nonce = Buffer.alloc(12)
      noncePrefix.copy(nonce, 0, 0, EVIDENCE_NONCE_PREFIX_BYTES)
      nonce.writeBigUInt64BE(BigInt(chunkIndex), EVIDENCE_NONCE_PREFIX_BYTES)
      const aad = Buffer.from(
        `secops-evidence-v1|${caseId}|${evidenceId}|${chunkIndex}|${isFinal ? '1' : '0'}`,
        'utf8'
      )
      let plain: Buffer
      try {
        plain = aesGcmDecrypt(contentKey, nonce, ciphertext, tag, aad)
      } catch {
        return {
          ok: false,
          error: `Evidence-Datei ist beschädigt (Authentifizierung von Chunk ${chunkIndex} fehlgeschlagen).`
        }
      }
      hash.update(plain)
      totalSize += plain.length
      if (writeHandle) {
        try {
          await writeAll(writeHandle, plain)
        } catch {
          throw new CoreError('EXPORT_FAILED', 'Export konnte nicht geschrieben werden.')
        }
      }
      chunkIndex++
    }

    const actualSha256 = hash.digest('hex')
    const sizeMatches = totalSize === expectedSize
    if (!sizeMatches) {
      return {
        ok: false,
        actualSha256,
        actualSize: totalSize,
        sizeMatches: false,
        error: `Größe weicht ab (erwartet ${expectedSize}, tatsächlich ${totalSize}).`
      }
    }
    if (actualSha256 !== expectedSha256) {
      return {
        ok: false,
        actualSha256,
        actualSize: totalSize,
        sizeMatches: true,
        error: 'SHA-256 stimmt nicht überein.'
      }
    }
    return {
      ok: true,
      actualSha256,
      actualSize: totalSize,
      sizeMatches: true
    }
  } catch (err) {
    if (err instanceof CoreError) throw err
    return { ok: false, error: 'Evidence-Datei ist beschädigt.' }
  } finally {
    try {
      await handle.close()
    } catch {
      /* ignore */
    }
  }
}

/** Prüft einen Evidence-Blob ohne zu schreiben. */
export async function verifyEvidenceBlob(
  input: Omit<DecryptEvidenceInput, 'writeHandle'>
): Promise<EvidenceBlobCheck> {
  return decryptEvidenceBlob(input)
}

export interface ExportEvidenceBlobInput {
  blobPath: string
  contentKey: Buffer
  caseId: string
  evidenceId: string
  expectedSha256: string
  expectedSize: number
  /** Bereits validierter, absoluter Zielpfad außerhalb von casesDir. */
  destinationPath: string
  /** Optional: erneute Pfadprüfung unmittelbar vor dem Rename (Defense-in-Depth). */
  casesDir?: string
}

/**
 * Entschlüsselt in eine Temp-Datei neben dem Ziel, prüft Größe+SHA-256 und
 * benennt erst bei Erfolg atomar um. Bei jedem Fehler bleibt das Ziel unberührt.
 */
export async function exportEvidenceBlob(
  input: ExportEvidenceBlobInput
): Promise<{ path: string; sha256: string }> {
  const dir = path.dirname(input.destinationPath)
  const base = path.basename(input.destinationPath)
  const tempPath = path.join(dir, `.${base}.${randomBytes(6).toString('hex')}.tmp`)
  let out: FileHandle | null = null
  let tempExists = false
  try {
    out = await fsp.open(tempPath, 'wx', 0o600)
    tempExists = true
    const check = await decryptEvidenceBlob({
      blobPath: input.blobPath,
      contentKey: input.contentKey,
      caseId: input.caseId,
      evidenceId: input.evidenceId,
      expectedSha256: input.expectedSha256,
      expectedSize: input.expectedSize,
      writeHandle: out
    })
    if (!check.ok) {
      throw new CoreError(
        'EVIDENCE_INTEGRITY',
        `Evidence-Integrität verletzt: ${check.error ?? 'Prüfung fehlgeschlagen.'}`
      )
    }
    await out.sync()
    await out.close()
    out = null
    if (input.casesDir !== undefined) {
      resolveSafeExportPath(input.destinationPath, input.casesDir)
    }
    await fsp.rename(tempPath, input.destinationPath)
    tempExists = false
    return { path: input.destinationPath, sha256: input.expectedSha256 }
  } catch (err) {
    if (out) {
      try {
        await out.close()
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
    throw new CoreError('EXPORT_FAILED', 'Evidence konnte nicht exportiert werden.')
  }
}

/**
 * Bereitet Originaldateinamen für spätere UI/Exporte auf:
 * - ungültige Windows-Zeichen und Steuerzeichen ersetzen
 * - abschließende Punkte/Leerzeichen entfernen
 * - reservierte Gerätenamen (CON, PRN, AUX, NUL, COM1-9, LPT1-9) entschärfen
 */
export function sanitizeFileName(name: string): string {
  let base = String(name ?? '')
    .replace(/[<>:"/\\|?*\u0000-\u001f]/g, '_')
    .replace(/[ .]+$/g, '')
  if (base.length === 0) return 'datei'
  const stem = base.split('.')[0].toUpperCase()
  if (/^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/.test(stem)) {
    base = `_${base}`
  }
  if (base.length > 200) {
    base = base.slice(0, 200).replace(/[ .]+$/g, '')
  }
  if (base.length === 0) return 'datei'
  return base
}
