import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'
import { argon2id } from '@noble/hashes/argon2.js'
import { hkdf } from '@noble/hashes/hkdf.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { CoreError } from './errors'

export interface SecretProtector {
  isAvailable(): boolean
  protect(plain: string): Buffer
  unprotect(cipher: Buffer): string
}

export interface KdfParams {
  algorithm: 'argon2id'
  /** Base64-kodiertes Salt (16..64 Bytes). */
  salt: string
  t: number
  mKiB: number
  p: number
}

export interface WrappedKey {
  iv: string
  ciphertext: string
  tag: string
}

export type EnvelopeSlot = 'passphrase' | 'recovery'

export const ENVELOPE_FORMAT_VERSION = 1
export const DEFAULT_KDF_COSTS = { t: 3, mKiB: 65536, p: 1 } as const
export const KDF_SALT_BYTES = 16
export const DEK_BYTES = 32
export const RECOVERY_BYTES = 32

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

export function invalidCaseMetaError(): CoreError {
  return new CoreError('INVALID_CASE_META', 'Fall-Metadaten sind ungültig oder beschädigt.')
}

export function invalidKdfError(): CoreError {
  return new CoreError('INVALID_CASE_META', 'Ungültige KDF-Parameter.')
}

/** Striktes Base64: Standard-Alphabet, korrektes Padding, kanonische Kodierung. */
export function decodeBase64Strict(value: unknown): Buffer | null {
  if (typeof value !== 'string') return null
  if (value.length === 0) return Buffer.alloc(0)
  if (value.length % 4 !== 0) return null
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    return null
  }
  const buf = Buffer.from(value, 'base64')
  if (buf.toString('base64') !== value) return null
  return buf
}

export function encodeBase64(buf: Buffer): string {
  return buf.toString('base64')
}

export function validateKdfValues(raw: unknown): {
  algorithm: 'argon2id'
  t: number
  mKiB: number
  p: number
} {
  if (!raw || typeof raw !== 'object') throw invalidKdfError()
  const r = raw as Record<string, unknown>
  if (r.algorithm !== 'argon2id') throw invalidKdfError()
  const { t, mKiB, p } = r
  if (typeof p !== 'number' || !Number.isInteger(p) || p < 1 || p > 8) {
    throw invalidKdfError()
  }
  if (typeof t !== 'number' || !Number.isInteger(t) || t < 1 || t > 20) {
    throw invalidKdfError()
  }
  if (
    typeof mKiB !== 'number' ||
    !Number.isInteger(mKiB) ||
    mKiB < 8 * p ||
    mKiB > 262144
  ) {
    throw invalidKdfError()
  }
  return { algorithm: 'argon2id', t, mKiB, p }
}

export function validateKdfParams(raw: unknown): KdfParams {
  const values = validateKdfValues(raw)
  if (!raw || typeof raw !== 'object') throw invalidKdfError()
  const saltRaw = (raw as Record<string, unknown>).salt
  const salt = decodeBase64Strict(saltRaw)
  if (!salt || salt.length < 16 || salt.length > 64) throw invalidKdfError()
  return { ...values, salt: saltRaw as string }
}

/**
 * Erzeugt die KDF-Parameter für einen neuen Fall. Ein Test-Override liefert nur
 * die Kostenparameter (t/mKiB/p); das Salt wird immer frisch zufällig erzeugt
 * und ein ggf. im Override enthaltenes Salt bewusst ignoriert.
 */
export function createKdfParams(override?: KdfParams): KdfParams {
  let costs: { t: number; mKiB: number; p: number } = { ...DEFAULT_KDF_COSTS }
  if (override !== undefined) {
    const values = validateKdfValues(override)
    costs = { t: values.t, mKiB: values.mKiB, p: values.p }
  }
  return {
    algorithm: 'argon2id',
    salt: encodeBase64(randomBytes(KDF_SALT_BYTES)),
    ...costs
  }
}

export function deriveKekArgon2(passphrase: string, kdf: KdfParams): Buffer {
  const salt = decodeBase64Strict(kdf.salt)
  if (!salt) throw invalidKdfError()
  try {
    const out = argon2id(Buffer.from(passphrase, 'utf8'), salt, {
      t: kdf.t,
      m: kdf.mKiB,
      p: kdf.p,
      dkLen: DEK_BYTES
    })
    return Buffer.from(out)
  } catch {
    throw new CoreError('UNLOCK_FAILED', 'Passphrase falsch oder Schlüsselmaterial beschädigt.')
  }
}

export function aesGcmEncrypt(
  key: Buffer,
  nonce: Buffer,
  plaintext: Buffer,
  aad: Buffer
): { ciphertext: Buffer; tag: Buffer } {
  const cipher = createCipheriv('aes-256-gcm', key, nonce)
  cipher.setAAD(aad)
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])
  const tag = cipher.getAuthTag()
  return { ciphertext, tag }
}

export function aesGcmDecrypt(
  key: Buffer,
  nonce: Buffer,
  ciphertext: Buffer,
  tag: Buffer,
  aad: Buffer
): Buffer {
  const decipher = createDecipheriv('aes-256-gcm', key, nonce)
  decipher.setAAD(aad)
  decipher.setAuthTag(tag)
  return Buffer.concat([decipher.update(ciphertext), decipher.final()])
}

export function envelopeAad(formatVersion: number, caseId: string, slot: EnvelopeSlot): Buffer {
  return Buffer.from(`secops-envelope-v1|${formatVersion}|${caseId}|${slot}`, 'utf8')
}

export function wrapDek(kek: Buffer, dek: Buffer, aad: Buffer): WrappedKey {
  const iv = randomBytes(12)
  const { ciphertext, tag } = aesGcmEncrypt(kek, iv, dek, aad)
  return {
    iv: encodeBase64(iv),
    ciphertext: encodeBase64(ciphertext),
    tag: encodeBase64(tag)
  }
}

export function validateWrappedKey(raw: unknown, expectedCiphertextBytes: number): WrappedKey {
  if (!raw || typeof raw !== 'object') throw invalidCaseMetaError()
  const r = raw as Record<string, unknown>
  const iv = decodeBase64Strict(r.iv)
  const ciphertext = decodeBase64Strict(r.ciphertext)
  const tag = decodeBase64Strict(r.tag)
  if (!iv || !ciphertext || !tag) throw invalidCaseMetaError()
  if (iv.length !== 12 || tag.length !== 16 || ciphertext.length !== expectedCiphertextBytes) {
    throw invalidCaseMetaError()
  }
  return {
    iv: r.iv as string,
    ciphertext: r.ciphertext as string,
    tag: r.tag as string
  }
}

export function unwrapDek(
  kek: Buffer,
  wrapped: WrappedKey,
  aad: Buffer,
  failureMessage: string
): Buffer {
  const iv = decodeBase64Strict(wrapped.iv)
  const ciphertext = decodeBase64Strict(wrapped.ciphertext)
  const tag = decodeBase64Strict(wrapped.tag)
  if (!iv || !ciphertext || !tag || iv.length !== 12 || tag.length !== 16 || ciphertext.length !== DEK_BYTES) {
    throw new CoreError('UNLOCK_FAILED', failureMessage)
  }
  try {
    const dek = aesGcmDecrypt(kek, iv, ciphertext, tag, aad)
    if (dek.length !== DEK_BYTES) throw new Error('unexpected key length')
    return dek
  } catch {
    throw new CoreError('UNLOCK_FAILED', failureMessage)
  }
}

export function hkdfSha256(ikm: Buffer, salt: Buffer, info: string, length = 32): Buffer {
  return Buffer.from(hkdf(sha256, ikm, salt, Buffer.from(info, 'utf8'), length))
}

export function deriveRecoveryKek(recoveryBytes: Buffer, salt: Buffer): Buffer {
  return hkdfSha256(recoveryBytes, salt, 'secops-recovery-v1', 32)
}

export interface Subkeys {
  dbKey: Buffer
  auditKey: Buffer
  evidenceWrapKey: Buffer
}

export function deriveSubkeys(dek: Buffer, caseId: string): Subkeys {
  const salt = Buffer.from(caseId, 'utf8')
  return {
    dbKey: hkdfSha256(dek, salt, 'secops-db-v1', 32),
    auditKey: hkdfSha256(dek, salt, 'secops-audit-v1', 32),
    evidenceWrapKey: hkdfSha256(dek, salt, 'secops-evidence-wrap-v1', 32)
  }
}

function base32Encode(bytes: Buffer): string {
  let bits = 0
  let value = 0
  let out = ''
  for (const byte of bytes) {
    value = ((value << 8) | byte) & 0xffff
    bits += 8
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
    value &= (1 << bits) - 1
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31]
  }
  return out
}

function base32Decode(text: string): Buffer {
  let bits = 0
  let value = 0
  const out: number[] = []
  for (const ch of text) {
    const idx = BASE32_ALPHABET.indexOf(ch)
    if (idx < 0) throw new Error('invalid base32 character')
    value = ((value << 5) | idx) & 0xffff
    bits += 5
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff)
      bits -= 8
    }
    value &= (1 << bits) - 1
  }
  if (bits > 0 && value !== 0) {
    throw new Error('non-canonical base32 padding')
  }
  return Buffer.from(out)
}

export function encodeRecoveryKey(bytes: Buffer): string {
  if (bytes.length !== RECOVERY_BYTES) {
    throw new Error('Recovery-Key benötigt 32 Bytes')
  }
  const raw = base32Encode(bytes)
  const groups: string[] = []
  for (let i = 0; i < raw.length; i += 4) {
    groups.push(raw.slice(i, i + 4))
  }
  return groups.join('-')
}

export function generateRecoveryKey(): { bytes: Buffer; display: string } {
  const bytes = randomBytes(RECOVERY_BYTES)
  return { bytes, display: encodeRecoveryKey(bytes) }
}

/**
 * Normalisiert die Recovery-Key-Eingabe (Leerzeichen/Bindestriche entfernen,
 * Großschreibung) und validiert Länge/Zeichen. Ungültige Eingaben werfen
 * INVALID_RECOVERY_KEY; ein formal gültiger, aber falscher Key schlägt erst
 * beim Entschlüsseln mit UNLOCK_FAILED fehl.
 */
export function normalizeRecoveryKey(input: string): Buffer {
  if (typeof input !== 'string') {
    throw new CoreError('INVALID_RECOVERY_KEY', 'Recovery-Key ist ungültig (Format oder Länge).')
  }
  const cleaned = input.replace(/[\s-]/g, '').toUpperCase()
  if (!/^[A-Z2-7]{52}$/.test(cleaned)) {
    throw new CoreError('INVALID_RECOVERY_KEY', 'Recovery-Key ist ungültig (Format oder Länge).')
  }
  let bytes: Buffer
  try {
    bytes = base32Decode(cleaned)
  } catch {
    throw new CoreError('INVALID_RECOVERY_KEY', 'Recovery-Key ist ungültig (Format oder Länge).')
  }
  if (bytes.length !== RECOVERY_BYTES || base32Encode(bytes) !== cleaned) {
    throw new CoreError('INVALID_RECOVERY_KEY', 'Recovery-Key ist ungültig (Format oder Länge).')
  }
  return bytes
}
