import { createHash, createHmac } from 'node:crypto'

/**
 * Kanonisches JSON:
 * - Objekte: Schlüssel auf jeder Ebene sortiert (UTF-16-Code-Einheiten, wie Array.sort)
 * - Arrays: Reihenfolge bleibt erhalten
 * - Strings via JSON.stringify
 * - Zahlen nur endlich (NaN/Infinity werden abgelehnt)
 * - Booleans/null direkt
 * - undefined, Funktionen, Symbole, BigInts, nicht-plain Objekte (z.B. Date) werden abgelehnt
 */
export function canonicalJson(value: unknown): string {
  return canonicalInner(value, new Set<object>())
}

function canonicalInner(value: unknown, stack: Set<object>): string {
  if (value === null) return 'null'
  const kind = typeof value
  if (kind === 'boolean') return value ? 'true' : 'false'
  if (kind === 'number') {
    if (!Number.isFinite(value as number)) {
      throw new TypeError('canonicalJson: nicht-endliche Zahl ist nicht erlaubt')
    }
    return JSON.stringify(value)
  }
  if (kind === 'string') return JSON.stringify(value)
  if (kind === 'undefined') {
    throw new TypeError('canonicalJson: undefined ist nicht erlaubt')
  }
  if (kind !== 'object') {
    throw new TypeError(`canonicalJson: Typ ${kind} ist nicht erlaubt`)
  }
  const obj = value as object
  if (stack.has(obj)) {
    throw new TypeError('canonicalJson: zyklische Struktur ist nicht erlaubt')
  }
  stack.add(obj)
  try {
    if (Array.isArray(obj)) {
      const parts: string[] = []
      for (let i = 0; i < obj.length; i++) {
        // Lücken/undefined-Elemente werden durch canonicalInner abgelehnt.
        parts.push(canonicalInner(obj[i], stack))
      }
      return `[${parts.join(',')}]`
    }
    const proto = Object.getPrototypeOf(obj)
    if (proto !== Object.prototype && proto !== null) {
      throw new TypeError('canonicalJson: nur einfache Objekte und Arrays sind erlaubt')
    }
    const record = obj as Record<string, unknown>
    const keys = Object.keys(record).sort()
    const parts: string[] = []
    for (const key of keys) {
      parts.push(`${JSON.stringify(key)}:${canonicalInner(record[key], stack)}`)
    }
    return `{${parts.join(',')}}`
  } finally {
    stack.delete(obj)
  }
}

export function sha256Hex(data: string | Buffer): string {
  return createHash('sha256').update(data).digest('hex')
}

export function hmacSha256Hex(key: Buffer, data: string | Buffer): string {
  return createHmac('sha256', key).update(data).digest('hex')
}
