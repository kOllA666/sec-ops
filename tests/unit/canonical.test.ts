import { describe, expect, it } from 'vitest'
import { canonicalJson } from '../../src/core/canonical'

describe('canonicalJson', () => {
  it('sortiert Objekt-Schlüssel rekursiv und behält Array-Reihenfolge', () => {
    const a = { b: 1, a: { z: [3, 2, 1], y: true }, c: null }
    const b = { c: null, a: { y: true, z: [3, 2, 1] }, b: 1 }
    expect(canonicalJson(a)).toBe('{"a":{"y":true,"z":[3,2,1]},"b":1,"c":null}')
    expect(canonicalJson(a)).toBe(canonicalJson(b))
    expect(canonicalJson([2, 1])).not.toBe(canonicalJson([1, 2]))
  })

  it('behandelt Strings, Unicode und Steuerzeichen via JSON.stringify', () => {
    expect(canonicalJson('Muster GmbH – Ümlaut "Zitat"\n😀')).toBe(
      JSON.stringify('Muster GmbH – Ümlaut "Zitat"\n😀')
    )
    expect(canonicalJson({ 'ä': 'ö', 'a': 'b' })).toBe('{"a":"b","ä":"ö"}')
    expect(canonicalJson({ '\\': 1, '"': 2 })).toBe('{"\\"":2,"\\\\":1}')
  })

  it('behandelt Zahlen, Booleans und null deterministisch', () => {
    expect(canonicalJson({ n: -0, m: 1.5, e: 1e21, t: true, f: false, z: null })).toBe(
      '{"e":1e+21,"f":false,"m":1.5,"n":0,"t":true,"z":null}'
    )
  })

  it('lehnt nicht-endliche Zahlen, undefined, Funktionen und nicht-plain Objekte ab', () => {
    expect(() => canonicalJson(NaN)).toThrow()
    expect(() => canonicalJson(Infinity)).toThrow()
    expect(() => canonicalJson(-Infinity)).toThrow()
    expect(() => canonicalJson(undefined)).toThrow()
    expect(() => canonicalJson({ a: undefined })).toThrow()
    expect(() => canonicalJson([undefined])).toThrow()
    expect(() => canonicalJson(() => 1)).toThrow()
    expect(() => canonicalJson({ fn: () => 1 })).toThrow()
    expect(() => canonicalJson(new Date())).toThrow()
    expect(() => canonicalJson(10n)).toThrow()
    expect(() => canonicalJson(Symbol('x'))).toThrow()
  })

  it('lehnt zyklische Strukturen ab', () => {
    const a: Record<string, unknown> = {}
    a.self = a
    expect(() => canonicalJson(a)).toThrow()
  })
})
