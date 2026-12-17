import { promises as fsp } from 'node:fs'
import path from 'node:path'
import { randomBytes, randomUUID } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import {
  CoreError,
  type KdfParams,
  type SecretProtector
} from '../../src/core/case-manager'
import { encodeRecoveryKey } from '../../src/core/crypto'
import {
  FAST_KDF,
  FakeProtector,
  TEST_PASSPHRASE,
  captureCoreError,
  createTestCase,
  listDbGens,
  makeManager,
  makeTempDir,
  readMeta,
  writeMeta
} from './helpers'

describe('Krypto / Envelope', () => {
  it('legt Fallordner opak an, speichert keine Klarnamen im meta.json und öffnet per Passphrase', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    const res = await createTestCase(cm)
    expect(res.caseId).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
    )
    expect(res.recoveryKey).toMatch(/^[A-Z2-7]{4}(-[A-Z2-7]{4}){12}$/)
    expect(res.recoveryKey.replace(/-/g, '')).toHaveLength(52)
    const entries = (await fsp.readdir(res.caseDir)).sort()
    expect(entries).toEqual(['.lock', 'blobs', 'db', 'meta.json', 'tmp'].sort())
    const metaRaw = await fsp.readFile(path.join(res.caseDir, 'meta.json'), 'utf8')
    expect(metaRaw).not.toContain('Muster GmbH')
    expect(metaRaw).not.toContain('Muster GmbH Fall')
    expect(metaRaw).not.toContain(TEST_PASSPHRASE)
    expect(metaRaw).not.toContain(res.recoveryKey)
    expect(metaRaw).not.toContain(res.recoveryKey.split('-')[0])
    const meta = JSON.parse(metaRaw)
    expect(meta.formatVersion).toBe(1)
    expect(meta.caseId).toBe(res.caseId)
    expect(meta.createdAt).toBeTruthy()
    expect(meta.slots.dpapi).toBeUndefined()
    expect(meta.slots.passphrase.kdf).toMatchObject({
      algorithm: 'argon2id',
      t: 1,
      mKiB: 1024,
      p: 1
    })
    expect(await listDbGens(res.caseDir)).toEqual([1])
    expect(await fsp.readdir(path.join(res.caseDir, 'tmp'))).toEqual([])

    expect(cm.getActiveCaseId()).toBe(res.caseId)
    const snapshot = cm.getSnapshot()
    expect(snapshot.header.title).toBe('Muster GmbH Fall')
    expect(snapshot.header.customer).toBe('Muster GmbH')
    expect(snapshot.header.caseId).toBe(res.caseId)
    expect(snapshot.hasDpapiSlot).toBe(false)
    expect(snapshot.audit.count).toBe(1)
    expect(snapshot.audit.recent[0].action).toBe('case.created')

    await cm.lock()
    expect(cm.getActiveCaseId()).toBeNull()
    await expect(fsp.access(path.join(res.caseDir, '.lock'))).rejects.toThrow()

    const reopened = await cm.openWithPassphrase(res.caseId, TEST_PASSPHRASE)
    expect(reopened.header.title).toBe('Muster GmbH Fall')
    expect(reopened.audit.recent[0].action).toBe('case.unlocked')
    expect(reopened.audit.recent[0].details).toEqual({ method: 'passphrase' })
  })

  it('weist falsche und leere Passphrase mit UNLOCK_FAILED zurück und gibt den Lock wieder frei', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    const { caseId, caseDir } = await createTestCase(cm)
    await cm.lock()

    const wrong = await captureCoreError(() => cm.openWithPassphrase(caseId, 'falsch aber lang genug'))
    expect(wrong.code).toBe('UNLOCK_FAILED')
    expect(wrong.message).toContain('Passphrase falsch')
    expect(wrong.message).not.toContain(base)
    expect(cm.getActiveCaseId()).toBeNull()
    await expect(fsp.access(path.join(caseDir, '.lock'))).rejects.toThrow()

    const empty = await captureCoreError(() => cm.openWithPassphrase(caseId, ''))
    expect(empty.code).toBe('UNLOCK_FAILED')

    const ok = await cm.openWithPassphrase(caseId, TEST_PASSPHRASE)
    expect(ok.header.caseId).toBe(caseId)
  })

  it('öffnet mit normalisiertem Recovery-Key und lehnt ungültige/falsche Keys ab', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    const { caseId, recoveryKey } = await createTestCase(cm)
    await cm.lock()

    const messy = `  ${recoveryKey.toLowerCase().replace(/-/g, ' ')}  `
    const snap = await cm.openWithRecovery(caseId, messy)
    expect(snap.header.caseId).toBe(caseId)
    expect(snap.audit.recent[0].details).toEqual({ method: 'recovery' })
    await cm.lock()

    const rawKey = recoveryKey.replace(/-/g, '')
    const joined = await cm.openWithRecovery(caseId, rawKey)
    expect(joined.header.caseId).toBe(caseId)
    await cm.lock()

    for (const bad of ['', 'ABC', rawKey.slice(0, 51), `${rawKey}0`, `${rawKey}A`]) {
      const err = await captureCoreError(() => cm.openWithRecovery(caseId, bad))
      expect(err.code).toBe('INVALID_RECOVERY_KEY')
    }
    const invalidChar = `${rawKey.slice(0, 51)}0`
    expect((await captureCoreError(() => cm.openWithRecovery(caseId, invalidChar))).code).toBe(
      'INVALID_RECOVERY_KEY'
    )

    const otherKey = encodeRecoveryKey(randomBytes(32))
    const wrong = await captureCoreError(() => cm.openWithRecovery(caseId, otherKey))
    expect(wrong.code).toBe('UNLOCK_FAILED')
    expect(wrong.message).toContain('Recovery-Key falsch')
    await expect(fsp.access(path.join(base, caseId, '.lock'))).rejects.toThrow()
  })

  it('unterstützt DPAPI-Slot optional und lehnt Entsperren ohne passenden Slot/Protector ab', async () => {
    const base = await makeTempDir()
    const protector = new FakeProtector()
    const cm = makeManager(base, { protector })

    const noDp = await cm.createCase({
      title: 'Ohne DPAPI',
      customer: 'Muster GmbH',
      passphrase: TEST_PASSPHRASE,
      enableDpapi: false
    })
    expect(noDp.snapshot.hasDpapiSlot).toBe(false)
    await cm.lock()
    const noSlot = await captureCoreError(() => cm.openWithDpapi(noDp.caseId))
    expect(noSlot.code).toBe('DPAPI_UNAVAILABLE')

    const withDp = await cm.createCase({
      title: 'Mit DPAPI',
      customer: 'Muster GmbH',
      passphrase: TEST_PASSPHRASE,
      enableDpapi: true
    })
    expect(withDp.snapshot.hasDpapiSlot).toBe(true)
    const meta = await readMeta(path.join(base, withDp.caseId))
    expect(typeof meta.slots.dpapi.data).toBe('string')
    const list = await cm.listCases()
    expect(list.find((c) => c.caseId === withDp.caseId)?.hasDpapiSlot).toBe(true)
    expect(list.find((c) => c.caseId === noDp.caseId)?.hasDpapiSlot).toBe(false)
    expect(list.find((c) => c.caseId === withDp.caseId)?.unlocked).toBe(true)
    await cm.lock()

    const cmNoProt = makeManager(base)
    const unavailable = await captureCoreError(() => cmNoProt.openWithDpapi(withDp.caseId))
    expect(unavailable.code).toBe('DPAPI_UNAVAILABLE')

    protector.available = false
    const unavailable2 = await captureCoreError(() => cm.openWithDpapi(withDp.caseId))
    expect(unavailable2.code).toBe('DPAPI_UNAVAILABLE')
    protector.available = true

    const opened = await cm.openWithDpapi(withDp.caseId)
    expect(opened.header.title).toBe('Mit DPAPI')
    expect(opened.hasDpapiSlot).toBe(true)
    expect(opened.audit.recent[0].details).toEqual({ method: 'dpapi' })
    await cm.lock()

    // Falscher DPAPI-Inhalt -> UNLOCK_FAILED
    const tampered = await readMeta(path.join(base, withDp.caseId))
    const originalData = tampered.slots.dpapi.data
    tampered.slots.dpapi.data = Buffer.from('unbekanntes-token').toString('base64')
    await writeMeta(path.join(base, withDp.caseId), tampered)
    const failed = await captureCoreError(() => cm.openWithDpapi(withDp.caseId))
    expect(failed.code).toBe('UNLOCK_FAILED')
    expect(failed.message).toContain('DPAPI')
    await expect(fsp.access(path.join(base, withDp.caseId, '.lock'))).rejects.toThrow()
    tampered.slots.dpapi.data = originalData
    await writeMeta(path.join(base, withDp.caseId), tampered)

    // Protector liefert ungültige Klartextlänge -> UNLOCK_FAILED
    const badProtector: SecretProtector = {
      isAvailable: () => true,
      protect: () => Buffer.from('token'),
      unprotect: () => Buffer.from('zu-kurz').toString('base64')
    }
    const cmBad = makeManager(base, { protector: badProtector })
    const bad = await captureCoreError(() => cmBad.openWithDpapi(withDp.caseId))
    expect(bad.code).toBe('UNLOCK_FAILED')
  })

  it('wirft DPAPI_UNAVAILABLE bei createCase ohne verfügbaren Protector und räumt nichts an', async () => {
    const base = await makeTempDir()
    const withoutProtector = makeManager(base)
    const err1 = await captureCoreError(() =>
      withoutProtector.createCase({
        title: 'Muster',
        customer: 'Muster GmbH',
        passphrase: TEST_PASSPHRASE,
        enableDpapi: true
      })
    )
    expect(err1.code).toBe('DPAPI_UNAVAILABLE')
    expect(await withoutProtector.listCases()).toEqual([])

    const protector = new FakeProtector()
    protector.available = false
    const cm = makeManager(base, { protector })
    const err2 = await captureCoreError(() =>
      cm.createCase({
        title: 'Muster',
        customer: 'Muster GmbH',
        passphrase: TEST_PASSPHRASE,
        enableDpapi: true
      })
    )
    expect(err2.code).toBe('DPAPI_UNAVAILABLE')
    protector.available = true
    protector.shouldThrowOnProtect = true
    const err3 = await captureCoreError(() =>
      cm.createCase({
        title: 'Muster',
        customer: 'Muster GmbH',
        passphrase: TEST_PASSPHRASE,
        enableDpapi: true
      })
    )
    expect(err3.code).toBe('DPAPI_UNAVAILABLE')
  })

  it('erkennt manipulierte Salts, KDF-Parameter und Wrap-Felder', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    const { caseId, caseDir, recoveryKey } = await createTestCase(cm)
    await cm.lock()
    const original = await readMeta(caseDir)

    const clone = (): Record<string, any> => JSON.parse(JSON.stringify(original))

    // Salt manipulieren (gültige Base64-Länge) -> falsche KEK
    let m = clone()
    const saltBuf = Buffer.from(m.slots.passphrase.kdf.salt, 'base64')
    saltBuf[0] ^= 0xff
    m.slots.passphrase.kdf.salt = saltBuf.toString('base64')
    await writeMeta(caseDir, m)
    expect((await captureCoreError(() => cm.openWithPassphrase(caseId, TEST_PASSPHRASE))).code).toBe(
      'UNLOCK_FAILED'
    )

    // KDF-Kosten manipulieren (innerhalb gültiger Grenzen) -> falsche KEK
    m = clone()
    m.slots.passphrase.kdf.t = 2
    await writeMeta(caseDir, m)
    expect((await captureCoreError(() => cm.openWithPassphrase(caseId, TEST_PASSPHRASE))).code).toBe(
      'UNLOCK_FAILED'
    )

    // Wrap-Felder manipulieren
    for (const field of ['iv', 'ciphertext', 'tag'] as const) {
      m = clone()
      const buf = Buffer.from(m.slots.passphrase.wrapped[field], 'base64')
      buf[0] ^= 0x01
      m.slots.passphrase.wrapped[field] = buf.toString('base64')
      await writeMeta(caseDir, m)
      expect(
        (await captureCoreError(() => cm.openWithPassphrase(caseId, TEST_PASSPHRASE))).code
      ).toBe('UNLOCK_FAILED')
    }

    // Recovery-Salt/Wrap manipulieren
    m = clone()
    const recSalt = Buffer.from(m.slots.recovery.salt, 'base64')
    recSalt[0] ^= 0xff
    m.slots.recovery.salt = recSalt.toString('base64')
    await writeMeta(caseDir, m)
    expect((await captureCoreError(() => cm.openWithRecovery(caseId, recoveryKey))).code).toBe(
      'UNLOCK_FAILED'
    )
    m = clone()
    const recTag = Buffer.from(m.slots.recovery.wrapped.tag, 'base64')
    recTag[0] ^= 0x01
    m.slots.recovery.wrapped.tag = recTag.toString('base64')
    await writeMeta(caseDir, m)
    expect((await captureCoreError(() => cm.openWithRecovery(caseId, recoveryKey))).code).toBe(
      'UNLOCK_FAILED'
    )

    // Ungültige KDF-Parameter -> INVALID_CASE_META (DoS-Schutz, vor KDF)
    const invalidParams: Array<[string, (x: Record<string, any>) => void]> = [
      ['t=0', (x) => (x.slots.passphrase.kdf.t = 0)],
      ['t=21', (x) => (x.slots.passphrase.kdf.t = 21)],
      ['mKiB zu klein', (x) => (x.slots.passphrase.kdf.mKiB = 4)],
      ['mKiB zu groß', (x) => (x.slots.passphrase.kdf.mKiB = 262145)],
      ['p=9', (x) => (x.slots.passphrase.kdf.p = 9)],
      ['mKiB < 8p', (x) => ((x.slots.passphrase.kdf.p = 4), (x.slots.passphrase.kdf.mKiB = 31))],
      ['algorithm', (x) => (x.slots.passphrase.kdf.algorithm = 'scrypt')],
      ['salt zu kurz', (x) => (x.slots.passphrase.kdf.salt = Buffer.alloc(15).toString('base64'))],
      ['salt ungültig', (x) => (x.slots.passphrase.kdf.salt = '!!!nicht-base64!!!')],
      ['t nicht int', (x) => (x.slots.passphrase.kdf.t = 1.5)]
    ]
    for (const [, mutate] of invalidParams) {
      m = clone()
      mutate(m)
      await writeMeta(caseDir, m)
      const err = await captureCoreError(() => cm.openWithPassphrase(caseId, TEST_PASSPHRASE))
      expect(err.code).toBe('INVALID_CASE_META')
    }

    await writeMeta(caseDir, original)
    const ok = await cm.openWithPassphrase(caseId, TEST_PASSPHRASE)
    expect(ok.header.caseId).toBe(caseId)
  })

  it('erkennt Case-ID-Tausch und Ordner/Meta-Mismatch', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    const { caseId, caseDir, recoveryKey } = await createTestCase(cm)
    await cm.lock()

    // Meta aus Fall A in Ordner B (unveränderte caseId A) -> Mismatch
    const otherId = randomUUID()
    const otherDir = path.join(base, otherId)
    await fsp.mkdir(otherDir)
    const metaA = await readMeta(caseDir)
    await writeMeta(otherDir, metaA)
    const mismatch = await captureCoreError(() => cm.openWithPassphrase(otherId, TEST_PASSPHRASE))
    expect(mismatch.code).toBe('INVALID_CASE_META')

    // Kopie mit angepasster caseId B -> AAD bindet alte caseId, Unlock scheitert
    const swapped = JSON.parse(JSON.stringify(metaA))
    swapped.caseId = otherId
    await writeMeta(otherDir, swapped)
    await fsp.cp(path.join(caseDir, 'db'), path.join(otherDir, 'db'), { recursive: true })
    const failPass = await captureCoreError(() =>
      cm.openWithPassphrase(otherId, TEST_PASSPHRASE)
    )
    expect(failPass.code).toBe('UNLOCK_FAILED')
    const failRec = await captureCoreError(() => cm.openWithRecovery(otherId, recoveryKey))
    expect(failRec.code).toBe('UNLOCK_FAILED')
    // Lock wurde freigegeben
    await expect(fsp.access(path.join(otherDir, '.lock'))).rejects.toThrow()
  })

  it('validiert Passphrase-Policy, Titel/Kunde und KDF-Override', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base)
    const tryCreate = (overrides: Record<string, unknown>) =>
      cm.createCase({
        title: 'Muster GmbH Fall',
        customer: 'Muster GmbH',
        passphrase: TEST_PASSPHRASE,
        enableDpapi: false,
        ...overrides
      } as any)

    expect((await captureCoreError(() => tryCreate({ passphrase: 'kurz1234567' }))).code).toBe(
      'WEAK_PASSPHRASE'
    )
    expect((await captureCoreError(() => tryCreate({ title: '   ' }))).code).toBe('INVALID_INPUT')
    expect((await captureCoreError(() => tryCreate({ customer: '' }))).code).toBe('INVALID_INPUT')
    expect((await captureCoreError(() => tryCreate({ title: 'x'.repeat(201) }))).code).toBe(
      'INVALID_INPUT'
    )
    expect((await captureCoreError(() => tryCreate({ customer: 'y'.repeat(201) }))).code).toBe(
      'INVALID_INPUT'
    )

    const edge = await tryCreate({ title: 'x'.repeat(200), customer: '  Muster GmbH  ' })
    expect(edge.snapshot.header.title).toHaveLength(200)
    expect(edge.snapshot.header.customer).toBe('Muster GmbH')
    await cm.lock()

    // 12 Zeichen werden akzeptiert (auch mit Leerzeichen, nicht getrimmt)
    const base2 = await makeTempDir()
    const cm2 = makeManager(base2)
    const p12 = await cm2.createCase({
      title: 'Muster',
      customer: 'Muster GmbH',
      passphrase: 'abcdefghijkl',
      enableDpapi: false
    })
    expect(p12.caseId).toBeTruthy()
    await cm2.lock()
    const reopened = await cm2.openWithPassphrase(p12.caseId, 'abcdefghijkl')
    expect(reopened.header.caseId).toBe(p12.caseId)

    // Ungültige KDF-Overrides werden abgelehnt und hinterlassen keinen Fallordner
    const base3 = await makeTempDir()
    const badKdfs: KdfParams[] = [
      { ...FAST_KDF, t: 0 },
      { ...FAST_KDF, t: 21 },
      { ...FAST_KDF, mKiB: 4 },
      { ...FAST_KDF, mKiB: 262145 },
      { ...FAST_KDF, p: 0 },
      { ...FAST_KDF, p: 9 },
      { ...FAST_KDF, p: 4, mKiB: 16 }
    ]
    for (const kdf of badKdfs) {
      const cmBad = makeManager(base3, { kdfParams: kdf })
      const err = await captureCoreError(() =>
        cmBad.createCase({
          title: 'Muster',
          customer: 'Muster GmbH',
          passphrase: TEST_PASSPHRASE,
          enableDpapi: false
        })
      )
      expect(err.code).toBe('INVALID_CASE_META')
      expect(await cmBad.listCases()).toEqual([])
    }
  })

  it('überschreibt das Salt aus kdfParams mit einem zufälligen 16-Byte-Salt', async () => {
    const base = await makeTempDir()
    const cm = makeManager(base, {
      kdfParams: { algorithm: 'argon2id', salt: 'AAAA', t: 1, mKiB: 1024, p: 1 }
    })
    const { caseId, caseDir } = await createTestCase(cm)
    const meta = await readMeta(caseDir)
    const salt = Buffer.from(meta.slots.passphrase.kdf.salt, 'base64')
    expect(salt).toHaveLength(16)
    expect(meta.slots.passphrase.kdf.salt).not.toBe('AAAA')
    await cm.lock()
    await cm.openWithPassphrase(caseId, TEST_PASSPHRASE)
  })
})
