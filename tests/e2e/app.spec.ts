/// <reference lib="dom" />
import { test, expect, _electron as electron } from '@playwright/test'
import type { ElectronApplication, Page } from '@playwright/test'
import { createHash } from 'node:crypto'
import { promises as fs } from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { pathToFileURL } from 'node:url'

const repoRoot = path.resolve(__dirname, '..', '..')
const electronExe = path.join(repoRoot, 'node_modules', 'electron', 'dist', 'electron.exe')
const PASSPHRASE = 'Correct-Horse-2026!'

function buildEnv(casesDir: string, userDataDir: string): Record<string, string> {
  const env: Record<string, string> = {}
  for (const [key, value] of Object.entries(process.env)) {
    if (typeof value === 'string') env[key] = value
  }
  delete env.ELECTRON_RENDERER_URL
  delete env.VITE_DEV_SERVER_URL
  env.SECOPS_CASES_DIR = casesDir
  env.SECOPS_USER_DATA_DIR = userDataDir
  env.NODE_ENV = 'production'
  return env
}

async function launchApp(casesDir: string, userDataDir: string): Promise<{
  app: ElectronApplication
  page: Page
}> {
  const app = await electron.launch({
    executablePath: electronExe,
    args: [repoRoot],
    cwd: repoRoot,
    env: buildEnv(casesDir, userDataDir)
  })
  const page = await app.firstWindow()
  await page.waitForLoadState('domcontentloaded')
  await expect(page.getByTestId('new-case-button')).toBeVisible({ timeout: 20_000 })
  return { app, page }
}

async function listFilesRecursive(dir: string): Promise<string[]> {
  const out: string[] = []
  async function walk(current: string): Promise<void> {
    const entries = await fs.readdir(current, { withFileTypes: true })
    for (const entry of entries) {
      const full = path.join(current, entry.name)
      if (entry.isDirectory()) await walk(full)
      else if (entry.isFile()) out.push(full)
    }
  }
  await walk(dir)
  return out
}

test('kompletter Fall-Durchlauf: Krypto, Gate 0, Evidence, Audit, Bericht, Neustart, Löschen', async () => {
  const tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'secops-e2e-'))
  const casesDir = path.join(tmpRoot, 'cases')
  const userDataDir = path.join(tmpRoot, 'userdata')
  const exportDir = path.join(tmpRoot, 'exports')
  await fs.mkdir(casesDir, { recursive: true })
  await fs.mkdir(userDataDir, { recursive: true })
  await fs.mkdir(exportDir, { recursive: true })

  const fixtureContent = Buffer.from(
    'SYNTHETISCHE-EVIDENCE-2026: Dieser Inhalt darf nur verschlüsselt im Fallordner liegen.\nZeile 2.\n',
    'utf8'
  )
  const fixturePath = path.join(tmpRoot, 'synthetic-evidence.txt')
  await fs.writeFile(fixturePath, fixtureContent)
  const fixtureSha = createHash('sha256').update(fixtureContent).digest('hex')

  const secondContent = Buffer.from(
    'ZWEITE-SYNTHETISCHE-EVIDENCE-2026: Nachimport nach erneutem Freigabe-Schritt.\n',
    'utf8'
  )
  const secondFixturePath = path.join(tmpRoot, 'second-evidence.txt')
  await fs.writeFile(secondFixturePath, secondContent)

  // Lokale Angreifer-Seite fuer den Navigations-Test (darf nie geladen werden).
  const evilPath = path.join(tmpRoot, 'evil.html')
  await fs.writeFile(evilPath, '<!doctype html><html><body>EVIL-NAVIGATION-TEST</body></html>')

  let app: ElectronApplication | null = null
  let page: Page | null = null
  const consoleErrors: string[] = []
  const networkRequests: string[] = []

  async function start(): Promise<void> {
    const launched = await launchApp(casesDir, userDataDir)
    app = launched.app
    page = launched.page
    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text())
    })
    page.on('pageerror', (err) => {
      consoleErrors.push(`pageerror: ${err.message}`)
    })
    page.on('request', (req) => {
      networkRequests.push(req.url())
    })
  }

  async function stop(): Promise<void> {
    if (app) {
      await app.close()
      app = null
      page = null
    }
  }

  async function patchOpenDialog(filePaths: string[]): Promise<void> {
    if (!app) throw new Error('App nicht gestartet')
    await app.evaluate(({ dialog }, paths) => {
      dialog.showOpenDialog = (async () => ({ canceled: false, filePaths: paths })) as typeof dialog.showOpenDialog
    }, filePaths)
  }

  async function patchSaveDialog(filePath: string): Promise<void> {
    if (!app) throw new Error('App nicht gestartet')
    await app.evaluate(({ dialog }, target) => {
      dialog.showSaveDialog = (async () => ({ canceled: false, filePath: target })) as typeof dialog.showSaveDialog
    }, filePath)
  }

  try {
    await start()
    const p = page!

    // --- Kein Standardmenü mit Reload-/DevTools-Shortcuts ---
    expect(await app!.evaluate(({ Menu }) => Menu.getApplicationMenu() === null)).toBe(true)

    // --- Sicherheitsbaseline im Renderer ---
    const globals = await p.evaluate(() => ({
      hasRequire: typeof (window as unknown as { require?: unknown }).require !== 'undefined',
      hasProcess: typeof (window as unknown as { process?: unknown }).process !== 'undefined',
      hasSecops: typeof (window as unknown as { secops?: unknown }).secops === 'object'
    }))
    expect(globals.hasRequire).toBe(false)
    expect(globals.hasProcess).toBe(false)
    expect(globals.hasSecops).toBe(true)

    const startText = await p.locator('body').innerText()
    expect(startText).not.toContain('SH-Zerspanung')
    expect(startText).not.toContain('AIDA01')
    expect(startText).not.toContain('Akira')

    // --- Neuer Fall inkl. DPAPI-Slot ---
    await p.getByTestId('new-case-button').click()
    await p.getByTestId('case-title-input').fill('E2E Testfall')
    await p.getByTestId('case-customer-input').fill('Muster GmbH')
    await p.getByTestId('passphrase-input').fill(PASSPHRASE)
    await p.getByTestId('passphrase-confirm-input').fill(PASSPHRASE)
    await p.getByTestId('enable-dpapi-checkbox').check()
    await p.getByTestId('create-case-submit').click()

    await expect(p.getByTestId('recovery-key-value')).toBeVisible({ timeout: 20_000 })
    const recoveryKey = (await p.getByTestId('recovery-key-value').innerText()).trim()
    expect(recoveryKey).toMatch(/^[A-Z2-7]{4}(-[A-Z2-7]{4}){12}$/)

    // Renderer-Reload vor Bestätigung: Recovery-Key muss erneut erscheinen (Main hält ihn bis zur Bestätigung).
    await p.reload()
    await expect(p.getByTestId('recovery-key-value')).toBeVisible({ timeout: 20_000 })
    expect((await p.getByTestId('recovery-key-value').innerText()).trim()).toBe(recoveryKey)
    await expect(p.getByTestId('recovery-confirm-button')).toBeDisabled()
    await p.getByTestId('recovery-confirm-checkbox').check()
    await p.getByTestId('recovery-confirm-button').click()

    await expect(p.getByTestId('step-detail-title')).toContainText('Evidence importieren', {
      timeout: 20_000
    })

    // --- Geplante Schritte sind sichtbar, aber nicht ausführbar ---
    await p.getByTestId('mode-hardening').click()
    await expect(p.locator('[data-testid="step-card-H1"]')).toContainText('Plugin folgt')
    await p.getByTestId('step-card-H1').click()
    await expect(p.getByTestId('step-detail-title')).toContainText('M365/Exchange')
    await expect(p.getByTestId('step-approve-button')).toHaveCount(0)
    await expect(p.getByTestId('step-run-button')).toHaveCount(0)
    await p.getByTestId('mode-ir').click()

    // --- Gate 0: Validierung und Entscheidung mit Auflagen ---
    await p.getByTestId('phase-scope').click()
    await p.getByTestId('step-card-G0').click()
    await expect(p.getByTestId('step-detail-title')).toContainText('Gate 0')
    await p.getByTestId('gate-decision-approved').click()
    await expect(p.getByTestId('gate-error')).toContainText('unvollständig')

    await p.getByTestId('gate-scope-input').fill('Offline-Images HOST-01 und HOST-02, Zeitraum 01.–31.05.')
    await p.getByTestId('gate-authorizer-input').fill('Muster GmbH, IT-Leitung')
    await p.getByTestId('gate-auth-confirm-checkbox').check()
    await p.getByTestId('gate-authorization-evidence-input').fill('Auftrag 2026-07 schriftlich')
    await p.getByTestId('gate-backup-select').selectOption('no')
    await p.getByTestId('gate-backup-evidence-input').fill('Kein Backup vor Erstzugriff belegt')
    await p.getByTestId('gate-decision-approved').click()
    await expect(p.getByTestId('gate-error')).toContainText('Auflagen')

    await p.getByTestId('gate-conditions-input').fill('Nur gescannte Wiederherstellung, Backup vor Restore prüfen')
    await p.getByTestId('gate-decision-conditions').click()
    await expect(p.locator('.gate-status')).toContainText('freigegeben mit Auflagen')

    // Renderer-Reload bei entsperrtem Fall: Arbeitsbereich und Gate-Status werden wiederhergestellt.
    await p.reload()
    await expect(p.getByTestId('lock-case-button')).toBeVisible({ timeout: 20_000 })
    await expect(p.locator('.ws-case-title')).toContainText('E2E Testfall')
    await p.getByTestId('phase-scope').click()
    await p.getByTestId('step-card-G0').click()
    await expect(p.locator('.gate-status')).toContainText('freigegeben mit Auflagen')

    // Abhängige IR-Schritte bleiben ohne Gate-Ausführung (hier: geplant/Plugin folgt), R wird freigebbar.
    await p.getByTestId('phase-report').click()
    await p.getByTestId('step-card-R').click()
    await expect(p.getByTestId('step-approve-button')).toBeVisible()

    // --- E1: Freigabe, Evidence-Import, Verifikation ---
    await p.getByTestId('phase-case').click()
    await p.getByTestId('step-card-E1').click()
    await p.getByTestId('step-approve-button').click()
    await expect(p.getByTestId('step-run-button')).toBeVisible()
    await patchOpenDialog([fixturePath])
    await p.getByTestId('step-run-button').click()
    await expect(p.getByTestId('step-run-notice')).toContainText('1 Datei(en) importiert.', {
      timeout: 20_000
    })

    await p.getByTestId('tab-evidence').click()
    const evidenceRow = p.getByTestId('evidence-row').first()
    await expect(evidenceRow).toContainText('synthetic-evidence.txt')
    await expect(evidenceRow).toContainText(fixtureSha)
    await p.getByTestId('evidence-verify-all-button').click()
    await expect(p.getByTestId('toast')).toContainText('Alle 1 Evidence-Dateien OK')

    const evidenceExportPath = path.join(exportDir, 'evidence-export.txt')
    await patchSaveDialog(evidenceExportPath)
    await p.getByTestId('evidence-export-button').first().click()
    await expect(evidenceRow.locator('..').locator('..')).toContainText(evidenceExportPath)
    const exportedEvidence = await fs.readFile(evidenceExportPath)
    expect(exportedEvidence.equals(fixtureContent)).toBe(true)

    // --- Audit: Verifikation und Export ---
    await p.getByTestId('tab-audit').click()
    await p.getByTestId('audit-verify-button').click()
    await expect(p.getByTestId('audit-result')).toContainText('Audit-Kette gültig', {
      timeout: 20_000
    })
    const auditExportPath = path.join(exportDir, 'audit.json')
    await patchSaveDialog(auditExportPath)
    await p.getByTestId('audit-export-button').click()
    await expect(p.getByTestId('audit-export-result')).toContainText(auditExportPath, {
      timeout: 20_000
    })
    const auditExport = JSON.parse(await fs.readFile(auditExportPath, 'utf8')) as {
      headSeq: number
      headHash: string
      entries: Array<{ seq: number; action: string }>
    }
    expect(auditExport.headSeq).toBeGreaterThan(5)
    expect(auditExport.headHash).toMatch(/^[0-9a-f]{64}$/)
    expect(auditExport.entries.some((entry) => entry.action === 'evidence.imported')).toBe(true)

    // --- Bericht: Vorschau und Export über den freigegebenen Workflow-Schritt ---
    await p.getByTestId('tab-report').click()
    await expect(p.getByTestId('report-preview')).toContainText('E2E Testfall', {
      timeout: 20_000
    })
    await expect(p.getByTestId('report-preview')).toContainText(fixtureSha)
    await expect(p.getByTestId('report-preview')).toContainText('KLARTEXT')
    const reportPath = path.join(exportDir, 'report.md')
    await patchSaveDialog(reportPath)
    await p.getByTestId('report-export-link-ir').click()
    await expect(p.getByTestId('step-detail-title')).toContainText('Bericht erstellen')
    await p.getByTestId('step-approve-button').click()
    await expect(p.getByTestId('step-run-button')).toBeVisible()
    await p.getByTestId('step-run-button').click()
    await expect(p.getByTestId('confirm-modal')).toContainText('KLARTEXT')
    await p.getByTestId('confirm-ok').click()
    await expect(p.getByTestId('step-run-notice')).toContainText('Bericht exportiert.', {
      timeout: 20_000
    })
    const reportText = await fs.readFile(reportPath, 'utf8')
    expect(reportText).toContain('E2E Testfall')
    expect(reportText).toContain(fixtureSha)
    expect(reportText).toContain('freigegeben mit Auflagen')
    expect(reportText).toContain('KLARTEXT')

    // --- Skills & Settings ---
    await p.getByTestId('tab-skills').click()
    await p.getByTestId('skill-doc-gate-0').click()
    await expect(p.getByTestId('skill-content')).toContainText('Gate 0')
    await p.getByTestId('tab-settings').click()
    await expect(p.getByTestId('settings-llm-status')).toContainText('nicht konfiguriert')

    // --- IPC-Schema-Validierung: ungültige Nutzlast wird abgelehnt ---
    const invalidIpcMessage = await p.evaluate(async () => {
      const api = (window as unknown as {
        secops: { gate: { decide(input: unknown): Promise<unknown> } }
      }).secops
      try {
        await api.gate.decide({ decision: 'invalid', conditions: 'x' })
        return 'accepted'
      } catch (err) {
        return err instanceof Error ? err.message : String(err)
      }
    })
    expect(invalidIpcMessage).toContain('Ungültige Eingabe')

    // --- E1 ist wiederholbar: zweite Evidence über die UI importieren ---
    await p.getByTestId('tab-workflow').click()
    await p.getByTestId('phase-case').click()
    await p.getByTestId('step-card-E1').click()
    await expect(p.getByTestId('step-approve-button')).toContainText('Erneut freigeben')
    await p.getByTestId('step-approve-button').click()
    await expect(p.getByTestId('step-run-button')).toBeVisible()
    await patchOpenDialog([secondFixturePath])
    await p.getByTestId('step-run-button').click()
    await expect(p.getByTestId('step-run-notice')).toContainText('1 Datei(en) importiert.', {
      timeout: 20_000
    })
    await p.getByTestId('tab-evidence').click()
    await expect(p.getByTestId('evidence-row')).toHaveCount(2)
    await expect(p.getByTestId('evidence-row').nth(1)).toContainText('second-evidence.txt')

    // --- Sperren; danach Fallordner auf Klartextfreiheit und Lockfile prüfen ---
    await p.getByTestId('lock-case-button').click()
    await expect(p.getByTestId('new-case-button')).toBeVisible()

    const caseEntries = await fs.readdir(casesDir)
    expect(caseEntries).toHaveLength(1)
    const caseId = caseEntries[0]!
    const caseDir = path.join(casesDir, caseId)
    const filesBeforeClose = await listFilesRecursive(caseDir)
    expect(filesBeforeClose.some((file) => file.endsWith('.lock'))).toBe(false)
    const needles = [
      Buffer.from(fixtureContent.toString('utf8'), 'utf8'),
      Buffer.from(secondContent.toString('utf8'), 'utf8'),
      Buffer.from('E2E Testfall', 'utf8'),
      Buffer.from('Muster GmbH', 'utf8'),
      Buffer.from(recoveryKey, 'utf8')
    ]
    for (const file of filesBeforeClose) {
      const bytes = await fs.readFile(file)
      for (const needle of needles) {
        expect(bytes.includes(needle), `Klartextfund in ${file}`).toBe(false)
      }
    }
    const metaRaw = await fs.readFile(path.join(caseDir, 'meta.json'), 'utf8')
    expect(metaRaw).not.toContain('E2E Testfall')
    expect(metaRaw).not.toContain('Muster GmbH')

    // --- Falsche Passphrase, korrekte Passphrase, Recovery-Key, DPAPI ---
    await p.getByTestId('open-case-button').click()
    await p.getByTestId('open-passphrase-input').fill('Falsche-Passphrase-123')
    await p.getByTestId('open-passphrase-submit').click()
    await expect(p.getByTestId('unlock-error')).toContainText('Passphrase falsch')
    await p.getByTestId('open-passphrase-input').fill(PASSPHRASE)
    await p.getByTestId('open-passphrase-submit').click()
    await expect(p.getByTestId('step-detail-title')).toBeVisible({ timeout: 20_000 })
    await p.getByTestId('lock-case-button').click()
    await expect(p.getByTestId('new-case-button')).toBeVisible()

    // Recovery-Key mit Leerzeichen/Kleinschreibung (Normalisierung)
    await p.getByTestId('open-case-button').click()
    const messyRecoveryKey = recoveryKey.toLowerCase().replace(/-/g, ' ')
    await p.getByTestId('open-recovery-input').fill(messyRecoveryKey)
    await p.getByTestId('open-recovery-submit').click()
    await expect(p.getByTestId('step-detail-title')).toBeVisible({ timeout: 20_000 })
    await p.getByTestId('lock-case-button').click()
    await expect(p.getByTestId('new-case-button')).toBeVisible()

    // DPAPI (expliziter Button; Slot nur bei verfügbarem safeStorage angelegt)
    await p.getByTestId('open-case-button').click()
    await p.getByTestId('open-dpapi-button').click()
    await expect(p.getByTestId('step-detail-title')).toBeVisible({ timeout: 20_000 })
    await p.getByTestId('lock-case-button').click()
    await expect(p.getByTestId('new-case-button')).toBeVisible()

    // --- Neustart: Persistenz prüfen ---
    await stop()
    await start()
    const p2 = page!
    await expect(p2.getByTestId('case-row')).toHaveCount(1)
    await p2.getByTestId('open-case-button').click()
    await p2.getByTestId('open-passphrase-input').fill(PASSPHRASE)
    await p2.getByTestId('open-passphrase-submit').click()
    await expect(p2.getByTestId('step-detail-title')).toBeVisible({ timeout: 20_000 })
    await p2.getByTestId('tab-evidence').click()
    await expect(p2.getByTestId('evidence-row')).toHaveCount(2)
    await expect(p2.getByTestId('evidence-row').nth(0)).toContainText('synthetic-evidence.txt')
    await expect(p2.getByTestId('evidence-row').nth(1)).toContainText('second-evidence.txt')
    await p2.getByTestId('tab-audit').click()
    await p2.getByTestId('audit-verify-button').click()
    await expect(p2.getByTestId('audit-result')).toContainText('Audit-Kette gültig', {
      timeout: 20_000
    })
    await p2.getByTestId('tab-workflow').click()
    await p2.getByTestId('mode-ir').click()
    await p2.getByTestId('phase-report').click()
    await p2.getByTestId('step-card-R').click()
    await expect(p2.getByTestId('step-detail-title')).toContainText('Bericht erstellen')
    await expect(p2.locator('.step-detail')).toContainText('erfolgreich')
    await p2.getByTestId('lock-case-button').click()
    await expect(p2.getByTestId('new-case-button')).toBeVisible()

    // --- Löschen mit Bestätigung ---
    const rowCaseId = await p2.getByTestId('case-row').getAttribute('data-case-id')
    expect(rowCaseId).toBe(caseId)
    await p2.getByTestId('delete-case-button').click()
    await p2.getByTestId('delete-confirm-input').fill(caseId)
    await expect(p2.getByTestId('delete-confirm-submit')).toBeEnabled()
    await p2.getByTestId('delete-confirm-submit').click()
    await expect(p2.getByTestId('case-row')).toHaveCount(0)
    await expect(fs.stat(caseDir)).rejects.toThrow()

    // --- Keine Netzwerkrequests, keine Renderer-Fehler vor der CSP-Probe ---
    expect(networkRequests.filter((url) => /^https?:/i.test(url))).toEqual([])
    expect(consoleErrors).toEqual([])

    // --- Produktions-CSP blockiert Inline-Skripte und lokale Netzwerk-Fetches ---
    let cspHits = 0
    const cspServer = http.createServer((_req, res) => {
      cspHits += 1
      res.writeHead(200, {
        'Access-Control-Allow-Origin': '*',
        'Content-Type': 'text/plain'
      })
      res.end('ok')
    })
    await new Promise<void>((resolve) => cspServer.listen(0, '127.0.0.1', () => resolve()))
    const address = cspServer.address()
    const port = typeof address === 'object' && address ? address.port : 0
    try {
      const cspProbe = await p2.evaluate(async (probePort) => {
        const w = window as unknown as { __cspProbe?: boolean }
        w.__cspProbe = false
        const script = document.createElement('script')
        script.textContent = 'window.__cspProbe = true'
        document.head.appendChild(script)
        await new Promise((resolve) => setTimeout(resolve, 100))
        const violations: string[] = []
        const onViolation = (event: SecurityPolicyViolationEvent) => {
          violations.push(event.effectiveDirective)
        }
        document.addEventListener('securitypolicyviolation', onViolation)
        let fetchBlocked = false
        try {
          await fetch(`http://127.0.0.1:${probePort}/csp-probe`)
        } catch {
          fetchBlocked = true
        }
        await new Promise((resolve) => setTimeout(resolve, 150))
        document.removeEventListener('securitypolicyviolation', onViolation)
        return { inlineBlocked: w.__cspProbe === false, fetchBlocked, violations }
      }, port)
      expect(cspProbe.inlineBlocked).toBe(true)
      expect(cspProbe.fetchBlocked).toBe(true)
      expect(cspProbe.violations).toContain('connect-src')
      expect(cspHits).toBe(0)
    } finally {
      await new Promise<void>((resolve) => cspServer.close(() => resolve()))
    }

    // --- Navigation zu lokaler Angreifer-Seite wird verweigert (letzter Seitenschritt) ---
    const rendererUrlBefore = p2.url()
    await p2.evaluate((url) => {
      window.location.href = url
    }, pathToFileURL(evilPath).href)
    await p2.waitForTimeout(400)
    expect(p2.url()).toBe(rendererUrlBefore)
    const afterNav = await p2.evaluate(() => ({
      href: window.location.href,
      text: document.body.innerText
    }))
    expect(afterNav.href).toBe(rendererUrlBefore)
    expect(afterNav.href).toContain('/out/renderer/index.html')
    expect(afterNav.text).not.toContain('EVIL-NAVIGATION-TEST')
    expect(afterNav.text).toContain('Fälle')
  } finally {
    await stop().catch(() => undefined)
    await fs.rm(tmpRoot, { recursive: true, force: true }).catch(() => undefined)
  }
})
