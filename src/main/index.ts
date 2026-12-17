import { app, BrowserWindow, Menu, session } from 'electron'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { registerIpcHandlers, createCaseManager } from './ipc'
import type { CaseManager } from '../core/case-manager'

const DEFAULT_CASES_DIR = 'C:\\sec-ops\\cases'

const userDataOverride = process.env.SECOPS_USER_DATA_DIR
if (userDataOverride && userDataOverride.trim().length > 0) {
  app.setPath('userData', resolve(userDataOverride))
}

app.commandLine.appendSwitch('disable-background-networking')
app.commandLine.appendSwitch('disable-component-update')

const gotSingleInstanceLock = app.requestSingleInstanceLock()
if (!gotSingleInstanceLock) {
  app.quit()
}

let mainWindow: BrowserWindow | null = null
let caseManager: CaseManager | null = null
let quitting = false

const devUrl = process.env.ELECTRON_RENDERER_URL
const isDev = Boolean(devUrl)
const rendererHtmlPath = join(__dirname, '../renderer/index.html')
const rendererFileUrl = pathToFileURL(rendererHtmlPath).href

function buildCsp(): string {
  if (isDev) {
    return [
      "default-src 'self' http://localhost:* ws://localhost:*",
      "script-src 'self' 'unsafe-inline' http://localhost:*",
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data:",
      "font-src 'self' data:",
      "connect-src 'self' http://localhost:* ws://localhost:*",
      "base-uri 'none'",
      "form-action 'none'",
      "frame-ancestors 'none'"
    ].join('; ')
  }
  return [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'"
  ].join('; ')
}

function isAllowedNavigationUrl(url: string): boolean {
  if (isDev) {
    if (!devUrl) return false
    try {
      const target = new URL(url)
      const allowed = new URL(devUrl)
      return target.origin === allowed.origin && target.pathname === allowed.pathname
    } catch {
      return false
    }
  }
  // Produktion: exakt die gebündelte Renderer-HTML; jede andere file:-URL
  // (auch lokale Angreifer-Seiten) wird verworfen, damit das Preload nicht an
  // fremde Inhalte gelangt.
  return url === rendererFileUrl
}

function createWindow(): void {
  mainWindow = new BrowserWindow({
    width: 1440,
    height: 920,
    minWidth: 1024,
    minHeight: 680,
    show: false,
    backgroundColor: '#06111f',
    title: 'SEC-OPS Harness',
    autoHideMenuBar: true,
    webPreferences: {
      preload: join(__dirname, '../preload/index.js'),
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
      nodeIntegrationInWorker: false,
      webSecurity: true,
      spellcheck: false,
      devTools: isDev
    }
  })

  mainWindow.once('ready-to-show', () => {
    mainWindow?.show()
  })

  mainWindow.on('closed', () => {
    mainWindow = null
  })

  mainWindow.webContents.setWindowOpenHandler(() => ({ action: 'deny' }))
  mainWindow.webContents.on('will-navigate', (event, url) => {
    if (!isAllowedNavigationUrl(url)) {
      event.preventDefault()
    }
  })
  mainWindow.webContents.on('will-redirect', (event, url) => {
    if (!isAllowedNavigationUrl(url)) {
      event.preventDefault()
    }
  })
  mainWindow.webContents.on('will-attach-webview', (event) => {
    event.preventDefault()
  })

  if (isDev && devUrl) {
    void mainWindow.loadURL(devUrl)
  } else {
    void mainWindow.loadFile(rendererHtmlPath)
  }
}

function configureSession(): void {
  const ses = session.defaultSession
  ses.setPermissionRequestHandler((_webContents, _permission, callback) => callback(false))
  ses.setPermissionCheckHandler(() => false)
  ses.webRequest.onHeadersReceived((details, callback) => {
    const responseHeaders = { ...(details.responseHeaders ?? {}) }
    responseHeaders['Content-Security-Policy'] = [buildCsp()]
    callback({ responseHeaders })
  })
}

if (gotSingleInstanceLock) {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore()
      mainWindow.focus()
    }
  })

  app.on('web-contents-created', (_event, contents) => {
    contents.setWindowOpenHandler(() => ({ action: 'deny' }))
    contents.on('will-navigate', (event, url) => {
      if (!isAllowedNavigationUrl(url)) {
        event.preventDefault()
      }
    })
    contents.on('will-redirect', (event, url) => {
      if (!isAllowedNavigationUrl(url)) {
        event.preventDefault()
      }
    })
  })

  app.whenReady().then(() => {
    // Kein Standardmenü: entfernt Reload-/DevTools-/Zoom-Shortcuts aus dem Produkt.
    Menu.setApplicationMenu(null)
    configureSession()
    const casesDir =
      process.env.SECOPS_CASES_DIR && process.env.SECOPS_CASES_DIR.trim().length > 0
        ? resolve(process.env.SECOPS_CASES_DIR)
        : DEFAULT_CASES_DIR
    caseManager = createCaseManager(casesDir)
    registerIpcHandlers({
      manager: caseManager,
      getWindow: () => mainWindow
    })
    createWindow()

    app.on('activate', () => {
      if (BrowserWindow.getAllWindows().length === 0) createWindow()
    })
  })

  app.on('window-all-closed', () => {
    app.quit()
  })

  app.on('before-quit', (event) => {
    if (quitting || !caseManager) return
    if (caseManager.getActiveCaseId() === null) return
    event.preventDefault()
    quitting = true
    void caseManager
      .lock()
      .catch(() => undefined)
      .finally(() => {
        app.quit()
      })
  })
}
