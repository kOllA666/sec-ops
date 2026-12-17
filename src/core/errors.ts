/**
 * Fehlerklasse der Core-Schicht. Codes sind stabil und werden von der IPC-Schicht
 * unverändert an die Oberfläche weitergereicht. Meldungen dürfen niemals
 * Geheimnisse oder vollständige Dateipfade enthalten.
 */
export class CoreError extends Error {
  readonly code: string

  constructor(code: string, message: string) {
    super(message)
    this.name = 'CoreError'
    this.code = code
  }
}
