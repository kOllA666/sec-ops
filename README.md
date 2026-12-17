<p align="center">
  <img src="assets/logo.svg" alt="sec-ops — Security Incident Response Harness" width="720">
</p>

# sec-ops

**Security-Harness für kleine und mittlere Unternehmen:** Kunden *vor* einem Angriff
härten — und *nach* einem Angriff strukturiert wieder aufbauen.

Ein Operator und ein KI-Agent führen jeden Fall gemeinsam durch. Das stärkste Modell
(**Advisor**) plant, zerlegt die Arbeit und prüft die Ergebnisse; die Ausführung
übernehmen deterministische Werkzeuge. So bleibt jeder Schritt nachvollziehbar,
beweisbar und DSGVO-konform **lokal auf deiner Maschine**.

> **Status:** Scheibe 1 der Desktop-App ist umgesetzt (Electron/React/TypeScript):
> Fallakte, verschlüsselte Datenhaltung, Audit-Kette, Workflow-Engine, Evidence-Import
> (wiederholbar) und Bericht-Export. Härtungs-Checks (H1–H4), Forensik-Tool-Plugins
> (A0–B9) und die LLM-/Advisor-Anbindung folgen in Scheibe 2/3. Keine Verbindung zu
> Live-Systemen.
>
> **Hinweis zu Prototypdaten:** Der unveränderte, nicht eingecheckte GUI-Prototyp
> unter [prototype/](prototype/README.md) enthält reale Fallmuster (Kundenkürzel,
> Hosts, Befunde) aus einem Ransomware-Fall und ist nicht Teil des Produktbuilds.
> Die App (`src/`) und ihre Tests enthalten keine echten Falldaten (nur synthetische
> Werte); vor einem Commit/Veröffentlichen muss der Prototyp anonymisiert oder aus
> dem Repository genommen werden.

---

## Die zwei Modi

|  | **Vorher · Härtung** | **Nachher · Incident Response** |
| --- | --- | --- |
| Ziel | Angriffsfläche verkleinern, Wiederherstellung vorbereiten | Vorfall aufklären, Schaden begrenzen, sauber wiederherstellen |
| Beispiel | M365-/AD-Härtung, Backup-Gate, Logging aufbauen | Offline-VM-Prüfung, Timeline, IOCs, Bericht |
| Ergebnis | Priorisierte Findings + Maßnahmenplan | Timeline, Beweiskette, Freigabe-/Sanierungsbericht |
| Tempo | geplant, 1–2 Tage pro Kunde | Stunden bis Tage — der Ablauf steht fest |

## Prinzipien

1. **Mensch führt, Agent arbeitet.** Der Advisor plant und prüft; gebaut wird erst
   nach ausdrücklicher Freigabe — pro Teilaufgabe, mit Alternativen.
2. **Werkzeuge liefern Fakten, das Modell korreliert.** YARA, Loki, THOR, Chainsaw
   & Co. erzeugen die Befunde; der Agent bildet daraus Timeline und Bericht.
   Ein „Der Agent sagt sauber“ ist nie ein Beweis.
3. **Read-only ist der Default.** Geprüft wird gegen offline gemountete Images,
   nie gegen laufende Produktivsysteme. Destruktive Schritte (Isolieren, Blockieren,
   Beenden) laufen nur mit menschlicher Freigabe und landen im Audit-Log.
4. **DSGVO-konform lokal.** Ergebnisse, Evidence und Berichte bleiben in einem
   lokalen, verschlüsselten Fallordner mit Audit-HMAC-Kette und SHA-256-Hashes der
   Evidence. Keine Kundendaten an Dritte ohne rechtliche Grundlage
   (AV-Vertrag / Einwilligung).
5. **Advisor spart Tokens.** Mechanische Arbeit geht an kleine, günstige Modelle;
   schwierige Arbeit an starke. Planung und Schlussprüfung bleiben immer beim
   stärksten Modell. (Siehe Skill `advisor`.)

## Ablauf pro VM (offline, aus dem echten IR-Runbook)

```
A0  Scan-VM härten            (san policy=offlineall, NOAUTORUN, Dienste aus)
A1  Mount verifizieren        (independent_nonpersistent, readonly — sonst: Variante B)
A2  YARA-Kompilat bauen       (747 Regeldateien → ~15 MB, Hash ins Protokoll)
A3  Loki signaturfähig machen (sonst läuft Loki ohne Regeln → „keine Funde“)
──── B · Durchlauf pro VM (VM bleibt bis nach B5 ausgeschaltet) ────
B1  YARA-Scan                 (-m Metadaten/Score, -z 100 MB, stderr getrennt)
B2  Fehlerprotokoll auswerten (MAX_PATH / ACL = Abdeckungslücke, gehört in den Bericht)
B3  Loki                      (--intense --noprocscan, Logdatei Pflicht)
B4  THOR Lite                 (ohne -p scannt THOR die Workstation statt des Images!)
B5  Persistenz offline        (Hive-Kopien + .LOG-Dateien; autorunsc nur bei Variante B)
B6  Event-Logs & Artefakte    (Chainsaw: hunt, gaps, shimcache, srum)
B7  Akira-Suchliste           (sigcheck, streams — nie -d!, Chainsaw-Suche --match-any)
B8  Hashes & Protokoll        (vollständige Hashliste, geladene Hives entladen)
B9  Abbau                     (govc -keep — ohne löscht govc die Quell-VMDK)
```

Gate 0 entscheidet über alles Weitere: **Liegt das Backup vor dem Erstzugriff?**
Sonst ist auch eine „sauber“ geprüfte VM wertlos — Persistenz wird mitgesichert
und mit wiederhergestellt.

## Unterstütztes Kundenprofil

- Microsoft 365 (hybrid: Exchange Online + lokal), lokale Active-Directory-Domain
- Hypervisoren: **Proxmox** (Pilot), VMware/ESXi, Hyper-V
- Windows-Server & Clients, Domain Controller, Exchange, ERP-/Fachanwendungen

## Werkzeuge

| Werkzeug | Zweck |
| --- | --- |
| YARA (signature-base, 747 Regeln) | Dateiscan gegen den Mount (B1) |
| Loki + THOR Lite | Unabhängige Zweitmeinung (B3/B4) |
| Chainsaw v2 + Sigma | Event-Logs, RecordID-Lücken, Timeline, SRUM (B6) |
| SysInternals | `autorunsc`, `sigcheck`, `streams` (B5/B7) |
| KAPE + EZ Tools | **Noch zu beschaffen** — strukturierte Artefakt-Sicherung |

In Scheibe 1 sind diese externen Tools noch nicht angebunden; die Schritte A0–B9 und
H1–H4 sind als „Plugin folgt“ sichtbar und nicht ausführbar. Das getestete
Tool-Runner-Fundament (Allowlist, `shell: false`, Umgebungs-Allowlist, Timeout) liegt
in `src/core/tool-runner.ts`.

## Fallordner (lokal, verschlüsselt)

Die Desktop-App legt jeden Fall unter `C:\sec-ops\cases\<fall-uuid>\` an (per
`SECOPS_CASES_DIR` überschreibbar, z. B. für Tests). Der Ordnername ist eine opake
UUID; Kundenname und Titel stehen nur in der verschlüsselten Falldatenbank.

```
cases/<fall-uuid>/
├── meta.json        Schlüssel-Envelope (KDF-Parameter, gewrappte Schlüssel; keine Falldaten)
├── db/              verschlüsselte SQLite-Snapshots (Generationen, AES-256-GCM)
├── blobs/           verschlüsselte Evidence-Dateien (chunked AES-256-GCM)
└── tmp/             kurzlebige Staging-Dateien (werden beim Öffnen bereinigt)
```

In Scheibe 1 liegen Scope/Gate-0, Evidence, Workflow-Zustände, Freigaben, Audit-Log
und Bericht in dieser verschlüsselten Fallakte. Ein eigenes Analyse-/Findings-
Datenmodell (Timeline, IOCs) folgt mit den Forensik-Plugins in Scheibe 3. Klartext
entsteht nur durch einen ausdrücklichen Export (Evidence, Audit-JSON, Bericht als
Markdown) und liegt außerhalb des Fallordners. Ein Export in den Fallordner hinein
wird abgewiesen (inklusive Junction-/Symlink-Prüfung).

## Sicherheitsdesign (Scheibe 1)

- **Verschlüsselung ruhend:** Zufälliger 256-Bit-Fallschlüssel (DEK) pro Fall;
  Passphrase-Slot mit Argon2id (Standard t=3, 64 MiB, p=1), Recovery-Key-Slot
  (32 Byte, Base32, einmalig angezeigt) und optionaler, nur explizit genutzter
  Windows-DPAPI-Slot. Subschlüssel für DB, Audit-HMAC und Evidence-Key-Wrap werden
  per HKDF getrennt.
- **Persistenz:** sql.js (SQLite/WASM) mit authentifizierten, generationsweisen
  Snapshots (neueste Generation + 2 Vorgänger). Eine beschädigte neueste Generation
  wird nicht still übergangen, sondern führt zu einem Fehler mit Hinweis. Werden
  ganze Generationen gelöscht oder auf einen älteren gültigen Stand zurückgesetzt,
  ist das ein Rollback, den nur ein externer Anker erkennt. Ein Lockfile verhindert
  paralleles Öffnen im Regelfall (Best-Effort unter Windows; Rennen beim
  Stale-Cleanup und PID-Wiederverwendung sind nicht vollständig ausgeschlossen).
- **Audit-Log:** append-only Tabelle mit SQLite-Triggern (beim Öffnen auf
  Vollständigkeit geprüft), kanonischem JSON und HMAC-SHA-256-Hashkette. Grenze:
  Die Kette schützt gegen Manipulation ohne Schlüssel. Wer den Fallschlüssel
  besitzt, kann Trigger entfernen und die Kette neu berechnen; Tail-Kürzung oder
  Rollback auf ältere gültige Stände sind ohne externen Anker nicht erkennbar –
  deshalb Audit-Export samt Head-Seq/Head-Hash separat verwahren.
- **Evidence:** Quellen werden vollständig in den Fall kopiert (keine Referenzen),
  chunkweise verschlüsselt (eigener Dateischlüssel pro Datei, AAD mit Case-/
  Evidence-ID, Chunkindex und Final-Flag) und mit SHA-256 über den Klartext
  gehasht. Import und Export werden im Audit-Log erfasst; Verifikationsergebnisse
  zeigt die UI an. Import und Berichtsexport sind nach erneuter Freigabe
  wiederholbar. Symlinks als Quelle werden abgelehnt. Exporte sind Klartext und
  werden vor der Ausgabe erneut geprüft.
- **Freigaben & Gate 0:** Jeder ausführbare Workflow-Schritt braucht eine explizite,
  an Definition-Hash, Parameter-Hash und Workflow-Version gebundene Einmal-Freigabe.
  Geplante Schritte („Plugin folgt“) sind nie ausführbar. Gate 0 blockiert die
  abhängigen IR-Schritte, nicht die Fallakte oder die Härtung. Wird das Gate-0-
  Formular nach einer Entscheidung geändert, wird die Entscheidung ungültig
  („offen“) und offene Freigaben abhängiger Schritte werden widerrufen; dasselbe
  gilt bei jeder Neuentscheidung.
- **Lokaler Betrieb:** Electron mit `contextIsolation`, Renderer-Sandbox,
  deaktiviertem `nodeIntegration`, strikter CSP ohne Netzwerkfreigabe im
  Produktionsbuild, exakt erlaubter Renderer-Navigation (andere `file:`-Ziele und
  Popups werden blockiert), keinem Standardmenü, blockierten Berechtigungen und
  typisierter, validierter IPC. Keine Telemetrie, kein Auto-Update, keine
  Cloud-Verbindung. Renderer-Reload stellt den aktiven Fall wieder her; der
  Recovery-Key bleibt bis zur ausdrücklichen Bestätigung im Main-Prozess und
  erscheint nach Reload erneut.
- **Bewusste Grenzen in Scheibe 1:** Die DB liegt im Klartext im Speicher, solange
  ein Fall entsperrt ist; JS-Speicherzeroisierung ist Best-Effort. Argon2id läuft
  synchron im Main-Prozess (kurze Blockade beim Anlegen/Entsperren möglich).
  Passphrase-Wechsel/Rotation, nachträgliche DPAPI-Slot-Verwaltung und Auto-Lock
  bei Inaktivität fehlen ebenso wie Installer, Code-Signing/Fuses und ASAR-Integrität;
  die App wird über die Entwicklungs-/Preview-Skripte gestartet. Windows-DPAPI ist
  Komfort für dasselbe Windows-Konto/dieselbe Maschine und schützt nicht gegen
  Schadcode im selben Konto. Das Löschen eines Falls entfernt Fallordner und Audit
  endgültig (vorher exportieren); ohne Recovery-Key/Passphrase und ohne Backup des
  gesperrten Fallordners sind die Daten nicht wiederherstellbar (die Blob-Schlüssel
  liegen nur in den DB-Generationen). Backup-Empfehlung: Fallordner im gesperrten
  Zustand vollständig kopieren und die Wiederherstellung einmal testen.
  Verschlüsselung allein ist keine DSGVO-Konformität – Lösch-/Aufbewahrungskonzept,
  TOMs und Backups sind organisatorisch festzulegen. `not_applicable` ist
  implementiert, in Scheibe 1 aber nur für das geplante B5b definiert und daher noch
  nicht über die UI erreichbar. Die Ablehnung von Symlink-Quellen ist per `lstat`
  implementiert; auf Windows ohne Admin-/Developer-Mode-Rechte lässt sich ein
  Datei-Symlink im Test nicht anlegen, daher ist dieser Zweig dort nicht automatisiert
  getestet.

## Skills

Statt 800+ Skills ungeprüft zu laden, wird pro Phase ein **kuratierter Ausschnitt**
genutzt:

- `ctf-forensics` / `ctf-malware` — DFIR- und Malware-Analyse (YARA, Volatility, C2, PE/.NET)
- `ctf-web` / `ctf-osint` — AppSec-Prüfung, DNS-Recon, Threat Intel
- `advisor` — Modellwahl mit Freigabe, Planung und Prüfung
- Defensive SecOps-Skills (Detection, IR, Cloud, Compliance) passend zur Phase

In Scheibe 1 stehen die statischen In-App-Runbooks/Skills unter
`src/shared/runbooks.ts` bereit (Gate 0, IR-Runbook A0–B9, Härtung H1–H4, Evidence,
Advisor-Leitplanken). Die LLM-/Advisor-Anbindung ist bewusst noch nicht konfiguriert:
Anbieter, Modell, erlaubte Datenflüsse und Rechtsgrundlage müssen vor Scheibe 2
festgelegt werden. Agent-Skills inkl. `advisor` folgen dann.

Offensive Fähigkeiten (Exploitation, Pwn) bleiben getrennt im Labor und gehören
nicht in dieses Harness.

## Projektstruktur

```
sec-ops/
├── src/
│   ├── core/            Fallakte, Krypto, verschlüsselte DB, Audit, Workflow, Evidence, Report, Tool-Runner
│   ├── main/            Electron-Hauptprozess, sichere IPC-Handler, DPAPI-Adapter, Dialoge
│   ├── preload/         schmale contextBridge-API (window.secops)
│   ├── renderer/        React-UI (Dark Mode, DNW-Branding, Logo)
│   └── shared/          Typen, IPC-Vertrag, statische Runbooks/Skills
├── tests/
│   ├── unit/            Vitest-Domain-Tests (Krypto, Persistenz, Audit, Workflow, Evidence, Runner)
│   └── e2e/             Playwright-Electron-Durchlauf gegen den Produktionsbuild
├── prototype/           Klickbarer GUI-Prototyp (Referenz mit realen Fallmustern, nicht Teil des Builds)
├── assets/logo.svg      Logo der README
└── README.md
```

## Desktop-App starten

Voraussetzungen: Bun (getestet mit 1.4.5), Node.js (getestet mit 26.8.1), Windows.

```powershell
bun install          # installiert Abhängigkeiten inkl. Electron-Binary (postinstall)
bun run dev          # startet die Electron-App mit Vite-HMR
bun run build        # baut Main, Preload und Renderer nach out/
bun run start        # startet den gebauten Preview-Build
```

Prüfungen (maßgebliche Projektbefehle, unter Windows mit Bun ausgeführt):

```powershell
bun run typecheck    # tsc --noEmit für Node- und Web-Projekt
bun run test:unit    # Vitest (Node-Runtime), Domain-Tests
bun run build        # electron-vite build
bun run test:e2e     # Playwright-Electron gegen out/ (benötigt vorherigen build)
bun run verify       # typecheck + test:unit + build + test:e2e
```

Die App legt Fälle standardmäßig unter `C:\sec-ops\cases` an. Für Tests/Entwicklung
kann der Pfad über `SECOPS_CASES_DIR` überschrieben werden; der Electron-UserData-Pfad
über `SECOPS_USER_DATA_DIR`. App und Tests verwenden keine echten Kundendaten; die
Tests arbeiten mit synthetischen Daten in temporären Ordnern. Zum Prototyp siehe den
Hinweis oben.

## Prototyp starten

`prototype/index.html` doppelklicken — keine Abhängigkeiten, kein Server.
Der Prototyp bildet den echten Ablauf (A0–B9) und Befund-Muster aus einem
Ransomware-Fall ab; diese Datei enthält reale Fallmuster und ist nicht Teil des
Produktbuilds (siehe Hinweis oben).

## Roadmap

- [x] Scheibe 1: Lokale Desktop-App mit Fallakte, verschlüsselter DB, Audit-Kette,
      Workflow-Engine mit gebundenen Freigaben, Evidence-Import/Hash/Export,
      Markdown-Bericht und statischen In-App-Runbooks
- [ ] Scheibe 2: Härtungs-Checks (H1–H4) als read-only Plugins, erste echte
      Tool-Anbindung, LLM-/Advisor-Anbindung (Anbieter, Modell, Datenflüsse und
      Rechtsgrundlage festlegen)
- [ ] Scheibe 3: Forensik-Tool-Plugins (YARA, Loki, THOR, Chainsaw …) — nur gegen
      offline gemountete Images, nie gegen Live-VMs
- [ ] Proxmox-Pilot (read-only Mounts, gehärtete Scan-VM)
- [ ] PDF-Bericht, Installer-Packaging, KAPE + EZ Tools
- [ ] VMware (`govc`) und Hyper-V als weitere Scan-Hosts

## Lizenz

MIT — siehe [LICENSE](LICENSE).
