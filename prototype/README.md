# Prototyp — klickbar, offline, eine Datei

Öffnen: `index.html` doppelklicken (keine Abhängigkeiten, kein Server nötig).

Was der Prototyp zeigt:

- **Fallansicht „Nachher · IR“** mit den echten Befunden aus
  `C:\code\Ransomeware\IRT-Tools\Auswertung_Gesamt.md`
  (ProxyShell auf EX01, 205 Tage Log-Lücke auf AIDA01, Defender-Historie gelöscht, SRUM).
- **Phasenleiste links** = euer Ablauf pro VM (`Ablauf_pro_VM.md`): A0–A3 Vorbereitung,
  B1–B4 Erkennung (YARA/Loki/THOR), B5 Persistenz offline, B6 Event-Logs (Chainsaw),
  B7 Akira-Suchliste, B8–B9 Hashes/Abbau, Bericht & Freigabe (Gate 0.1).
- **Schritt-Karten** mit Advisor-Modellvorschlag (S/M/L) — Anklicken → rechts erscheint
  die Freigabe-Anfrage mit günstigerer/stärkerer Alternative. „Starten“ ist erst nach
  Freigabe aktiv; dann läuft ein Fortschrittsbalken und ein Eintrag im Audit-Log.
- **VM-Umschalter** AIDA01 / DC01 / DATEV01 / EX01 (Mock, gleiche Findings-Basis).
- **Modus-Umschalter „Vorher · Härtung“**: M365/Exchange härten, AD-Härtung
  (krbtgt/DCSync/ADCS), Backup-Gate (Proxmox/VMware/Hyper-V), dauerhaftes Logging.
- **DSGVO-Hinweise**: „nur lokal“, Fallablage `C:\secops\cases\<fall>\00_scope … 99_log`
  mit SHA-256-Hash je Datei. Das sind Platzhalter — keine echten Daten, keine Produktivverbindung.

## Nächster Schritt (wenn der Prototyp passt)

1. Echte Backend-Anbindung: lokale API (Python/FastAPI oder Node), die die
   PowerShell-/govc-Befehle aus `Ablauf_pro_VM.md` ausführt — aber nur gegen
   offline gemountete Images, nie gegen Live-VMs.
2. Proxmox-Pilot: QEMU-Gastagent/`qm`-API read-only, Scan-VM mit Hardening (A0).
3. Kuratierte Skills pro Phase laden (Anthropic-SecOps + CTF-Techniken), nicht alle 830.
4. Fallordner-Schema + Audit-Log + Bericht-Generator (Markdown → PDF wie heute).
