import type { SkillDoc } from './types'

/**
 * Statische, versionierte In-App-Runbooks und Skill-Beschreibungen.
 * Bewusst ohne Falldaten und ohne Kundendaten aus dem Prototyp.
 */
export const SKILL_DOCS: readonly SkillDoc[] = [
  {
    id: 'gate-0',
    title: 'Gate 0 — Scope & Backup vor Erstzugriff',
    category: 'runbook',
    summary: 'Pflichtangaben, Entscheidungswerte und Auflagen für das Gate 0.',
    content: `# Gate 0 — Scope & Backup vor Erstzugriff

Gate 0 entscheidet, ob und unter welchen Auflagen die weiteren Schritte der
Incident-Response freigegeben werden. Ohne dokumentierte Entscheidung bleiben
abhängige IR-Schritte blockiert.

## Pflichtangaben

- **Scope / Auftrag:** Welche Systeme, Images und Zeiträume sind umfasst?
- **Auftraggeber / Freigabe:** Wer hat den Auftrag schriftlich erteilt?
- **Schriftliche Freigabe bestätigt:** Ja/Nein.
- **Backup vor Erstzugriff:** Ja / Nein / Unbekannt.

Nachweis-Referenzen zu Freigabe und Backup sind empfohlen und werden in der Fallakte
dokumentiert, sind in Scheibe 1 aber nicht als Pflichtfeld erzwungen.

Ändert sich das Formular nach einer Entscheidung, wird die Entscheidung ungültig
(zurück auf „offen“) und offene Freigaben abhängiger Schritte werden widerrufen.
Eine neue Gate-0-Entscheidung widerruft ebenfalls offene Freigaben abhängiger Schritte.

## Entscheidungswerte

- **Freigegeben:** Voraussetzungen erfüllt.
- **Freigegeben mit Auflagen:** Insbesondere wenn das Backup nicht belegt ist,
  muss die Auflage (z. B. nur gescannte Wiederherstellung, Backup-Prüfung vor
  Restore) schriftlich dokumentiert sein.
- **Abgelehnt:** Begründung ist Pflicht; abhängige Schritte bleiben blockiert.

Jede Entscheidung und jede spätere Änderung wird im Audit-Log protokolliert.
Die Härtung (Vorher-Modus) ist nicht von Gate 0 abhängig.`,
  },
  {
    id: 'ir-runbook',
    title: 'IR-Runbook — Ablauf pro VM (A0–B9)',
    category: 'runbook',
    summary: 'Offline-IR-Ablauf: Vorbereitung, Erkennung, Persistenz, Logs, Hashes und Abbau.',
    content: `# IR-Runbook — Ablauf pro VM (offline)

Grundsatz: Prüfung nur gegen offline gemountete Images, nie gegen laufende
Produktivsysteme. Read-only ist der Standard. Jeder Schritt wird erst nach
ausdrücklicher Freigabe gestartet und im Audit-Log erfasst.

## Vorbereitung

- **A0 Scan-VM härten:** Offline-Policy, Automount aus, Autorun deaktiviert, Dienste aus.
- **A1 Mount verifizieren:** Unabhängiger, nicht-persistenter read-only-Mount; sonst Variante B.
- **A2 YARA-Kompilat bauen:** Regelstand, Kompilat-Hash und Parameter protokollieren.
- **A3 Loki signaturfähig machen:** Regeln vor dem Lauf bereitstellen, sonst drohen stille Leerläufe.

## Durchlauf pro VM (VM bleibt bis nach B5 ausgeschaltet)

- **B1 YARA-Scan:** Metadaten/Score aktivieren, Größenlimits beachten, stderr getrennt erfassen.
- **B2 Fehlerprotokoll auswerten:** MAX_PATH-/ACL-Lücken sind Abdeckungslücken und gehören in den Bericht.
- **B3 Loki:** Mit passenden Optionen und Pflicht-Logdatei.
- **B4 THOR Lite:** Pfadparameter zwingend setzen, damit das Image und nicht die Workstation gescannt wird.
- **B5 Persistenz offline:** Hive-Kopien inklusive .LOG-Dateien; Autoruns nur bei Variante B.
- **B6 Event-Logs & Artefakte:** Chainsaw hunt/gaps/shimcache/srum mit Sigma-Regeln.
- **B7 Suchliste:** sigcheck, streams (niemals destruktive Optionen), Chainsaw-Suche.
- **B8 Hashes & Protokoll:** vollständige Hashliste, geladene Hives entladen.
- **B9 Abbau:** Quell-Hash vergleichen, Mount sauber entfernen, Quellen erhalten.

## Bericht

Abdeckung, Varianten (A/B), Log-Lücken und offene Punkte gehören in den Bericht.
„Keine Funde“ ist nur mit belegter Abdeckung eine Aussage.

Hinweis: In Scheibe 1 sind die Tool-Schritte als „Plugin folgt“ markiert und
nicht ausführbar. Die echte Tool-Anbindung folgt in einer späteren Scheibe.`,
  },
  {
    id: 'hardening-runbook',
    title: 'Härtungs-Runbook (Vorher) — H1 bis H4',
    category: 'runbook',
    summary: 'M365/Exchange, AD-Härtung, Backup-Gate und dauerhaftes Logging.',
    content: `# Härtungs-Runbook (Vorher)

Ziel: Angriffsfläche verkleinern und die Wiederherstellbarkeit belegen, bevor
ein Vorfall eintritt. Jeder Check braucht einen Nachweis; Ergebnisse landen in
derselben Fallakte.

- **H1 M365/Exchange:** Externe Angriffsflächen schließen, Updates, IIS-Logs,
  Hybrid-Trust und Conditional Access prüfen.
- **H2 AD-Härtung:** krbtgt-, DCSync- und ADCS-Pfade prüfen; Offline-Backup und
  Wiederherstellungsreihenfolge dokumentieren.
- **H3 Backup-Gate:** Backup-Stand vor dem Erstzugriff belegen; nur eine
  verifizierte, gescannte Wiederherstellung freigeben.
- **H4 Logging & Detection:** Audit-Policy, Log-Rotation, dauerhafte
  Sigma-/Chainsaw-Regeln und aktueller YARA-Regelstand.

Hinweis: Die Härtungs-Checks sind in Scheibe 1 als „Plugin folgt“ gelistet.
Die echte Ausführung read-only-fähiger Plugins folgt in Scheibe 2.`,
  },
  {
    id: 'evidence',
    title: 'Evidence — Import, Hash und Export',
    category: 'runbook',
    summary: 'Wie Evidence verschlüsselt kopiert, gehasht, geprüft und exportiert wird.',
    content: `# Evidence — Umgang mit Beweismitteln

- **Import:** Jede Datei wird vollständig in den Fallordner kopiert und dabei
  chunkweise mit AES-256-GCM verschlüsselt. Der SHA-256-Hash wird über den
  Klartext gebildet und in der verschlüsselten Falldatenbank gespeichert.
- **Keine Referenzen:** Originale werden nicht nur verlinkt. Der Quellpfad
  bleibt unverändert; der Fall enthält eine verschlüsselte Kopie.
- **Beweiskette:** Import und Export werden im Audit-Log erfasst. Die
  Evidence-Verifikation prüft Hash und Größe und zeigt das Ergebnis in der UI an;
  sie schreibt in Scheibe 1 keinen eigenen Audit-Eintrag.
- **Export:** Nur nach ausdrücklicher Aktion. Exporte sind Klartext außerhalb
  des Fallordners und müssen geschützt werden. Vor der Ausgabe wird der Hash
  erneut geprüft.
- **Integrität:** Eine beschädigte oder manipulierte verschlüsselte Datei wird
  erkannt; der Export wird dann abgebrochen.

Der Fallschlüssel wird pro Fall zufällig erzeugt, mit der Passphrase (Argon2id)
und einem einmalig angezeigten Recovery-Key gewrappt. Optional kann der
Schlüssel zusätzlich per Windows-DPAPI geschützt werden. Geht der Fallordner
verloren, sind die Daten ohne Sicherung nicht wiederherstellbar.`,
  },
  {
    id: 'advisor-skills',
    title: 'Skills & Advisor — Leitplanken',
    category: 'skill',
    summary: 'Rollenbild: Advisor plant und prüft, Werkzeuge liefern Fakten, Mensch gibt frei.',
    content: `# Skills & Advisor — Leitplanken

- **Werkzeuge liefern Fakten, das Modell korreliert.** Ein Modell-Bericht ist
  nie ein Beweis; Hashlisten, Exit-Codes und Abdeckung sind die Belege.
- **Mensch gibt frei.** Jede Teilaufgabe wird vor dem Start explizit
  freigegeben; destruktive Schritte nie automatisch.
- **Kuratierte Skills pro Phase** statt ungeprüfter Massenladung. Diese
  Runbooks sind die statische Grundlage.
- **Kein Datenabfluss ohne Entscheidung.** Die LLM-/Advisor-Anbindung ist in
  Scheibe 1 bewusst nicht konfiguriert. Anbieter, Modell, erlaubte Datenflüsse
  und Rechtsgrundlage müssen vor einer Anbindung festgelegt werden.
- **Vertrauensgrenze Schlüssel:** Wer den Fallschlüssel besitzt, kann die lokale
  Audit-Kette neu berechnen. Schutz gegen Manipulation ohne Schlüssel ist die
  HMAC-/Trigger-Kette; Rollback/Tail-Kürzung erkennt nur ein extern verwahrter
  Audit-Anker.

In Scheibe 1 stehen die statischen Runbooks und die Workflow-Engine bereit;
Agent-Skills und Modellwahl folgen in Scheibe 2.`,
  }
] as const

export function listSkillDocs(): SkillDoc[] {
  return SKILL_DOCS.map((doc) => ({ ...doc }))
}
