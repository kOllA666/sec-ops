import type {
  StepCapability,
  StepKind,
  WorkflowMode
} from '../shared/types'
import { canonicalJson, sha256Hex } from './canonical'

export const WORKFLOW_VERSION = '2026.1'

export interface WorkflowStepDefinition {
  id: string
  phaseId: string
  title: string
  description: string
  tool: string
  capability: StepCapability
  kind: StepKind
  approvalRequired: boolean
  requiresGate: boolean
  allowNotApplicable: boolean
  runbookId: string | null
}

export interface WorkflowPhaseDefinition {
  id: string
  title: string
  subtitle: string
  steps: WorkflowStepDefinition[]
}

export interface WorkflowDefinition {
  mode: WorkflowMode
  title: string
  version: string
  phases: WorkflowPhaseDefinition[]
}

export interface WorkflowDefinitionSnapshot {
  ir: WorkflowDefinition
  hardening: WorkflowDefinition
}

function step(
  phaseId: string,
  id: string,
  title: string,
  description: string,
  tool: string,
  overrides: Partial<
    Pick<
      WorkflowStepDefinition,
      'capability' | 'kind' | 'approvalRequired' | 'requiresGate' | 'allowNotApplicable' | 'runbookId'
    >
  > = {}
): WorkflowStepDefinition {
  return {
    id,
    phaseId,
    title,
    description,
    tool,
    capability: overrides.capability ?? 'planned',
    kind: overrides.kind ?? 'tool',
    approvalRequired: overrides.approvalRequired ?? true,
    requiresGate: overrides.requiresGate ?? true,
    allowNotApplicable: overrides.allowNotApplicable ?? false,
    runbookId: overrides.runbookId ?? 'ir-runbook'
  }
}

const IR_PHASES: WorkflowPhaseDefinition[] = [
  {
    id: 'case',
    title: 'Fallakte & Beweise',
    subtitle: 'E1–E2',
    steps: [
      step(
        'case',
        'E1',
        'Evidence importieren & hashen',
        'Ausgewählte Dateien verschlüsselt in die Fallakte importieren und SHA-256 über den Klartext bilden.',
        'Dateiauswahl',
        {
          capability: 'builtin',
          kind: 'evidence_import',
          approvalRequired: true,
          requiresGate: false,
          runbookId: 'evidence'
        }
      ),
      step(
        'case',
        'E2',
        'Audit-Log verifizieren',
        'Hashkette des Audit-Logs lückenlos prüfen und die Verifikation im Audit-Log festhalten.',
        'Audit-Log',
        {
          capability: 'builtin',
          kind: 'audit_verify',
          approvalRequired: true,
          requiresGate: false,
          runbookId: 'evidence'
        }
      )
    ]
  },
  {
    id: 'scope',
    title: '0 · Scope & Freigabe',
    subtitle: 'Gate 0',
    steps: [
      step(
        'scope',
        'G0',
        'Gate 0 — Scope, Freigabe & Backup vor Erstzugriff',
        'Scope, schriftliche Freigabe und Backup-Stand vor dem Erstzugriff dokumentieren und entscheiden.',
        'Gate 0',
        {
          capability: 'builtin',
          kind: 'gate',
          approvalRequired: false,
          requiresGate: false,
          runbookId: 'gate-0'
        }
      )
    ]
  },
  {
    id: 'prep',
    title: 'A · Vorbereitung',
    subtitle: 'A0–A3',
    steps: [
      step(
        'prep',
        'A0',
        'Scan-VM härten',
        'Offline-Policy setzen, Automount deaktivieren, Autorun abschalten und nicht benötigte Dienste beenden.',
        'diskpart / PowerShell'
      ),
      step(
        'prep',
        'A1',
        'Mount verifizieren (read-only)',
        'Unabhängigen, nicht-persistenten read-only-Mount prüfen; andernfalls Variante B wählen.',
        'govc / diskpart'
      ),
      step(
        'prep',
        'A2',
        'YARA-Kompilat bauen',
        'Regelstand kompilieren und Kompilat-Hash sowie Parameter im Protokoll festhalten.',
        'yarac'
      ),
      step(
        'prep',
        'A3',
        'Loki signaturfähig machen',
        'Regeln vor dem Lauf bereitstellen und prüfen, dass Loki nicht ohne Regeln startet.',
        'Loki'
      )
    ]
  },
  {
    id: 'detect',
    title: 'B1–B4 · Erkennung',
    subtitle: 'YARA · Loki · THOR',
    steps: [
      step(
        'detect',
        'B1',
        'YARA-Scan',
        'Mount mit vollständigem Regelsatz scannen, Metadaten aktivieren, Größenlimits beachten und stderr getrennt erfassen.',
        'yara'
      ),
      step(
        'detect',
        'B2',
        'Fehlerprotokoll auswerten',
        'Fehlerprotokoll auf MAX_PATH- und ACL-Lücken prüfen und als Abdeckungslücken dokumentieren.',
        'Protokollauswertung'
      ),
      step(
        'detect',
        'B3',
        'Loki',
        'Loki mit passenden Optionen und Pflicht-Logdatei gegen das Image ausführen.',
        'loki'
      ),
      step(
        'detect',
        'B4',
        'THOR Lite',
        'THOR Lite mit Pfadparameter ausführen, damit das Image und nicht die Workstation gescannt wird.',
        'thor-lite'
      )
    ]
  },
  {
    id: 'persist',
    title: 'B5 · Persistenz offline',
    subtitle: 'Hives · Autoruns',
    steps: [
      step(
        'persist',
        'B5a',
        'Persistenz offline — Hive-Kopien',
        'Persistenz-Hives inklusive .LOG-Dateien kopieren, auswerten und geladene Hives anschließend entladen.',
        'reg / Hive-Parser',
        { allowNotApplicable: false }
      ),
      step(
        'persist',
        'B5b',
        'autorunsc — nur Variante B',
        'Autoruns ausschließlich bei Variante B (schreibbarer Mount) erfassen und dokumentieren.',
        'autorunsc',
        { allowNotApplicable: true }
      )
    ]
  },
  {
    id: 'logs',
    title: 'B6 · Event-Logs',
    subtitle: 'Chainsaw · Sigma',
    steps: [
      step(
        'logs',
        'B6',
        'Chainsaw hunt, gaps, shimcache & srum',
        'Event-Logs und Artefakte mit Chainsaw und Sigma-Regeln auswerten sowie Lücken und Timeline ableiten.',
        'chainsaw'
      )
    ]
  },
  {
    id: 'hunt',
    title: 'B7 · Suchliste',
    subtitle: 'sigcheck · streams · Chainsaw',
    steps: [
      step(
        'hunt',
        'B7',
        'Suchliste prüfen (sigcheck, streams, Chainsaw)',
        'Suchliste mit sigcheck, streams (nicht destruktiv) und Chainsaw-Suche prüfen.',
        'sigcheck / streams / chainsaw'
      )
    ]
  },
  {
    id: 'hash',
    title: 'B8–B9 · Hashes & Abbau',
    subtitle: 'Beweiskette',
    steps: [
      step(
        'hash',
        'B8',
        'Hashes & Protokoll',
        'Vollständige SHA-256-Hashliste erstellen und geladene Hives vorher entladen.',
        'Get-FileHash'
      ),
      step(
        'hash',
        'B9',
        'Abbau & Quell-Hash vergleichen',
        'Quell-Hash vergleichen, Mount sauber entfernen und Quellen unverändert erhalten.',
        'govc'
      )
    ]
  },
  {
    id: 'report',
    title: 'Bericht & Freigabe',
    subtitle: 'Markdown-Export',
    steps: [
      step(
        'report',
        'R',
        'Bericht erstellen & exportieren',
        'Bericht aus dem aktuellen Fallstand als Markdown exportieren und den Export im Audit-Log festhalten.',
        'Markdown-Export',
        {
          capability: 'builtin',
          kind: 'report_export',
          approvalRequired: true,
          requiresGate: true,
          runbookId: 'ir-runbook'
        }
      )
    ]
  }
]

const HARDENING_PHASES: WorkflowPhaseDefinition[] = [
  {
    id: 'hard',
    title: 'H · Härtung',
    subtitle: 'H1–H4',
    steps: [
      step(
        'hard',
        'H1',
        'M365/Exchange härten',
        'Externe Angriffsflächen schließen, Updates, IIS-Logs, Hybrid-Trust und Conditional Access prüfen.',
        'Checklisten / Graph (read-only)',
        {
          requiresGate: false,
          runbookId: 'hardening-runbook'
        }
      ),
      step(
        'hard',
        'H2',
        'AD-Härtung',
        'krbtgt-, DCSync- und ADCS-Pfade prüfen sowie Offline-Backup und Wiederherstellungsreihenfolge dokumentieren.',
        'dsamain / ntdsutil',
        {
          requiresGate: false,
          runbookId: 'hardening-runbook'
        }
      ),
      step(
        'hard',
        'H3',
        'Backup-Gate',
        'Backup-Stand vor Erstzugriff belegen; nur eine verifizierte, gescannte Wiederherstellung freigeben.',
        'Hypervisor / Backup',
        {
          requiresGate: false,
          runbookId: 'hardening-runbook'
        }
      ),
      step(
        'hard',
        'H4',
        'Logging & Detection',
        'Audit-Policy, Log-Rotation, dauerhafte Sigma-/Chainsaw-Regeln und aktuellen YARA-Regelstand prüfen.',
        'Chainsaw / Sigma / YARA',
        {
          requiresGate: false,
          runbookId: 'hardening-runbook'
        }
      )
    ]
  },
  {
    id: 'report',
    title: 'Bericht',
    subtitle: 'Härtungsbericht',
    steps: [
      step(
        'report',
        'HR',
        'Härtungsbericht erstellen & exportieren',
        'Härtungsbericht aus dem aktuellen Fallstand als Markdown exportieren und den Export im Audit-Log festhalten.',
        'Markdown-Export',
        {
          capability: 'builtin',
          kind: 'report_export',
          approvalRequired: true,
          requiresGate: false,
          runbookId: 'hardening-runbook'
        }
      )
    ]
  }
]

export const WORKFLOW_DEFINITIONS: WorkflowDefinitionSnapshot = {
  ir: {
    mode: 'ir',
    title: 'Nachher · Incident Response',
    version: WORKFLOW_VERSION,
    phases: IR_PHASES
  },
  hardening: {
    mode: 'hardening',
    title: 'Vorher · Härtung',
    version: WORKFLOW_VERSION,
    phases: HARDENING_PHASES
  }
}

export function stepDefinitionHash(stepDef: WorkflowStepDefinition): string {
  return sha256Hex(canonicalJson(stepDef))
}

/** Parameter sind in Scheibe 1 leer; der Hash geht trotzdem verbindlich in Freigaben ein. */
export const STEP_PARAMS_HASH = sha256Hex(canonicalJson({}))

export interface StepLocation {
  step: WorkflowStepDefinition
  workflow: WorkflowDefinition
  phase: WorkflowPhaseDefinition
}

export function findStepDefinition(
  snapshot: WorkflowDefinitionSnapshot,
  stepId: string
): StepLocation | null {
  for (const workflow of [snapshot.ir, snapshot.hardening]) {
    for (const phase of workflow.phases) {
      for (const stepDef of phase.steps) {
        if (stepDef.id === stepId) {
          return { step: stepDef, workflow, phase }
        }
      }
    }
  }
  return null
}
