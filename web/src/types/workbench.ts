export type GateType = "prior_auth" | "allocation" | "phi_integrity";
export type ActiveView = "review" | "findings" | "record";
export type DeploymentMode = "local" | "hosted";
export type VerdictCode = "ALLOW" | "HOLD" | "BLOCK";

export interface CuratedScenario {
  id: string;
  gate: GateType;
  workflow_label: string;
  title: string;
  summary: string;
  expected_verdict: VerdictCode;
  expected_verdict_label: string;
  statutory_anchors: string[];
  sample_text: string;
  supports_remediation: boolean;
}

export interface BootPayload {
  token: string;
  deploymentMode: DeploymentMode;
  mode: "local" | "keyed";
  vertical: string;
  version: string;
  nonDiagnosticNotice: string;
  scenarios: CuratedScenario[];
  publicOrigin?: string;
  clerkPublishableKey?: string;
  clerkFrontendApiUrl?: string;
}

export interface PhiFindingItem {
  category: string;
  source: string;
  field_path: string | null;
}

export interface PhiFirewallSummary {
  blocked: boolean;
  categories: string[];
  category_labels: string[];
  findings: PhiFindingItem[];
}

export interface PractitionerIssue {
  id: string;
  priority: number;
  severity: "block" | "review" | "info";
  category: string;
  title: string;
  what_is_wrong: string;
  what_to_do_next: string;
  statutory_anchors: string[];
}

export interface PrecheckResponse {
  vertical: string;
  verdict: VerdictCode;
  verdict_label: string;
  has_phi: boolean;
  phi_categories: string[];
  phi_category_labels: string[];
  phi_findings: PhiFindingItem[];
  recommended_action: string;
  issues: PractitionerIssue[];
  non_diagnostic_notice: string;
}

export interface EnterpriseCta {
  label: string;
  url: string;
  contact: string;
  message: string;
}

export interface UsageResponse {
  vertical?: string;
  mode?: string;
  used: number;
  limit: number;
  remaining: number;
  period_utc: string;
  reset_at_utc: string;
  quota_exceeded: boolean;
  tier: string;
  enterprise_cta: EnterpriseCta;
  non_diagnostic_notice?: string;
}

export interface CertificateEnvelope {
  id: string | null;
  kid: string | null;
  signature: string | null;
  canonical_payload: string | null;
  timestamp: string | null;
  schema_version: string;
}

export interface RepairTraceStep {
  step: number;
  phase: string;
  verdict: VerdictCode;
  verdict_label: string;
  finding_title: string;
  steering: string;
  receipt_id: string | null;
  receipt_verified: boolean;
  statutory_anchors: string[];
}

export interface RepairTrace {
  run_id: string;
  status: string;
  turns: number;
  repair_loops: number;
  final_message: string;
  steps: RepairTraceStep[];
  checkpoints: Array<{
    seq: number;
    state_hash: string;
    action_hash: string;
    receipt_id: string | null;
    created_at: string;
  }>;
}

export interface EvaluateResponse {
  request_id: string;
  gate: GateType;
  scenario_id: string | null;
  mode: string;
  verdict: VerdictCode;
  verdict_label: string;
  blocked_pre_cloud: boolean;
  executed: boolean;
  reason: string | null;
  steering: string | null;
  findings: string[];
  statutory_anchors: string[];
  receipt_id: string | null;
  payload_hash: string | null;
  receipt_verified: boolean;
  certificate: CertificateEnvelope | null;
  journal_seq: number | null;
  phi_firewall: PhiFirewallSummary;
  issues: PractitionerIssue[];
  repair_trace: RepairTrace | null;
  compliance_stamp: string;
  usage: UsageResponse;
  non_diagnostic_notice: string;
}

export interface AuditEntry {
  seq: number;
  ts: string | null;
  component: string | null;
  outcome: string | null;
  verdict_label: string;
  request_id: string | null;
  finding_titles: string[];
  receipt_id: string | null;
  payload_hash: string | null;
  entry_hash: string;
  prev_hash: string;
  statutory_anchors: string[];
  signature_status: "verified" | "failed" | "not_applicable";
  signature_reason: string | null;
}

export interface AuditResponse {
  vertical: string;
  mode: string;
  chain: {
    valid: boolean;
    entry_count: number;
    head_hash: string;
    problems: string[];
    verified_receipts: number;
  };
  entries: AuditEntry[];
  non_diagnostic_notice: string;
}

export interface ShadowCard {
  rank: number;
  finding: string;
  finding_title: string;
  occurrences: number;
  distinct_classes: number;
  layers: number[];
  tools: string[];
  statutory_anchors: string[];
  steering_directive: string | null;
}

export interface ShadowReportResponse {
  vertical: string;
  mode: string;
  report: {
    title: string;
    totals: {
      distinct_classes: number;
      occurrences: number;
    };
    by_layer: {
      layer_1_local_holds: { distinct_classes: number; occurrences: number };
      layer_2_live_blocks: { distinct_classes: number; occurrences: number };
    };
  };
  cards: ShadowCard[];
  non_diagnostic_notice: string;
}

export interface ClerkSessionLike {
  getToken: (options?: { skipCache?: boolean }) => Promise<string | null>;
}

export interface ClerkRuntimeLike {
  loaded?: boolean;
  session?: ClerkSessionLike | null;
  load: (options?: { ui?: { ClerkUI?: unknown } }) => Promise<void>;
  handleRedirectCallback?: (options?: Record<string, unknown>) => Promise<void>;
  openSignIn: (options?: Record<string, unknown>) => void;
  mountSignIn?: (el: HTMLElement, options?: Record<string, unknown>) => void;
  signOut: () => Promise<void>;
  addListener?: (cb: (state: { session?: ClerkSessionLike | null }) => void) => () => void;
}

declare global {
  interface Window {
    __WORKBENCH_BOOT__?: BootPayload;
    Clerk?: ClerkRuntimeLike;
    __internal_ClerkUICtor?: unknown;
  }
}
