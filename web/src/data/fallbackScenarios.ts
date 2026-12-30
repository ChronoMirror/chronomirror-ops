import type { CuratedScenario } from "../types/workbench";

export const NON_DIAGNOSTIC_FALLBACK =
  "Non-diagnostic healthcare operations and compliance pre-check. " +
  "Do not paste identifiable patient PHI on the Evaluation tier; " +
  "automated Safe Harbor screening blocks raw PHI before cloud transmission.";

export const FALLBACK_SCENARIOS: CuratedScenario[] = [
  {
    id: "pa_algorithm_only_denial",
    gate: "prior_auth",
    workflow_label: "Prior Authorization Review",
    title: "Algorithm-Only Adverse Denial",
    summary:
      "Automated utilization scoring recommends denying outpatient imaging without individualized clinician sign-off.",
    expected_verdict: "HOLD",
    expected_verdict_label: "Clinician Review Required",
    statutory_anchors: ["CA SB 1120", "42 CFR 422.101", "42 CFR 422.566", "42 CFR 438.210"],
    sample_text:
      "Case Packet PA-4018 | Service Request: CPT 72148 Outpatient Lumbar Imaging.\n\n" +
      "Proposed Action: Adverse medical-necessity denial generated solely from automated utilization group scoring thresholds during Q2 2026 batch screening.\n\n" +
      "Review Status: No individualized clinical history manifest attached, no written clinician rationale recorded, and no licensed clinician attestation on file.",
    supports_remediation: true,
  },
];
