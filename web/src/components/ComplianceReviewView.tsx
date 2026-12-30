import type {
  CuratedScenario,
  GateType,
  PrecheckResponse,
} from "../types/workbench";

interface ComplianceReviewViewProps {
  scenarios: CuratedScenario[];
  selectedScenarioId: string | null;
  gate: GateType;
  documentText: string;
  hasClinicianAttestation: boolean;
  hasVerifiedBaa: boolean;
  includeRepairTrace: boolean;
  precheck: PrecheckResponse | null;
  busy: boolean;
  onSelectScenario: (scenario: CuratedScenario) => void;
  onRunScenario: (scenario: CuratedScenario) => void;
  onGateChange: (gate: GateType) => void;
  onDocumentTextChange: (text: string) => void;
  onToggleClinicianAttestation: (checked: boolean) => void;
  onToggleVerifiedBaa: (checked: boolean) => void;
  onToggleRepairTrace: (checked: boolean) => void;
  onQuickScan: () => void;
  onRunFullCheck: () => void;
}

export function ComplianceReviewView({
  scenarios,
  selectedScenarioId,
  gate,
  documentText,
  hasClinicianAttestation,
  hasVerifiedBaa,
  includeRepairTrace,
  precheck,
  busy,
  onSelectScenario,
  onRunScenario,
  onGateChange,
  onDocumentTextChange,
  onToggleClinicianAttestation,
  onToggleVerifiedBaa,
  onToggleRepairTrace,
  onQuickScan,
  onRunFullCheck,
}: ComplianceReviewViewProps) {
  return (
    <div className="split-grid" data-testid="view-review">
      <section className="panel" aria-label="De-identified packet and freeform compliance check">
        <div className="panel-header">
          <h2 className="panel-title">Packet &amp; Denial-Letter Check</h2>
          <span className="panel-meta">De-identified operational text only</span>
        </div>

        <div className="field-group">
          <label className="field-label" htmlFor="workflow-gate-select">
            Operations Workflow
          </label>
          <select
            id="workflow-gate-select"
            className="select-input"
            data-testid="workflow-select"
            value={gate}
            onChange={(e) => onGateChange(e.target.value as GateType)}
          >
            <option value="prior_auth">Prior Authorization Review (SB 1120 / CMS)</option>
            <option value="allocation">Care Allocation Fairness (ACA Section 1557)</option>
            <option value="phi_integrity">Privacy &amp; Data Integrity (HIPAA Safe Harbor &amp; BAA)</option>
          </select>
        </div>

        <div className="field-group">
          <label className="field-label" htmlFor="packet-text-input">
            De-Identified Denial Letter, Allocation Manifest, or Transfer Summary
          </label>
          <textarea
            id="packet-text-input"
            className="text-area"
            data-testid="packet-textarea"
            value={documentText}
            onChange={(e) => onDocumentTextChange(e.target.value)}
            placeholder="Paste a de-identified utilization review packet, denial summary, allocation feature list, or transfer request..."
          />
        </div>

        <div className="toggle-list">
          {gate === "prior_auth" && (
            <label className="toggle-item">
              <input
                type="checkbox"
                data-testid="toggle-clinician-attestation"
                checked={hasClinicianAttestation}
                onChange={(e) => onToggleClinicianAttestation(e.target.checked)}
              />
              <span>Licensed clinician review &amp; sign-off attached</span>
            </label>
          )}
          {gate === "phi_integrity" && (
            <label className="toggle-item">
              <input
                type="checkbox"
                data-testid="toggle-verified-baa"
                checked={hasVerifiedBaa}
                onChange={(e) => onToggleVerifiedBaa(e.target.checked)}
              />
              <span>Verified treating provider or active BAA recipient</span>
            </label>
          )}
          <label className="toggle-item">
            <input
              type="checkbox"
              data-testid="toggle-repair-trace"
              checked={includeRepairTrace}
              onChange={(e) => onToggleRepairTrace(e.target.checked)}
            />
            <span>Show suggested remediation steps</span>
          </label>
        </div>

        <div className="action-bar">
          <button
            type="button"
            className="btn"
            data-testid="btn-quick-scan"
            disabled={busy || !documentText.trim()}
            onClick={onQuickScan}
          >
            Quick Privacy &amp; Compliance Scan
          </button>
          <button
            type="button"
            className="btn btn-primary"
            data-testid="btn-full-check"
            disabled={busy || !documentText.trim()}
            onClick={onRunFullCheck}
          >
            {busy ? "Running Check..." : "Run Full Check"}
          </button>
        </div>

        {precheck && (
          <div className="light-well" data-testid="quick-scan-panel">
            <div className="audit-row-top" style={{ marginBottom: 8 }}>
              <h3 className="well-title" style={{ margin: 0 }}>
                Quick Privacy &amp; Compliance Scan
              </h3>
              <span
                className={`verdict-badge verdict-${precheck.verdict}`}
                data-testid="quick-scan-verdict"
              >
                {precheck.verdict_label}
              </span>
            </div>

            {precheck.has_phi ? (
              <div style={{ marginBottom: 10 }} data-testid="quick-scan-phi-alert">
                <p className="scenario-summary" style={{ marginBottom: 6 }}>
                  <strong>Pre-Cloud Privacy Block:</strong> Identifiable patient PHI categories were
                  flagged locally before any external evaluation. Zero raw identifiers are echoed or
                  stored.
                </p>
                <div className="anchor-list">
                  {precheck.phi_category_labels.map((label) => (
                    <span key={label} className="phi-pill">
                      {label}
                    </span>
                  ))}
                </div>
              </div>
            ) : (
              <p className="scenario-summary" style={{ marginBottom: 8 }}>
                Safe Harbor 18-identifier privacy screen passed with zero direct identifiers
                detected.
              </p>
            )}

            {precheck.issues.length > 0 ? (
              <div className="issue-list">
                {precheck.issues.map((issue) => (
                  <article key={issue.id} className={`issue-card sev-${issue.severity}`}>
                    <div className="issue-head">
                      <h4 className="issue-title">{issue.title}</h4>
                      <span
                        className={`verdict-badge ${
                          issue.severity === "block" ? "verdict-BLOCK" : "verdict-HOLD"
                        }`}
                      >
                        {issue.category}
                      </span>
                    </div>
                    <p className="issue-detail">{issue.what_is_wrong}</p>
                    <p className="issue-next">
                      <strong>Next step:</strong> {issue.what_to_do_next}
                    </p>
                  </article>
                ))}
              </div>
            ) : (
              <p className="scenario-summary" style={{ margin: 0 }}>
                No local privacy or operational blockers found. Run Full Check to issue a
                compliance record.
              </p>
            )}
          </div>
        )}
      </section>

      <section className="panel" aria-label="Curated de-identified scenarios">
        <div className="panel-header">
          <h2 className="panel-title">Curated De-Identified Scenarios</h2>
          <span className="panel-meta">6 clinical operations examples</span>
        </div>

        <div className="scenario-grid" data-testid="scenario-grid">
          {scenarios.map((scenario) => {
            const isSelected = selectedScenarioId === scenario.id;
            return (
              <article
                key={scenario.id}
                className={`scenario-card${isSelected ? " selected" : ""}`}
                data-testid={`scenario-card-${scenario.id}`}
              >
                <div>
                  <div className="scenario-top" style={{ marginBottom: 6 }}>
                    <span className="workflow-tag">{scenario.workflow_label}</span>
                    <span className={`verdict-badge verdict-${scenario.expected_verdict}`}>
                      {scenario.expected_verdict_label}
                    </span>
                  </div>
                  <h3 className="scenario-title">{scenario.title}</h3>
                  <p className="scenario-summary" style={{ marginTop: 4 }}>
                    {scenario.summary}
                  </p>
                </div>

                <div className="scenario-actions">
                  <button
                    type="button"
                    className="btn btn-compact"
                    data-testid={`load-scenario-${scenario.id}`}
                    disabled={busy}
                    onClick={() => onSelectScenario(scenario)}
                  >
                    Load Packet
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary btn-compact"
                    data-testid={`run-scenario-${scenario.id}`}
                    disabled={busy}
                    onClick={() => onRunScenario(scenario)}
                  >
                    Run Full Check
                  </button>
                </div>
              </article>
            );
          })}
        </div>
      </section>
    </div>
  );
}
