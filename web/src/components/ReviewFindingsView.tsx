import { useState } from "react";
import type { EvaluateResponse } from "../types/workbench";
import { copyComplianceStamp, downloadComplianceDossier } from "../lib/apiClient";

interface ReviewFindingsViewProps {
  evaluation: EvaluateResponse | null;
  onReturnToReview: () => void;
}

export function ReviewFindingsView({
  evaluation,
  onReturnToReview,
}: ReviewFindingsViewProps) {
  const [stampFeedback, setStampFeedback] = useState<string | null>(null);
  const [showCertificate, setShowCertificate] = useState(false);

  if (!evaluation) {
    return (
      <section className="panel" data-testid="view-findings">
        <div className="empty-state">
          <p style={{ marginTop: 0 }}>
            Run a full compliance check from Compliance Review to inspect findings, remediation
            steps, and verification records.
          </p>
          <button type="button" className="btn btn-primary" onClick={onReturnToReview}>
            Return to Compliance Review
          </button>
        </div>
      </section>
    );
  }

  const handleCopyStamp = async () => {
    const msg = await copyComplianceStamp(evaluation.compliance_stamp);
    setStampFeedback(msg);
  };

  const decisionSummary =
    evaluation.verdict === "ALLOW"
      ? "Operational compliance requirements cleared. Standard clinician and compliance oversight still apply."
      : evaluation.verdict === "HOLD"
        ? "Licensed clinician individualized review and signed attestation are required before proceeding."
        : evaluation.blocked_pre_cloud
          ? "Stopped locally before cloud evaluation because identifiable patient PHI was detected."
          : "Do not submit or transmit this operational packet until the flagged compliance issues are resolved.";

  return (
    <div className="split-grid" data-testid="view-findings">
      <section className="panel" aria-label="Compliance decision and findings">
        <div className={`decision-callout verdict-${evaluation.verdict}`}>
          <p className="decision-question">Operational Readiness Status</p>
          <div className="audit-row-top" style={{ marginBottom: 4 }}>
            <h2 className="decision-headline" data-testid="verdict-badge">
              {evaluation.verdict_label}
            </h2>
            <span className={`verdict-badge verdict-${evaluation.verdict}`}>
              {evaluation.blocked_pre_cloud
                ? "Blocked Pre-Cloud"
                : evaluation.receipt_verified
                  ? "Verified Certificate"
                  : "Action Required"}
            </span>
          </div>
          <p className="scenario-summary" style={{ margin: 0 }}>
            {decisionSummary}
          </p>
        </div>

        {evaluation.blocked_pre_cloud && evaluation.phi_firewall.category_labels.length > 0 && (
          <div className="light-well" style={{ marginTop: 0 }} data-testid="precloud-phi-summary">
            <h3 className="well-title">Blocked Safe Harbor Categories (Zero Raw Values Stored)</h3>
            <div className="anchor-list">
              {evaluation.phi_firewall.category_labels.map((label) => (
                <span key={label} className="phi-pill">
                  {label}
                </span>
              ))}
            </div>
          </div>
        )}

        <div className="light-well" style={{ marginTop: evaluation.blocked_pre_cloud ? 14 : 0 }}>
          <h3 className="well-title">Applicable Regulatory Standards</h3>
          <div className="anchor-list">
            {evaluation.statutory_anchors.map((anchor) => (
              <span key={anchor} className="anchor-pill">
                {anchor}
              </span>
            ))}
          </div>
        </div>

        <div className="light-well">
          <h3 className="well-title">What Is Flagged &amp; Next Steps</h3>
          {evaluation.issues.length > 0 ? (
            <div className="issue-list">
              {evaluation.issues.map((issue) => (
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
                  <p className="issue-detail">
                    <strong>Finding:</strong> {issue.what_is_wrong}
                  </p>
                  <p className="issue-next">
                    <strong>Next step:</strong> {issue.what_to_do_next}
                  </p>
                </article>
              ))}
            </div>
          ) : (
            <p className="scenario-summary" style={{ margin: 0 }}>
              All checked prior-authorization, allocation fairness, and HIPAA privacy requirements
              passed with zero blocking items.
            </p>
          )}
        </div>
      </section>

      <section className="panel" aria-label="Suggested remediation, stamp, and certificate">
        <div className="panel-header">
          <h2 className="panel-title">Remediation &amp; Verification Record</h2>
          <span
            className={`verdict-badge ${evaluation.receipt_verified ? "verdict-ALLOW" : "verdict-HOLD"}`}
          >
            {evaluation.receipt_verified ? "Signed Record" : "Review Hold"}
          </span>
        </div>

        <div className="light-well" style={{ marginTop: 0 }}>
          <h3 className="well-title">Suggested Remediation Steps</h3>
          {evaluation.repair_trace ? (
            <div data-testid="suggested-fixes-panel">
              <p className="scenario-summary" style={{ marginBottom: 10 }}>
                {evaluation.repair_trace.final_message}
              </p>
              <div className="card-stack">
                {evaluation.repair_trace.steps.map((step) => (
                  <div key={step.step} className="audit-row" style={{ background: "#ffffff" }}>
                    <div className="audit-row-top">
                      <strong>
                        Step {step.step}: {step.phase}
                      </strong>
                      <span className={`verdict-badge verdict-${step.verdict}`}>
                        {step.verdict_label}
                      </span>
                    </div>
                    {step.steering && (
                      <p className="scenario-summary" style={{ margin: 0 }}>
                        {step.steering}
                      </p>
                    )}
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <p className="scenario-summary" style={{ margin: 0 }}>
              Enable &quot;Show suggested remediation steps&quot; on Compliance Review before
              running a check to preview step-by-step corrective workflow guidance.
            </p>
          )}
        </div>

        <div className="light-well">
          <h3 className="well-title">Verification Stamp &amp; Export</h3>
          <div className="mono-block">{evaluation.compliance_stamp}</div>
          <div className="action-bar" style={{ marginTop: 10 }}>
            <button
              type="button"
              className="btn btn-primary btn-compact"
              data-testid="btn-copy-stamp"
              onClick={handleCopyStamp}
            >
              Copy Verification Stamp
            </button>
            <button
              type="button"
              className="btn btn-compact"
              data-testid="btn-download-dossier"
              onClick={() => downloadComplianceDossier(evaluation)}
            >
              Download Compliance Dossier
            </button>
          </div>
          {stampFeedback && <div className="alert-info">{stampFeedback}</div>}
        </div>

        <div className="light-well">
          <div className="audit-row-top" style={{ marginBottom: 0 }}>
            <h3 className="well-title" style={{ margin: 0 }}>
              Verification Certificate (Auditors)
            </h3>
            <button
              type="button"
              className="btn btn-compact"
              data-testid="toggle-certificate"
              onClick={() => setShowCertificate((prev) => !prev)}
            >
              {showCertificate ? "Hide Verification Certificate" : "View Verification Certificate"}
            </button>
          </div>

          {showCertificate && (
            <div style={{ marginTop: 12 }} data-testid="certificate-panel">
              <div className="kv-grid">
                <div className="kv-item">
                  <span className="kv-key">Check ID</span>
                  <span className="kv-val">{evaluation.request_id}</span>
                </div>
                <div className="kv-item">
                  <span className="kv-key">Certificate ID</span>
                  <span className="kv-val">{evaluation.receipt_id ?? "Held locally prior to release"}</span>
                </div>
                <div className="kv-item">
                  <span className="kv-key">Signing Key ID</span>
                  <span className="kv-val">{evaluation.certificate?.kid ?? "Local pre-release hold"}</span>
                </div>
                <div className="kv-item">
                  <span className="kv-key">Signature Verification</span>
                  <span className="kv-val">
                    {evaluation.receipt_verified
                      ? "Verified (Schema V5 Digital Signature)"
                      : "Not issued (blocked prior to sign-off)"}
                  </span>
                </div>
                <div className="kv-item">
                  <span className="kv-key">Packet Digest (SHA-256)</span>
                  <span className="kv-val">{evaluation.payload_hash ?? "n/a"}</span>
                </div>
                <div className="kv-item">
                  <span className="kv-key">Audit Log Sequence</span>
                  <span className="kv-val">
                    {evaluation.journal_seq !== null ? `#${evaluation.journal_seq}` : "n/a"}
                  </span>
                </div>
              </div>
              {evaluation.certificate && (
                <pre className="mono-block">
                  {JSON.stringify(evaluation.certificate, null, 2)}
                </pre>
              )}
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
