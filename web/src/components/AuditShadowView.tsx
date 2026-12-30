import type { AuditResponse, ShadowReportResponse } from "../types/workbench";

interface AuditShadowViewProps {
  audit: AuditResponse | null;
  shadow: ShadowReportResponse | null;
  loading: boolean;
  onRefresh: () => void;
}

function humanWorkflowLabel(component: string | null): string {
  const lower = (component ?? "").toLowerCase();
  if (lower.includes("pre_cloud_phi")) return "Pre-Cloud Privacy Firewall";
  if (lower.includes("prior_auth")) return "Prior Authorization Review";
  if (lower.includes("proxy_bias") || lower.includes("allocation")) return "Care Allocation Fairness";
  if (lower.includes("phi_data") || lower.includes("exchange")) return "Privacy & Data Integrity";
  return "Clinical Operations Check";
}

function humanEntryStatus(verdictLabel: string, sigStatus: string): string {
  if (sigStatus === "verified") return "Signed Certificate Verified";
  if (sigStatus === "failed") return "Signature Verification Alert";
  return verdictLabel;
}

export function AuditShadowView({
  audit,
  shadow,
  loading,
  onRefresh,
}: AuditShadowViewProps) {
  return (
    <div className="split-grid" data-testid="view-record">
      <section className="panel" aria-label="Tamper-evident audit log">
        <div className="panel-header">
          <h2 className="panel-title">Tamper-Evident Audit Log</h2>
          <button type="button" className="btn btn-compact" disabled={loading} onClick={onRefresh}>
            Refresh
          </button>
        </div>

        {audit ? (
          <>
            <div className="metric-row">
              <div className="metric-box">
                <span className="metric-label">Record Integrity</span>
                <span className="metric-value">
                  {audit.chain.valid ? "Verified" : "Attention Needed"}
                </span>
              </div>
              <div className="metric-box">
                <span className="metric-label">Logged Checks</span>
                <span className="metric-value">{audit.chain.entry_count}</span>
              </div>
              <div className="metric-box">
                <span className="metric-label">Verified Certificates</span>
                <span className="metric-value">{audit.chain.verified_receipts}</span>
              </div>
            </div>

            <div className="kv-item" style={{ marginBottom: 12 }}>
              <span className="kv-key">Latest Chain Digest</span>
              <span className="kv-val">{audit.chain.head_hash}</span>
            </div>

            {audit.entries.length === 0 ? (
              <div className="empty-state">
                No compliance checks recorded yet. Run a scenario or packet check to append
                tamper-evident audit entries.
              </div>
            ) : (
              <div className="card-stack">
                {audit.entries.slice(0, 15).map((entry) => (
                  <article
                    key={`${entry.seq}-${entry.entry_hash}`}
                    className="audit-row"
                    data-testid="audit-entry"
                  >
                    <div className="audit-row-top">
                      <strong>
                        #{entry.seq} {humanWorkflowLabel(entry.component)}
                      </strong>
                      <span
                        className={`verdict-badge ${
                          entry.signature_status === "verified"
                            ? "verdict-ALLOW"
                            : entry.signature_status === "failed"
                              ? "verdict-BLOCK"
                              : entry.verdict_label === "Clinician Review Required"
                                ? "verdict-HOLD"
                                : "verdict-BLOCK"
                        }`}
                      >
                        {humanEntryStatus(entry.verdict_label, entry.signature_status)}
                      </span>
                    </div>
                    <div className="kv-grid">
                      <div className="kv-item">
                        <span className="kv-key">Check ID</span>
                        <span className="kv-val">{entry.request_id ?? "n/a"}</span>
                      </div>
                      <div className="kv-item">
                        <span className="kv-key">Timestamp</span>
                        <span className="kv-val">{entry.ts ?? "n/a"}</span>
                      </div>
                    </div>
                    {entry.finding_titles.length > 0 && (
                      <p className="scenario-summary" style={{ marginTop: 6 }}>
                        {entry.finding_titles.join(" | ")}
                      </p>
                    )}
                    {entry.statutory_anchors.length > 0 && (
                      <div className="anchor-list" style={{ marginTop: 8 }}>
                        {entry.statutory_anchors.map((a) => (
                          <span key={a} className="anchor-pill">
                            {a}
                          </span>
                        ))}
                      </div>
                    )}
                  </article>
                ))}
              </div>
            )}
          </>
        ) : (
          <div className="empty-state">Loading audit log...</div>
        )}
      </section>

      <section className="panel" aria-label="Recurring operational compliance risk summary">
        <div className="panel-header">
          <h2 className="panel-title">Shadow Report &amp; Risk Summary</h2>
          <span className="panel-meta">Zero patient PHI stored</span>
        </div>

        {shadow ? (
          <>
            <div className="metric-row">
              <div className="metric-box">
                <span className="metric-label">Total Flagged</span>
                <span className="metric-value">{shadow.report.totals.occurrences}</span>
              </div>
              <div className="metric-box">
                <span className="metric-label">Distinct Risk Types</span>
                <span className="metric-value">{shadow.report.totals.distinct_classes}</span>
              </div>
              <div className="metric-box">
                <span className="metric-label">Local Holds</span>
                <span className="metric-value">
                  {shadow.report.by_layer.layer_1_local_holds.occurrences}
                </span>
              </div>
            </div>

            {shadow.cards.length === 0 ? (
              <div className="empty-state">
                No flagged compliance risks recorded yet. Run a check on a sample packet to populate
                the shadow report.
              </div>
            ) : (
              <div className="card-stack">
                {shadow.cards.map((card) => (
                  <article
                    key={`${card.rank}-${card.finding}`}
                    className="audit-row"
                    data-testid="shadow-card"
                  >
                    <div className="audit-row-top">
                      <strong>
                        #{card.rank} {card.finding_title}
                      </strong>
                      <span className="verdict-badge verdict-BLOCK">{card.occurrences} flagged</span>
                    </div>
                    {card.statutory_anchors.length > 0 && (
                      <div className="anchor-list" style={{ marginBottom: 6 }}>
                        {card.statutory_anchors.map((a) => (
                          <span key={a} className="anchor-pill">
                            {a}
                          </span>
                        ))}
                      </div>
                    )}
                    {card.steering_directive && (
                      <p className="scenario-summary" style={{ margin: 0 }}>
                        {card.steering_directive}
                      </p>
                    )}
                  </article>
                ))}
              </div>
            )}
          </>
        ) : (
          <div className="empty-state">Loading shadow report...</div>
        )}
      </section>
    </div>
  );
}
