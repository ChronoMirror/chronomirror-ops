import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiError, OpsWorkbenchClient, readBootPayload } from "./lib/apiClient";
import {
  getFreshHostedToken,
  hasHostedClerkConfig,
  resumeHostedClerkSession,
  shouldAutoResumeHostedClerk,
  signOutHostedClerk,
  startHostedSignIn,
} from "./lib/hostedAuth";
import type {
  ActiveView,
  AuditResponse,
  CuratedScenario,
  EvaluateResponse,
  GateType,
  PrecheckResponse,
  ShadowReportResponse,
  UsageResponse,
} from "./types/workbench";
import { NonDiagnosticBanner } from "./components/NonDiagnosticBanner";
import { UsageMeter } from "./components/UsageMeter";
import { ComplianceReviewView } from "./components/ComplianceReviewView";
import { ReviewFindingsView } from "./components/ReviewFindingsView";
import { AuditShadowView } from "./components/AuditShadowView";

export function App() {
  const boot = useMemo(() => readBootPayload(), []);
  const isHostedMode = boot.deploymentMode === "hosted";
  const [hostedJwt, setHostedJwt] = useState<string | null>(null);
  const [authBusy, setAuthBusy] = useState<boolean>(false);
  const hostedJwtRef = useRef<string | null>(null);
  const autoResumeAttemptedRef = useRef<boolean>(false);
  hostedJwtRef.current = hostedJwt;

  const client = useMemo(
    () =>
      new OpsWorkbenchClient({
        deploymentMode: isHostedMode ? "hosted" : "local",
        localToken: boot.token,
        getBearerToken: async (opts) => {
          const fresh = await getFreshHostedToken({
            skipCache: Boolean(opts?.skipCache),
            fallbackToken: hostedJwtRef.current,
          });
          if (fresh && fresh !== hostedJwtRef.current) {
            hostedJwtRef.current = fresh;
            setHostedJwt(fresh);
          }
          return fresh;
        },
      }),
    [isHostedMode, boot.token],
  );

  const firstScenario = boot.scenarios[0];
  const [activeView, setActiveView] = useState<ActiveView>("review");
  const [selectedScenarioId, setSelectedScenarioId] = useState<string | null>(
    firstScenario?.id ?? null,
  );
  const [gate, setGate] = useState<GateType>(firstScenario?.gate ?? "prior_auth");
  const [documentText, setDocumentText] = useState<string>(firstScenario?.sample_text ?? "");
  const [hasClinicianAttestation, setHasClinicianAttestation] = useState<boolean>(false);
  const [hasVerifiedBaa, setHasVerifiedBaa] = useState<boolean>(false);
  const [includeRepairTrace, setIncludeRepairTrace] = useState<boolean>(true);

  const [precheck, setPrecheck] = useState<PrecheckResponse | null>(null);
  const [evaluation, setEvaluation] = useState<EvaluateResponse | null>(null);
  const [usage, setUsage] = useState<UsageResponse | null>(null);
  const [audit, setAudit] = useState<AuditResponse | null>(null);
  const [shadow, setShadow] = useState<ShadowReportResponse | null>(null);
  const [busy, setBusy] = useState<boolean>(false);
  const [recordLoading, setRecordLoading] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const isAuthenticated = !isHostedMode || Boolean(hostedJwt);

  const handleApiError = useCallback(
    (err: unknown) => {
      if (err instanceof ApiError) {
        if (isHostedMode && err.status === 401) {
          hostedJwtRef.current = null;
          setHostedJwt(null);
          setErrorMessage("Your session expired. Sign in again to continue.");
          return;
        }
        if (err.status === 429 && typeof err.payload === "object" && err.payload !== null) {
          const payload = err.payload as { usage?: UsageResponse };
          if (payload.usage) {
            setUsage(payload.usage);
          }
        }
        setErrorMessage(err.message);
        return;
      }
      setErrorMessage(err instanceof Error ? err.message : "An unexpected error occurred.");
    },
    [isHostedMode],
  );

  const refreshUsage = useCallback(async () => {
    try {
      const data = await client.usage();
      setUsage(data);
    } catch (err) {
      handleApiError(err);
    }
  }, [client, handleApiError]);

  const refreshRecord = useCallback(async () => {
    setRecordLoading(true);
    try {
      const [auditData, shadowData] = await Promise.all([client.audit(), client.shadowReport()]);
      setAudit(auditData);
      setShadow(shadowData);
    } catch (err) {
      handleApiError(err);
    } finally {
      setRecordLoading(false);
    }
  }, [client, handleApiError]);

  // Auto-resume hosted OAuth / Clerk Core 3 redirect without requiring a second Sign In click.
  useEffect(() => {
    if (!isHostedMode || hostedJwt || autoResumeAttemptedRef.current) {
      return;
    }
    const clerkConfig = {
      publishableKey: boot.clerkPublishableKey,
      frontendApiUrl: boot.clerkFrontendApiUrl,
    };
    if (!shouldAutoResumeHostedClerk(clerkConfig)) {
      return;
    }
    autoResumeAttemptedRef.current = true;
    let cancelled = false;
    setAuthBusy(true);
    void resumeHostedClerkSession(clerkConfig)
      .then((tok) => {
        if (!cancelled && tok) {
          hostedJwtRef.current = tok;
          setHostedJwt(tok);
          setErrorMessage(null);
        }
      })
      .catch(() => {
        // Leave Sign In card available if session resume did not complete.
      })
      .finally(() => {
        if (!cancelled) {
          setAuthBusy(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [isHostedMode, hostedJwt, boot.clerkPublishableKey, boot.clerkFrontendApiUrl]);

  useEffect(() => {
    if (!isAuthenticated) {
      return;
    }
    void refreshUsage();
  }, [isAuthenticated, refreshUsage]);

  useEffect(() => {
    if (!isAuthenticated || activeView !== "record") {
      return;
    }
    void refreshRecord();
  }, [isAuthenticated, activeView, refreshRecord]);

  const handleHostedSignIn = async () => {
    setAuthBusy(true);
    setErrorMessage(null);
    try {
      await startHostedSignIn({
        publishableKey: boot.clerkPublishableKey,
        frontendApiUrl: boot.clerkFrontendApiUrl,
        onToken: (jwt) => {
          hostedJwtRef.current = jwt;
          setHostedJwt(jwt);
          setErrorMessage(null);
        },
      });
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Unable to complete sign-in.");
    } finally {
      setAuthBusy(false);
    }
  };

  const handleHostedSignOut = async () => {
    autoResumeAttemptedRef.current = true;
    hostedJwtRef.current = null;
    setHostedJwt(null);
    setUsage(null);
    setAudit(null);
    setShadow(null);
    setPrecheck(null);
    setEvaluation(null);
    setActiveView("review");
    await signOutHostedClerk();
  };

  const handleSelectScenario = (scenario: CuratedScenario) => {
    setSelectedScenarioId(scenario.id);
    setGate(scenario.gate);
    setDocumentText(scenario.sample_text);
    setPrecheck(null);
    setErrorMessage(null);
  };

  const handleDocumentTextChange = (nextText: string) => {
    setDocumentText(nextText);
    setSelectedScenarioId(null);
    setPrecheck(null);
  };

  const handleQuickScan = async () => {
    setBusy(true);
    setErrorMessage(null);
    try {
      const result = await client.precheck(documentText, gate);
      setPrecheck(result);
    } catch (err) {
      handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleRunFullCheck = async () => {
    setBusy(true);
    setErrorMessage(null);
    try {
      const payload = selectedScenarioId
        ? {
            scenario_id: selectedScenarioId,
            include_repair_trace: includeRepairTrace,
          }
        : {
            gate,
            document_text: documentText,
            has_clinician_attestation: hasClinicianAttestation,
            has_verified_baa: hasVerifiedBaa,
            include_repair_trace: includeRepairTrace,
          };
      const result = await client.evaluate(payload);
      setEvaluation(result);
      setUsage(result.usage);
      setActiveView("findings");
    } catch (err) {
      handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleRunScenario = async (scenario: CuratedScenario) => {
    setSelectedScenarioId(scenario.id);
    setGate(scenario.gate);
    setDocumentText(scenario.sample_text);
    setBusy(true);
    setErrorMessage(null);
    try {
      const result = await client.evaluate({
        scenario_id: scenario.id,
        include_repair_trace: includeRepairTrace,
      });
      setEvaluation(result);
      setUsage(result.usage);
      setActiveView("findings");
    } catch (err) {
      handleApiError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="app-shell">
      <header className="masthead">
        <div className="brand-block">
          <img
            src="/chronomirror-mark.svg"
            alt="ChronoMirror Ops mark"
            className="brand-logo"
            width={38}
            height={38}
            data-testid="brand-logo"
          />
          <div className="brand-copy">
            <h1 className="brand-title" data-testid="brand-title">
              ChronoMirror Ops
            </h1>
            <span className="brand-subtitle">
              Prior-Auth &amp; Clinical Operations Compliance Check
            </span>
          </div>
        </div>

        <div className="status-chips">
          <span className="chip chip-accent" data-testid="mode-badge">
            {isHostedMode ? "Hosted Workspace" : "Local Evaluation"}
          </span>
          <span className="chip">Zero PHI Stored</span>
          {isHostedMode && isAuthenticated && (
            <button
              type="button"
              className="btn btn-compact"
              data-testid="btn-hosted-signout"
              onClick={handleHostedSignOut}
            >
              Sign Out
            </button>
          )}
        </div>
      </header>

      <NonDiagnosticBanner notice={boot.nonDiagnosticNotice} />

      {errorMessage && (
        <div className="alert-error" role="alert" data-testid="error-banner">
          {errorMessage}
        </div>
      )}

      {!isAuthenticated ? (
        <main className="main-content">
          <section className="panel signin-card" data-testid="hosted-signin-card">
            <div className="panel-header">
              <h2 className="panel-title">Sign In to ChronoMirror Ops</h2>
              <span className="panel-meta">Isolated evaluation account</span>
            </div>
            <p className="scenario-summary" style={{ marginBottom: 14 }}>
              Sign in to verify prior-authorization packets, care-allocation feature manifests, and
              HIPAA de-identification readiness. Session credentials stay strictly in memory and are
              never written to browser storage or app cookies.
            </p>
            <div className="action-bar">
              <button
                type="button"
                className="btn btn-primary"
                data-testid="btn-hosted-signin"
                disabled={authBusy}
                onClick={handleHostedSignIn}
              >
                {authBusy
                  ? "Signing In..."
                  : hasHostedClerkConfig({
                        publishableKey: boot.clerkPublishableKey,
                        frontendApiUrl: boot.clerkFrontendApiUrl,
                      })
                    ? "Sign In with Account"
                    : "Sign In"}
              </button>
            </div>
          </section>
        </main>
      ) : (
        <>
          <div className="toolbar-row">
            <nav className="view-tabs" aria-label="Primary sections">
              <button
                type="button"
                className={`tab-btn${activeView === "review" ? " active" : ""}`}
                data-testid="tab-review"
                onClick={() => setActiveView("review")}
              >
                Compliance Review
              </button>
              <button
                type="button"
                className={`tab-btn${activeView === "findings" ? " active" : ""}`}
                data-testid="tab-findings"
                onClick={() => setActiveView("findings")}
              >
                Review Findings
              </button>
              <button
                type="button"
                className={`tab-btn${activeView === "record" ? " active" : ""}`}
                data-testid="tab-record"
                onClick={() => setActiveView("record")}
              >
                Audit &amp; Shadow Report
              </button>
            </nav>

            <UsageMeter usage={usage} />
          </div>

          <main className="main-content">
            {activeView === "review" && (
              <ComplianceReviewView
                scenarios={boot.scenarios}
                selectedScenarioId={selectedScenarioId}
                gate={gate}
                documentText={documentText}
                hasClinicianAttestation={hasClinicianAttestation}
                hasVerifiedBaa={hasVerifiedBaa}
                includeRepairTrace={includeRepairTrace}
                precheck={precheck}
                busy={busy}
                onSelectScenario={handleSelectScenario}
                onRunScenario={handleRunScenario}
                onGateChange={setGate}
                onDocumentTextChange={handleDocumentTextChange}
                onToggleClinicianAttestation={setHasClinicianAttestation}
                onToggleVerifiedBaa={setHasVerifiedBaa}
                onToggleRepairTrace={setIncludeRepairTrace}
                onQuickScan={handleQuickScan}
                onRunFullCheck={handleRunFullCheck}
              />
            )}

            {activeView === "findings" && (
              <ReviewFindingsView
                evaluation={evaluation}
                onReturnToReview={() => setActiveView("review")}
              />
            )}

            {activeView === "record" && (
              <AuditShadowView
                audit={audit}
                shadow={shadow}
                loading={recordLoading}
                onRefresh={refreshRecord}
              />
            )}
          </main>
        </>
      )}
    </div>
  );
}
