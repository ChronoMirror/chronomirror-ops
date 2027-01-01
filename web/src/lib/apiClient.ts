import type {
  AuditResponse,
  BootPayload,
  DeploymentMode,
  EvaluateResponse,
  GateType,
  PrecheckResponse,
  ShadowReportResponse,
  UsageResponse,
} from "../types/workbench";
import { FALLBACK_SCENARIOS, NON_DIAGNOSTIC_FALLBACK } from "../data/fallbackScenarios";

export function readBootPayload(): BootPayload {
  let boot: BootPayload | undefined;
  if (typeof document !== "undefined") {
    const bootEl = document.getElementById("workbench-boot");
    if (bootEl?.textContent) {
      try {
        const parsed = JSON.parse(bootEl.textContent) as BootPayload;
        if (parsed && typeof parsed === "object") {
          boot = parsed;
        }
      } catch {
        // Ignore malformed boot block and fall back cleanly.
      }
    }
  }
  if (!boot && typeof window !== "undefined") {
    boot = window.__WORKBENCH_BOOT__;
  }
  if (boot && typeof boot.token === "string") {
    return {
      ...boot,
      deploymentMode: boot.deploymentMode === "hosted" ? "hosted" : "local",
      scenarios: boot.scenarios?.length ? boot.scenarios : FALLBACK_SCENARIOS,
      nonDiagnosticNotice: boot.nonDiagnosticNotice || NON_DIAGNOSTIC_FALLBACK,
    };
  }
  return {
    token: "",
    deploymentMode: "local",
    mode: "local",
    vertical: "healthcare_ops",
    version: "0.1.0",
    nonDiagnosticNotice: NON_DIAGNOSTIC_FALLBACK,
    scenarios: FALLBACK_SCENARIOS,
  };
}

export class ApiError extends Error {
  status: number;
  payload: unknown;

  constructor(status: number, message: string, payload: unknown) {
    super(message);
    this.status = status;
    this.payload = payload;
  }
}

export interface EvaluatePayload {
  gate?: GateType;
  scenario_id?: string;
  document_text?: string;
  has_clinician_attestation?: boolean;
  has_verified_baa?: boolean;
  include_repair_trace?: boolean;
}

export interface WorkbenchClientOptions {
  deploymentMode?: DeploymentMode;
  localToken?: string;
  getBearerToken?: (options?: { skipCache?: boolean }) => string | null | Promise<string | null>;
}

export class OpsWorkbenchClient {
  private readonly deploymentMode: DeploymentMode;
  private readonly localToken: string;
  private readonly getBearerToken: (options?: {
    skipCache?: boolean;
  }) => string | null | Promise<string | null>;

  constructor(options: WorkbenchClientOptions) {
    this.deploymentMode = options.deploymentMode ?? "local";
    this.localToken = options.localToken ?? "";
    this.getBearerToken = options.getBearerToken ?? (() => null);
  }

  private async executeFetch(
    path: string,
    init: RequestInit,
    bearerToken: string | null,
  ): Promise<Response> {
    const headers = new Headers(init.headers);
    if (this.deploymentMode === "hosted") {
      if (bearerToken) {
        headers.set("Authorization", `Bearer ${bearerToken}`);
      }
    } else if (this.localToken) {
      headers.set("X-Workbench-Token", this.localToken);
    }
    if (init.body && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    return fetch(path, {
      ...init,
      headers,
      credentials: "same-origin",
    });
  }

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const initialJwt =
      this.deploymentMode === "hosted"
        ? await Promise.resolve(this.getBearerToken({ skipCache: false }))
        : null;

    let response = await this.executeFetch(path, init, initialJwt);

    // In hosted mode, if Clerk's short-lived session JWT expired mid-flight, refresh once via
    // skipCache=true and retry before surfacing 401.
    if (this.deploymentMode === "hosted" && response.status === 401) {
      const refreshedJwt = await Promise.resolve(this.getBearerToken({ skipCache: true }));
      if (refreshedJwt && refreshedJwt.trim()) {
        response = await this.executeFetch(path, init, refreshedJwt.trim());
      }
    }

    const text = await response.text();
    let parsed: unknown = null;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      parsed = { detail: text };
    }
    if (!response.ok) {
      const detail =
        typeof parsed === "object" &&
        parsed !== null &&
        "detail" in parsed &&
        typeof (parsed as { detail?: unknown }).detail === "string"
          ? (parsed as { detail: string }).detail
          : `Request failed with status ${response.status}`;
      throw new ApiError(response.status, detail, parsed);
    }
    return parsed as T;
  }

  precheck(text: string, gate?: GateType): Promise<PrecheckResponse> {
    return this.request<PrecheckResponse>("/api/precheck", {
      method: "POST",
      body: JSON.stringify({
        text,
        ...(gate ? { gate } : {}),
      }),
    });
  }

  evaluate(payload: EvaluatePayload): Promise<EvaluateResponse> {
    return this.request<EvaluateResponse>("/api/evaluate", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  audit(): Promise<AuditResponse> {
    return this.request<AuditResponse>("/api/audit", { method: "GET" });
  }

  shadowReport(): Promise<ShadowReportResponse> {
    return this.request<ShadowReportResponse>("/api/shadow-report", { method: "GET" });
  }

  usage(): Promise<UsageResponse> {
    return this.request<UsageResponse>("/api/usage", { method: "GET" });
  }
}

export async function copyComplianceStamp(stamp: string): Promise<string> {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(stamp);
      return "Verification stamp copied to clipboard.";
    } catch {
      // Fallback message below.
    }
  }
  return "Select and copy the verification stamp shown above.";
}

export function downloadComplianceDossier(evaluation: EvaluateResponse): void {
  const payload = {
    tool: "ChronoMirror Ops",
    non_diagnostic_notice: evaluation.non_diagnostic_notice,
    check_id: evaluation.request_id,
    verdict_label: evaluation.verdict_label,
    blocked_pre_cloud: evaluation.blocked_pre_cloud,
    statutory_anchors: evaluation.statutory_anchors,
    issues: evaluation.issues,
    compliance_stamp: evaluation.compliance_stamp,
    certificate: evaluation.certificate,
  };
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `chronomirror-ops-${evaluation.request_id}.json`;
  anchor.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
