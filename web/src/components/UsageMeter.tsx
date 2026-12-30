import type { UsageResponse } from "../types/workbench";

interface UsageMeterProps {
  usage: UsageResponse | null;
}

export function UsageMeter({ usage }: UsageMeterProps) {
  if (!usage) {
    return (
      <div className="usage-card" data-testid="usage-meter">
        <span>Checking monthly allowance...</span>
      </div>
    );
  }

  const pct = Math.min(100, Math.round((usage.used / Math.max(1, usage.limit)) * 100));

  return (
    <div
      className={`usage-card${usage.quota_exceeded ? " exceeded" : ""}`}
      data-testid="usage-meter"
    >
      <div className="usage-meter-track" aria-hidden="true">
        <div
          className={`usage-meter-fill${usage.quota_exceeded ? " exceeded" : ""}`}
          style={{ width: `${pct}%` }}
        />
      </div>
      <span>
        <strong>
          {usage.used} / {usage.limit}
        </strong>{" "}
        checks ({usage.period_utc} UTC)
      </span>
      <a
        className="usage-cta-link"
        href={usage.enterprise_cta.url}
        target="_blank"
        rel="noreferrer"
      >
        Upgrade
      </a>
      <a className="usage-cta-link" href={usage.enterprise_cta.contact}>
        Contact
      </a>
    </div>
  );
}
