interface NonDiagnosticBannerProps {
  notice: string;
}

export function NonDiagnosticBanner({ notice }: NonDiagnosticBannerProps) {
  return (
    <div className="non-diagnostic-banner" role="note" data-testid="non-diagnostic-banner">
      {notice}
    </div>
  );
}
