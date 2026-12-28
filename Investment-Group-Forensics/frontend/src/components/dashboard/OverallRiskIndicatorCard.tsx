interface OverallRiskIndicatorCardProps {
  score: number;
  maxScore: number;
  riskLevel: string;
  signals: string[];
  qualification: string;
  summaryOverride?: string;
  className?: string;
}

function normalizeRiskLevel(level: string, score: number, maxScore: number): 'Low' | 'Medium' | 'High' {
  const lower = level.trim().toLowerCase();
  if (lower === 'high' || lower === 'critical') return 'High';
  if (lower === 'medium' || lower === 'moderate') return 'Medium';
  if (lower === 'low') return 'Low';
  const pct = maxScore > 0 ? (score / maxScore) * 100 : score;
  if (pct >= 60) return 'High';
  if (pct >= 25) return 'Medium';
  return 'Low';
}

function formatScore(value: number): string {
  if (!Number.isFinite(value)) return '0';
  return Number.isInteger(value) ? String(value) : value.toFixed(2).replace(/\.?0+$/, (m) => (m === '.' ? '' : m));
}

export default function OverallRiskIndicatorCard({
  score,
  maxScore,
  riskLevel,
  signals,
  qualification,
  summaryOverride,
  className = '',
}: OverallRiskIndicatorCardProps) {
  const level = normalizeRiskLevel(riskLevel, score, maxScore);
  const meta =
    level === 'Low'
      ? {
          recommendation: 'RECOMMENDED',
          heading: 'Lower-risk assessment',
          defaultSummary:
            'The available evidence does not currently show substantial suspicious activity. Continue independent verification before making investment decisions.',
          style: 'border-success-500/40 bg-success-500/10 text-success-300',
        }
      : level === 'Medium'
        ? {
            recommendation: 'CAUTION',
            heading: 'Moderate-risk assessment',
            defaultSummary:
              'The available evidence shows notable promotional or risk indicators that warrant caution and independent verification before acting.',
            style: 'border-warning-400/40 bg-warning-400/10 text-warning-300',
          }
        : {
            recommendation: 'NOT RECOMMENDED',
            heading: 'High-risk assessment',
            defaultSummary:
              'The available evidence shows substantial suspicious activity and this source should not be relied on for investment recommendations without further independent verification.',
            style: 'border-danger-500/40 bg-danger-500/10 text-danger-300',
          };

  const displaySignals = Array.from(new Set(signals.map((s) => s.trim()).filter(Boolean)));
  const summary = summaryOverride?.trim() || meta.defaultSummary;
  const resolvedMax = maxScore > 0 ? maxScore : 100;

  return (
    <section className={`card card-pad ${className}`} aria-labelledby="overall-risk-indicator-heading">
      <h2 id="overall-risk-indicator-heading" className="text-base font-semibold text-white">
        Overall Risk Indicator
      </h2>
      <p className="mt-3 font-display text-3xl font-semibold text-white">
        {formatScore(score)} / {formatScore(resolvedMax)}
      </p>
      <p className="mt-2 text-sm text-slate-400">Risk level: {level}</p>

      <div className={`mt-4 rounded-xl border p-4 ${meta.style}`}>
        <p className="text-xs font-semibold uppercase tracking-wider">Assessment result</p>
        <p className="mt-1 font-display text-2xl font-bold">{meta.recommendation}</p>
        <p className="mt-1 text-sm font-semibold">{meta.heading}</p>
        <p className="mt-2 text-xs leading-relaxed">{summary}</p>
        {displaySignals.length > 0 && (
          <p className="mt-2 text-xs leading-relaxed">
            <span className="font-semibold">Main contributing signals:</span>{' '}
            {displaySignals.join(', ')}.
          </p>
        )}
        <p className="mt-2 text-xs leading-relaxed">{qualification}</p>
      </div>
    </section>
  );
}
