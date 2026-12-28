import type { ReactNode } from 'react';
import {
  CheckCircle2,
  FileText,
  FlaskConical,
  ImageIcon,
  Link2,
  RotateCcw,
} from 'lucide-react';
import OverallRiskIndicatorCard from '@/components/dashboard/OverallRiskIndicatorCard';
import type { BackendAnalysisResponse } from '@/types/investigation';
import { riskStyles } from '@/utils/format';

export type QuickInputType = 'screenshot' | 'url' | 'text';

interface QuickAnalysisResultsProps {
  inputType: QuickInputType;
  result: BackendAnalysisResponse & { raw?: unknown };
  onReset: () => void;
  onBackToModes: () => void;
}

interface FindingExcerpt {
  text: string;
  highlightedPhrases: string[];
  contextual?: boolean;
}

interface GroupedFindingCard {
  id: string;
  title: string;
  category: string;
  severity: 'High' | 'Medium' | 'Low';
  excerpts: FindingExcerpt[];
  explanation: string;
}

const CATEGORY_COPY: Record<string, { title: string; severity: 'High' | 'Medium' | 'Low'; description: string }> = {
  guaranteed_returns: {
    title: 'Guaranteed returns',
    severity: 'High',
    description:
      'Promising guaranteed or assured investment returns is a significant warning sign because market investments cannot guarantee profits.',
  },
  risk_free_investment: {
    title: 'Zero-risk claims',
    severity: 'High',
    description:
      'No investment is completely free of risk. Describing an offer as zero-risk or 100% safe can obscure potential losses.',
  },
  double_your_money: {
    title: 'Rapid money-multiplication claim',
    severity: 'High',
    description:
      'Promises to double or multiply money quickly are strongly associated with fraudulent investment schemes.',
  },
  fixed_periodic_profit: {
    title: 'Fixed periodic profits',
    severity: 'Medium',
    description:
      'Promising fixed daily, weekly, or monthly profits regardless of market conditions is unrealistic for legitimate market investments.',
  },
  unrealistic_profit_percentage: {
    title: 'Unusually high return percentage',
    severity: 'Medium',
    description:
      'Headline return percentages well above typical market performance deserve independent verification.',
  },
  unrealistic_return_timeframe: {
    title: 'Unrealistic short-term return',
    severity: 'High',
    description:
      'High returns promised over days or weeks are rarely sustainable and warrant careful skepticism.',
  },
  urgency_tactic: {
    title: 'Urgency and scarcity',
    severity: 'Medium',
    description:
      'Urgency and limited-slot language can pressure people into acting before verifying an opportunity.',
  },
  suspicious_link: {
    title: 'Suspicious link',
    severity: 'Medium',
    description:
      'Unusual or shortened links can redirect visitors to unverified or phishing destinations.',
  },
};

const SEVERITY_RANK: Record<'High' | 'Medium' | 'Low', number> = {
  High: 3,
  Medium: 2,
  Low: 1,
};

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' ? (value as Record<string, unknown>) : {};
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function asStringList(value: unknown): string[] {
  return asArray(value)
    .map((item) => (typeof item === 'string' ? item.trim() : ''))
    .filter(Boolean);
}

function asString(value: unknown): string {
  return typeof value === 'string' ? value.trim() : '';
}

function asNumber(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function formatCategoryLabel(raw: string): string {
  return (
    CATEGORY_COPY[raw]?.title ??
    raw
      .replace(/[_-]+/g, ' ')
      .replace(/\s+/g, ' ')
      .trim()
      .replace(/\b\w/g, (ch) => ch.toUpperCase())
  );
}

function normalizeSeverity(level: string): 'High' | 'Medium' | 'Low' {
  const lower = level.toLowerCase();
  if (lower === 'high' || lower === 'critical') return 'High';
  if (lower === 'medium' || lower === 'moderate') return 'Medium';
  return 'Low';
}

function stripWhyPrefix(text: string): string {
  return text.replace(/^\s*why\s+it\s+matters\s*:\s*/i, '').trim();
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function renderHighlightedExcerpt(excerpt: string, phrases: string[]): ReactNode {
  const uniquePhrases = Array.from(new Set(phrases.map((p) => p.trim()).filter(Boolean)))
    .sort((a, b) => b.length - a.length);
  if (uniquePhrases.length === 0) return excerpt;

  const pattern = new RegExp(`(${uniquePhrases.map(escapeRegExp).join('|')})`, 'gi');
  const parts = excerpt.split(pattern);

  return parts.map((part, idx) => {
    const isMatch = uniquePhrases.some((phrase) => phrase.toLowerCase() === part.toLowerCase());
    if (!isMatch) return <span key={idx}>{part}</span>;
    return (
      <mark
        key={idx}
        className="rounded bg-warning-400/20 px-1 py-0.5 font-medium text-warning-200 ring-1 ring-warning-400/30"
      >
        {part}
      </mark>
    );
  });
}

function trimSentence(text: string, maxChars = 280): string {
  const cleaned = text.replace(/\s+/g, ' ').trim();
  if (cleaned.length <= maxChars) return cleaned;
  return `${cleaned.slice(0, maxChars).trimEnd()}…`;
}

function normalizeExcerptKey(text: string): string {
  return text.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
}

function parseBackendFindings(rawFindings: unknown[]): GroupedFindingCard[] {
  const groups = new Map<string, GroupedFindingCard>();
  const seenExcerpts = new Map<string, Set<string>>();

  rawFindings.forEach((item) => {
    const record = asRecord(item);
    const category = asString(record.category) || asString(record.title).toLowerCase() || 'indicator';
    const title = asString(record.title) || formatCategoryLabel(category);
    const severity = normalizeSeverity(asString(record.severity) || 'Low');
    const explanation = stripWhyPrefix(asString(record.explanation) || CATEGORY_COPY[category]?.description || '');

    const rawExcerpts = asArray(record.excerpts);
    const parsedExcerpts: FindingExcerpt[] =
      rawExcerpts.length > 0
        ? rawExcerpts
            .map((entry): FindingExcerpt | null => {
              const exRecord = asRecord(entry);
              const text = asString(exRecord.text);
              if (!text) return null;
              return {
                text,
                highlightedPhrases: asStringList(exRecord.highlighted_phrases),
                contextual: Boolean(exRecord.contextual),
              };
            })
            .filter((entry): entry is FindingExcerpt => entry !== null)
        : asString(record.excerpt)
          ? [{
              text: asString(record.excerpt),
              highlightedPhrases: asStringList(record.highlighted_phrases),
              contextual: false,
            }]
          : [];

    if (!groups.has(category)) {
      groups.set(category, {
        id: asString(record.id) || `finding-${category}`,
        title,
        category,
        severity,
        excerpts: [],
        explanation,
      });
      seenExcerpts.set(category, new Set());
    }

    const group = groups.get(category)!;
    if (SEVERITY_RANK[severity] > SEVERITY_RANK[group.severity]) {
      group.severity = severity;
    }
    if (!group.explanation && explanation) {
      group.explanation = explanation;
    }

    const seenSet = seenExcerpts.get(category)!;
    parsedExcerpts.forEach((excerpt) => {
      const key = normalizeExcerptKey(excerpt.text);
      if (!key || seenSet.has(key)) return;
      seenSet.add(key);
      group.excerpts.push(excerpt);
    });
  });

  return Array.from(groups.values())
    .filter((item) => item.excerpts.length > 0 || item.explanation.length > 0)
    .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
}

function buildFallbackGroupedFindings(
  inputType: QuickInputType,
  raw: Record<string, unknown>,
  result: BackendAnalysisResponse,
): GroupedFindingCard[] {
  const sourceClaims =
    inputType === 'text'
      ? asArray(raw.flagged_messages)
      : asArray(raw.detected_claims);

  const claimEvidence = asRecord(result.categories?.claims?.evidence);
  const detailedRecords = asArray(claimEvidence.flagged_messages).map(asRecord);

  const groups = new Map<string, GroupedFindingCard>();
  const seenExcerpts = new Map<string, Set<string>>();

  sourceClaims.forEach((item) => {
    const record = asRecord(item);
    const message = asString(record.message);
    const types = Array.from(
      new Set([...asStringList(record.detection_types), ...asStringList(record.detected_claims)]),
    );
    const reasons = asStringList(record.reasons);
    const detailed = detailedRecords.find((entry) => asString(entry.message) === message) ?? record;
    const matchedPhrases = asStringList(detailed.matched_phrases);
    const urgencySeverity = asString(detailed.urgency_severity);

    const sentences = message
      ? message.split(/(?<=[.!?])\s+|\n+/).map((s) => s.trim()).filter(Boolean)
      : [];

    types.forEach((category, typeIdx) => {
      const meta = CATEGORY_COPY[category];
      const computedSeverity =
        category === 'urgency_tactic' && urgencySeverity
          ? normalizeSeverity(urgencySeverity)
          : meta?.severity ?? normalizeSeverity(asString(record.risk_level) || 'Low');

      if (!groups.has(category)) {
        groups.set(category, {
          id: `finding-${category}`,
          title: meta?.title ?? formatCategoryLabel(category),
          category,
          severity: computedSeverity,
          excerpts: [],
          explanation: stripWhyPrefix(
            meta?.description ?? reasons[typeIdx] ?? reasons[0] ?? 'Flagged as a potential investment risk indicator.',
          ),
        });
        seenExcerpts.set(category, new Set());
      }

      const group = groups.get(category)!;
      if (SEVERITY_RANK[computedSeverity] > SEVERITY_RANK[group.severity]) {
        group.severity = computedSeverity;
      }

      const seenSet = seenExcerpts.get(category)!;
      const matchingSentences = sentences.filter((sentence) =>
        matchedPhrases.some((phrase) => sentence.toLowerCase().includes(phrase.toLowerCase())),
      );
      const candidates = matchingSentences.length > 0 ? matchingSentences : sentences.slice(0, 1);

      candidates.forEach((candidate) => {
        const text = trimSentence(candidate);
        const key = normalizeExcerptKey(text);
        if (!key || seenSet.has(key)) return;
        seenSet.add(key);
        group.excerpts.push({
          text,
          highlightedPhrases: matchedPhrases.filter((phrase) =>
            text.toLowerCase().includes(phrase.toLowerCase()),
          ),
        });
      });
    });
  });

  return Array.from(groups.values()).sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
}

function buildDefaultNextSteps(
  findings: GroupedFindingCard[],
  riskLevel: 'High' | 'Medium' | 'Low',
  isFictional: boolean,
): string[] {
  if (isFictional) {
    return [
      'Confirm that the page is being used strictly for testing or demonstration and not shared as a real investment offer.',
      'Do not send funds or personal information based on sample claims or fictional testimonials.',
      'If you encounter similar language on a live commercial site, verify the operator with an official financial regulator first.',
    ];
  }

  const categories = new Set(findings.map((finding) => finding.category));
  const steps: string[] = [];

  if (
    categories.has('guaranteed_returns') ||
    categories.has('risk_free_investment') ||
    categories.has('double_your_money') ||
    categories.has('fixed_periodic_profit') ||
    categories.has('unrealistic_profit_percentage') ||
    categories.has('unrealistic_return_timeframe')
  ) {
    steps.push('Independently verify any return claims and check whether the organization is registered with a financial regulator.');
  }
  if (categories.has('urgency_tactic')) {
    steps.push('Pause before acting — urgency and limited-slot claims are commonly used to discourage due diligence.');
  }
  if (categories.has('suspicious_link')) {
    steps.push('Avoid logging in, downloading files, or entering payment details on unverified or shortened links.');
  }
  if (riskLevel === 'Medium' || riskLevel === 'High') {
    steps.push('Do not transfer money or share banking, UPI, or identity details until credentials are independently confirmed.');
  }
  if (steps.length === 0) {
    steps.push('Continue to verify the organization’s official registration, disclosures, and terms independently before investing.');
  }
  return steps;
}

const INPUT_META: Record<QuickInputType, { label: string; qualification: string; icon: typeof FileText }> = {
  screenshot: {
    label: 'Screenshot OCR',
    qualification: 'This is an assessment of the submitted screenshot, not personal financial advice.',
    icon: ImageIcon,
  },
  url: {
    label: 'Website URL',
    qualification: 'This is an assessment of the submitted webpage, not personal financial advice.',
    icon: Link2,
  },
  text: {
    label: 'Pasted Text',
    qualification: 'This is an assessment of the submitted text, not personal financial advice.',
    icon: FileText,
  },
};

export default function QuickAnalysisResults({
  inputType,
  result,
  onReset,
  onBackToModes,
}: QuickAnalysisResultsProps) {
  const raw = asRecord(result.raw);
  const overallAssessment = asRecord(raw.overall_assessment);
  const fictionalRaw = asRecord(raw.fictional_context);
  const extractedEvidence = asRecord(raw.extracted_evidence);

  const score = asNumber(overallAssessment.score) ?? result.overall_score;
  const maxScore = asNumber(overallAssessment.max_possible_score) ?? result.max_possible_score;
  const riskLevel = normalizeSeverity(asString(overallAssessment.risk_level) || result.risk_level || 'Low');

  const isFictional = Boolean(fictionalRaw.is_fictional_or_test_page);
  const fictionalSignals = asStringList(fictionalRaw.signals);
  const fictionalTestimonials = asStringList(fictionalRaw.testimonials);
  const fictionalSummary = asString(fictionalRaw.summary);

  const findings =
    Array.isArray(raw.findings)
      ? parseBackendFindings(raw.findings)
      : buildFallbackGroupedFindings(inputType, raw, result);

  const mainSignals = Array.from(new Set(findings.map((finding) => finding.title)));

  const fictionalOverride = isFictional
    ? findings.length > 0
      ? 'This content includes promotional risk language, but the page explicitly identifies itself as fictional or test content and should not be treated as a real fraudulent investment service.'
      : 'No suspicious promotional claims were detected, and the page explicitly identifies itself as fictional or test content.'
    : undefined;

  const backendSteps = asStringList(raw.recommended_next_steps);
  const nextSteps =
    backendSteps.length > 0
      ? backendSteps
      : buildDefaultNextSteps(findings, riskLevel, isFictional);

  const pageTitle = asString(raw.page_title);
  const finalUrl = asString(raw.final_url);
  const statusCode = asNumber(raw.status_code);
  const percentages = Array.from(
    new Set([...asStringList(raw.extracted_percentages), ...asStringList(extractedEvidence.percentages)]),
  );
  const amounts = Array.from(
    new Set([...asStringList(raw.extracted_amounts), ...asStringList(extractedEvidence.amounts)]),
  );
  const upiIds = Array.from(
    new Set([...asStringList(raw.extracted_upi_ids), ...asStringList(extractedEvidence.upi_ids)]),
  );
  const bankDetails = asStringList(raw.extracted_bank_details);
  const contactDetails = asStringList(extractedEvidence.contact_details);
  const ocrConfidence = asNumber(raw.ocr_confidence);
  const extractedOcrText = asString(raw.extracted_text);

  const hasKeyDetails =
    percentages.length > 0 ||
    amounts.length > 0 ||
    upiIds.length > 0 ||
    bankDetails.length > 0 ||
    contactDetails.length > 0 ||
    (inputType === 'url' && (Boolean(pageTitle) || Boolean(finalUrl) || statusCode !== null)) ||
    (inputType === 'screenshot' && ocrConfidence !== null);

  const MetaIcon = INPUT_META[inputType].icon;

  return (
    <div className="space-y-5" data-testid="quick-analysis-results">
      {/* Report Header */}
      <div className="card card-pad flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex min-w-0 items-start gap-3">
          <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-navy-600 bg-navy-850 text-accent-300">
            <MetaIcon className="h-5 w-5" />
          </span>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-base font-semibold text-white">Investigation Summary</h2>
              <span className="provenance-badge provenance-backend">Real analysis result</span>
            </div>
            <p className="mt-1 truncate text-xs text-slate-400">
              {INPUT_META[inputType].label} · {result.filename}
            </p>
          </div>
        </div>
        <div className="flex shrink-0 flex-wrap gap-2">
          <button type="button" onClick={onReset} className="btn-ghost px-3 py-2 text-xs">
            <RotateCcw className="h-3.5 w-3.5" /> Analyse Another Item
          </button>
          <button type="button" onClick={onBackToModes} className="btn-ghost px-3 py-2 text-xs">
            Back to Modes
          </button>
        </div>
      </div>

      {/* Contextual Notice for Self-Identified Fictional / Test Content */}
      {isFictional && (
        <section
          className="rounded-2xl border border-accent-500/35 bg-accent-500/10 p-4 sm:p-5"
          role="note"
          aria-labelledby="fictional-context-heading"
        >
          <div className="flex items-start gap-3">
            <FlaskConical className="mt-0.5 h-5 w-5 shrink-0 text-accent-300" />
            <div className="space-y-2">
              <h3 id="fictional-context-heading" className="text-sm font-semibold text-white">
                Fictional or Test Content Detected
              </h3>
              <p className="text-xs leading-relaxed text-slate-200">{fictionalSummary}</p>
              {fictionalSignals.length > 0 && (
                <ul className="space-y-1 text-xs text-slate-300">
                  {fictionalSignals.map((signal, idx) => (
                    <li key={idx} className="rounded-lg border border-accent-500/20 bg-navy-900/50 px-2.5 py-1.5 italic">
                      “{signal}”
                    </li>
                  ))}
                </ul>
              )}
              {fictionalTestimonials.length > 0 && (
                <div className="pt-1">
                  <p className="text-[11px] font-medium uppercase tracking-wider text-accent-200">
                    Labelled fictional testimonials excluded from promotional scoring
                  </p>
                  <ul className="mt-1 space-y-1 text-xs text-slate-300">
                    {fictionalTestimonials.map((item, idx) => (
                      <li key={idx} className="rounded-lg border border-accent-500/20 bg-navy-900/50 px-2.5 py-1.5 italic">
                        “{item}”
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          </div>
        </section>
      )}

      {/* Overall Risk Indicator */}
      <OverallRiskIndicatorCard
        score={score}
        maxScore={maxScore}
        riskLevel={riskLevel}
        signals={mainSignals}
        qualification={INPUT_META[inputType].qualification}
        summaryOverride={fictionalOverride}
      />

      {/* Flagged Excerpts & Reasons (grouped by category) */}
      <section className="card card-pad" aria-labelledby="qa-findings-heading">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 id="qa-findings-heading" className="text-sm font-semibold text-white">
            Flagged Excerpts &amp; Reasons
          </h3>
          {findings.length > 0 && (
            <span className="text-xs text-slate-400">
              {findings.length} {findings.length === 1 ? 'category' : 'categories'}
            </span>
          )}
        </div>

        {findings.length > 0 ? (
          <div className="mt-4 space-y-4">
            {findings.map((finding) => {
              const sevKey = finding.severity.toLowerCase() as 'low' | 'medium' | 'high';
              return (
                <article
                  key={finding.id}
                  className="rounded-xl border border-navy-700/80 bg-navy-850/70 p-4"
                >
                  <div className="flex flex-wrap items-center gap-2.5">
                    <h4 className="text-sm font-semibold text-white">{finding.title}</h4>
                    <span className={`badge px-2.5 py-0.5 text-[11px] ${riskStyles[sevKey]}`}>
                      {finding.severity}
                    </span>
                  </div>

                  {finding.excerpts.length > 0 && (
                    <div className="mt-3 space-y-2">
                      {finding.excerpts.map((excerpt, idx) => (
                        <blockquote
                          key={`${finding.id}-ex-${idx}`}
                          className={`border-l-2 px-3.5 py-2 text-sm leading-relaxed break-words ${
                            excerpt.contextual
                              ? 'border-navy-500 bg-navy-900/40 text-slate-300'
                              : 'border-primary-500/60 bg-navy-900/60 text-slate-100'
                          }`}
                        >
                          “{renderHighlightedExcerpt(excerpt.text, excerpt.highlightedPhrases)}”
                        </blockquote>
                      ))}
                    </div>
                  )}

                  {finding.explanation && (
                    <p className="mt-3 text-xs leading-relaxed text-slate-300">
                      {finding.explanation}
                    </p>
                  )}
                </article>
              );
            })}
          </div>
        ) : (
          <div className="mt-4 flex items-center gap-2.5 rounded-xl border border-navy-700/70 bg-navy-850/50 p-4 text-sm text-slate-400">
            <CheckCircle2 className="h-4 w-4 shrink-0 text-success-400" />
            <span>No suspicious excerpts were flagged in this content.</span>
          </div>
        )}

        {hasKeyDetails && (
          <div className="mt-5 border-t border-navy-700/70 pt-4">
            <p className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-400">
              Key Extracted Details
            </p>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {inputType === 'url' && pageTitle && (
                <DetailChip label="Page Title" value={pageTitle} />
              )}
              {inputType === 'url' && statusCode !== null && (
                <DetailChip label="HTTP Status" value={String(statusCode)} mono />
              )}
              {inputType === 'url' && finalUrl && (
                <DetailChip label="Final URL" value={finalUrl} mono wide />
              )}
              {inputType === 'screenshot' && ocrConfidence !== null && (
                <DetailChip label="OCR Confidence" value={`${ocrConfidence.toFixed(1)}%`} mono />
              )}
              {percentages.length > 0 && (
                <DetailList label="Percentages" items={percentages} />
              )}
              {amounts.length > 0 && (
                <DetailList label="Amounts" items={amounts} />
              )}
              {upiIds.length > 0 && (
                <DetailList label="UPI Identifiers" items={upiIds} mono />
              )}
              {bankDetails.length > 0 && (
                <DetailList label="Bank References" items={bankDetails} mono />
              )}
              {contactDetails.length > 0 && (
                <DetailList label="Contact Details" items={contactDetails} mono />
              )}
            </div>
          </div>
        )}

        {inputType === 'screenshot' && extractedOcrText && (
          <details className="mt-4 rounded-xl border border-navy-700/70 bg-navy-850/50 p-3">
            <summary className="cursor-pointer text-xs font-medium text-slate-300">
              View extracted OCR text
            </summary>
            <pre className="mt-2 max-h-40 overflow-auto whitespace-pre-wrap font-mono text-xs text-slate-400">
              {extractedOcrText}
            </pre>
          </details>
        )}
      </section>

      {/* Recommended Next Steps */}
      <section className="card card-pad" aria-labelledby="qa-next-steps-heading">
        <h3 id="qa-next-steps-heading" className="text-sm font-semibold text-white">
          Recommended Next Steps
        </h3>
        <ul className="mt-3 space-y-2">
          {nextSteps.map((step, idx) => (
            <li key={idx} className="flex items-start gap-2.5 text-sm leading-relaxed text-slate-300">
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-primary-300" />
              <span>{step}</span>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}

function DetailChip({
  label,
  value,
  mono = false,
  wide = false,
}: {
  label: string;
  value: string;
  mono?: boolean;
  wide?: boolean;
}) {
  return (
    <div className={`rounded-xl border border-navy-700/70 bg-navy-850/60 p-3 ${wide ? 'sm:col-span-2 lg:col-span-3' : ''}`}>
      <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">{label}</p>
      <p className={`mt-1 break-all text-xs text-slate-200 ${mono ? 'font-mono' : ''}`}>{value}</p>
    </div>
  );
}

function DetailList({
  label,
  items,
  mono = false,
}: {
  label: string;
  items: string[];
  mono?: boolean;
}) {
  return (
    <div className="rounded-xl border border-navy-700/70 bg-navy-850/60 p-3">
      <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500">{label}</p>
      <div className="mt-1.5 flex flex-wrap gap-1.5">
        {items.map((item, idx) => (
          <span
            key={`${idx}-${item}`}
            className={`max-w-full break-all rounded-md border border-navy-600 bg-navy-800 px-2 py-0.5 text-xs text-slate-200 ${
              mono ? 'font-mono' : ''
            }`}
          >
            {item}
          </span>
        ))}
      </div>
    </div>
  );
}
