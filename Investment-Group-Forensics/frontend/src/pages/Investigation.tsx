import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  ChartNoAxesGantt,
  CheckCircle2,
  FileText,
  Ghost,
  ImageIcon,
  Link2,
  MessagesSquare,
  Network,
  Radar,
  Type,
  Users,
  Zap,
} from 'lucide-react';
import PageHeader from '@/components/navigation/PageHeader';
import FileDropzone from '@/components/upload/FileDropzone';
import URLInput from '@/components/upload/URLInput';
import TextInput from '@/components/upload/TextInput';
import ErrorState from '@/components/common/ErrorState';
import QuickAnalysisResults, { type QuickInputType } from '@/components/dashboard/QuickAnalysisResults';
import { useInvestigation } from '@/context/InvestigationContext';
import { analyzeChat, analyzeScreenshot, analyzeText, analyzeUrl } from '@/services/investigationService';
import { isBackendAnalysisResponse, type BackendAnalysisResponse, type InvestigationResult } from '@/types/investigation';
import { isBackendConfigured } from '@/services/api';
import { getProvenanceBadgeClass, getProvenanceLabel } from '@/utils/provenance';

type InvestigationMode = 'select' | 'group' | 'quick';

const QUICK_TABS: { id: QuickInputType; label: string; icon: typeof ImageIcon }[] = [
  { id: 'screenshot', label: 'Screenshot', icon: ImageIcon },
  { id: 'url', label: 'Website URL', icon: Link2 },
  { id: 'text', label: 'Text', icon: Type },
];

const GROUP_INPUTS = [
  'WhatsApp TXT exports',
  'Telegram JSON exports',
  'Telegram HTML exports',
];

const GROUP_HIGHLIGHTS = [
  { label: 'Ghost Town Replay', icon: Ghost },
  { label: 'Pivot Timeline', icon: ChartNoAxesGantt },
  { label: 'Crowd Signals', icon: MessagesSquare },
  { label: 'X-ray Map', icon: Network },
];

const QUICK_INPUTS = [
  'Screenshot (PNG/JPG)',
  'Website URL',
  'Pasted text',
];

const CHAT_ACCEPT = '.txt,.json,.html,.htm';
const IMAGE_ACCEPT = '.jpg,.jpeg,.png';
const MAX_FILE_SIZE = 10 * 1024 * 1024;

function validateChat(file: File): string | null {
  if (!/\.(txt|json|html|htm)$/i.test(file.name)) return 'Upload WhatsApp .txt or Telegram .json, .html, or .htm.';
  if (file.size > MAX_FILE_SIZE) return 'File is too large. Maximum size is 10 MB.';
  return null;
}

function validateImage(file: File): string | null {
  if (!/\.(jpg|jpeg|png)$/i.test(file.name)) return 'Upload a JPG, JPEG, or PNG screenshot.';
  if (file.size > MAX_FILE_SIZE) return 'File is too large. Maximum size is 10 MB.';
  return null;
}

export default function Investigation() {
  const navigate = useNavigate();
  const { investigation, setInvestigation, setLoading, loading, pushToast } = useInvestigation();
  const [mode, setMode] = useState<InvestigationMode>('select');
  const [quickTab, setQuickTab] = useState<QuickInputType>('screenshot');
  const [chatFile, setChatFile] = useState<File | null>(null);
  const [imageFile, setImageFile] = useState<File | null>(null);
  const [text, setText] = useState('');
  const [url, setUrl] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [quickResult, setQuickResult] = useState<{
    type: QuickInputType;
    data: BackendAnalysisResponse & { raw?: unknown };
  } | null>(null);

  const switchMode = (nextMode: InvestigationMode) => {
    setMode(nextMode);
    setError(null);
  };

  const runGroupAnalysis = async (fn: () => Promise<InvestigationResult>) => {
    setLoading(true);
    setError(null);
    try {
      const result = await fn();
      setInvestigation(result);
      pushToast('success', 'Real backend analysis data loaded.');
      setTimeout(() => navigate('/dashboard'), 700);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Analysis failed unexpectedly.';
      setError(message);
      pushToast('error', message);
    } finally {
      setLoading(false);
    }
  };

  const runQuickAnalysis = async (
    type: QuickInputType,
    fn: () => Promise<InvestigationResult>,
  ) => {
    setLoading(true);
    setError(null);
    setQuickResult(null);
    try {
      const result = await fn();
      if (!isBackendAnalysisResponse(result)) {
        throw new Error('Unexpected response format received from the analysis backend.');
      }
      setQuickResult({ type, data: result as BackendAnalysisResponse & { raw?: unknown } });
      pushToast('success', 'Quick analysis completed using real backend data.');
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Analysis failed unexpectedly.';
      setError(message);
      pushToast('error', message);
    } finally {
      setLoading(false);
    }
  };

  const pageSubtitle =
    mode === 'group'
      ? 'Upload a WhatsApp or Telegram export to run full Group Forensics across coordinated activity, timelines, and message clusters.'
      : mode === 'quick'
        ? 'Assess an individual screenshot, public website URL, or pasted pitch without generating group-level visualizations.'
        : 'Choose full Group Forensics for exported group chats or Quick Analysis for a single suspicious item.';

  return (
    <div className="mx-auto max-w-6xl">
      <PageHeader
        title="New Investigation"
        subtitle={pageSubtitle}
        breadcrumbs={[{ label: 'Home', to: '/' }, { label: 'Investigation' }]}
        actions={<span className={getProvenanceBadgeClass(investigation)}>{getProvenanceLabel(investigation)}</span>}
      />

      {!isBackendConfigured() && (
        <div className="mb-6 flex items-start gap-2.5 rounded-xl border border-warning-400/30 bg-warning-400/10 p-4 text-sm text-warning-400" role="note">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>The analysis backend is not configured. Real investigations cannot run; no mock result will be substituted.</span>
        </div>
      )}

      {mode === 'select' && (
        <>
          <div className="grid gap-6 lg:grid-cols-2 lg:items-stretch">
            {/* LEFT CARD — Group Forensics (Primary) */}
            <section
              className="flex flex-col rounded-2xl border border-primary-500/50 bg-navy-900/90 p-6 shadow-card ring-1 ring-primary-500/15 transition-colors hover:border-primary-400/70 sm:p-7"
              aria-labelledby="group-forensics-title"
            >
              <div className="flex items-start justify-between gap-4">
                <span className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl bg-primary-600/20 text-primary-300 ring-1 ring-primary-500/40">
                  <Users className="h-6 w-6" />
                </span>
                <span className="rounded-full border border-primary-400/35 bg-primary-500/15 px-3 py-1 text-[11px] font-semibold uppercase tracking-wider text-primary-200">
                  Core Investigation
                </span>
              </div>

              <h2 id="group-forensics-title" className="mt-5 text-2xl font-semibold tracking-tight text-white">
                Group Forensics
              </h2>
              <p className="mt-2.5 text-sm leading-relaxed text-slate-300">
                Investigate coordinated activity, suspicious communication patterns and manufactured consensus across group conversations.
              </p>

              <div className="mt-6">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Supported inputs
                </p>
                <ul className="mt-2.5 space-y-2 text-sm text-slate-200">
                  {GROUP_INPUTS.map((item) => (
                    <li key={item} className="flex items-center gap-2">
                      <CheckCircle2 className="h-4 w-4 shrink-0 text-primary-300" />
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="mt-6">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Included forensic views
                </p>
                <div className="mt-2.5 grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {GROUP_HIGHLIGHTS.map(({ label, icon: Icon }) => (
                    <div
                      key={label}
                      className="flex items-center gap-2 rounded-xl border border-navy-700/80 bg-navy-850/70 px-3 py-2 text-xs font-medium text-slate-200"
                    >
                      <Icon className="h-3.5 w-3.5 shrink-0 text-primary-300" />
                      <span>{label}</span>
                    </div>
                  ))}
                </div>
              </div>

              <div className="mt-auto pt-7">
                <button
                  type="button"
                  onClick={() => switchMode('group')}
                  className="btn-primary w-full py-3"
                >
                  Start Group Investigation <ArrowRight className="h-4 w-4" />
                </button>
              </div>
            </section>

            {/* RIGHT CARD — Quick Analysis (Secondary) */}
            <section
              className="flex flex-col rounded-2xl border border-navy-700/80 bg-navy-900/70 p-6 shadow-card transition-colors hover:border-navy-600 sm:p-7"
              aria-labelledby="quick-analysis-title"
            >
              <div className="flex items-start justify-between gap-4">
                <span className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl border border-navy-600 bg-navy-850 text-accent-300">
                  <Zap className="h-5 w-5" />
                </span>
                <span className="rounded-full border border-navy-600 bg-navy-850 px-3 py-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Single Item
                </span>
              </div>

              <h2 id="quick-analysis-title" className="mt-5 text-2xl font-semibold tracking-tight text-white">
                Quick Analysis
              </h2>
              <p className="mt-2.5 text-sm leading-relaxed text-slate-400">
                Quickly assess an individual suspicious investment pitch, website or piece of content.
              </p>

              <div className="mt-6">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Supported inputs
                </p>
                <ul className="mt-2.5 space-y-2 text-sm text-slate-300">
                  {QUICK_INPUTS.map((item) => (
                    <li key={item} className="flex items-center gap-2">
                      <CheckCircle2 className="h-4 w-4 shrink-0 text-slate-500" />
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="mt-6 rounded-xl border border-navy-700/70 bg-navy-850/45 p-3.5 text-xs leading-relaxed text-slate-400">
                Returns a structured assessment with risk score, indicators, extracted evidence, explanation, and analysis limitations. Does not generate group activity charts.
              </div>

              <div className="mt-auto pt-7">
                <button
                  type="button"
                  onClick={() => switchMode('quick')}
                  className="btn-ghost w-full py-3"
                >
                  Start Quick Analysis <ArrowRight className="h-4 w-4" />
                </button>
              </div>
            </section>
          </div>

          <div className="card mt-6 flex flex-col items-start justify-between gap-4 p-5 sm:flex-row sm:items-center">
            <div className="flex items-start gap-3">
              <FileText className="mt-0.5 h-5 w-5 shrink-0 text-primary-300" />
              <div>
                <h3 className="text-sm font-semibold text-white">Real backend analysis only</h3>
                <p className="mt-1 text-xs text-slate-400">
                  Every workflow sends requests to your FastAPI backend; errors never fall back to mock data.
                </p>
              </div>
            </div>
            <button onClick={() => navigate('/dashboard')} className="btn-ghost shrink-0" disabled={loading}>
              Go to Dashboard <ArrowRight className="h-4 w-4" />
            </button>
          </div>
        </>
      )}

      {mode === 'group' && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <button
              type="button"
              onClick={() => switchMode('select')}
              className="btn-ghost px-3 py-2 text-xs"
              disabled={loading}
            >
              <ArrowLeft className="h-3.5 w-3.5" /> Back to Investigation Options
            </button>
            <button
              type="button"
              onClick={() => navigate('/dashboard')}
              className="btn-ghost px-3 py-2 text-xs"
              disabled={loading}
            >
              Go to Dashboard <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>

          {error && (
            <ErrorState
              title="Analysis could not start"
              message={error}
              onRetry={() => setError(null)}
            />
          )}

          {loading && (
            <div className="card card-pad" role="status">
              <p className="flex items-center gap-2 text-sm text-slate-300">
                <Radar className="h-4 w-4 animate-pulse text-primary-400" /> Processing backend group analysis…
              </p>
            </div>
          )}

          <section className="card card-pad">
            <div className="flex items-start gap-3">
              <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-primary-600/20 text-primary-300 ring-1 ring-primary-500/40">
                <Users className="h-5 w-5" />
              </span>
              <div>
                <h2 className="text-base font-semibold text-white">Group Forensics — Chat Export</h2>
                <p className="mt-1 text-xs text-slate-400">
                  WhatsApp .txt · Telegram .json, .html, or .htm (up to 10 MB)
                </p>
              </div>
            </div>
            <div className="mt-5">
              <FileDropzone
                accept={CHAT_ACCEPT}
                label="Drag & drop a chat export here"
                hint="Supported exports up to 10 MB"
                file={chatFile}
                onFile={setChatFile}
                validate={validateChat}
                uploading={loading}
              />
            </div>
            <button
              onClick={() => void runGroupAnalysis(() => analyzeChat(chatFile!))}
              disabled={!chatFile || loading}
              className="btn-primary mt-4 w-full"
            >
              <Radar className="h-4 w-4" /> Analyse Chat Export
            </button>
          </section>
        </div>
      )}

      {mode === 'quick' && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <button
              type="button"
              onClick={() => switchMode('select')}
              className="btn-ghost px-3 py-2 text-xs"
              disabled={loading}
            >
              <ArrowLeft className="h-3.5 w-3.5" /> Back to Investigation Options
            </button>
          </div>

          <div className="flex flex-wrap gap-2" role="tablist" aria-label="Quick Analysis input type">
            {QUICK_TABS.map(({ id, label, icon: Icon }) => (
              <button
                key={id}
                type="button"
                role="tab"
                aria-selected={quickTab === id}
                disabled={loading}
                onClick={() => {
                  setQuickTab(id);
                  setError(null);
                  setQuickResult(null);
                }}
                className={`chip ${quickTab === id ? 'chip-active' : ''} px-4 py-2 text-sm`}
              >
                <Icon className="h-4 w-4" /> {label}
              </button>
            ))}
          </div>

          {error && (
            <ErrorState
              title="Analysis could not start"
              message={error}
              onRetry={() => setError(null)}
            />
          )}

          {loading && (
            <div className="card card-pad" role="status">
              <p className="flex items-center gap-2 text-sm text-slate-300">
                <Radar className="h-4 w-4 animate-pulse text-primary-400" /> Processing backend analysis…
              </p>
            </div>
          )}

          {quickResult ? (
            <QuickAnalysisResults
              inputType={quickResult.type}
              result={quickResult.data}
              onReset={() => {
                setQuickResult(null);
                setError(null);
              }}
              onBackToModes={() => switchMode('select')}
            />
          ) : (
            <>
              {quickTab === 'screenshot' && (
                <section className="card card-pad">
                  <h2 className="text-base font-semibold text-white">Screenshot OCR</h2>
                  <p className="mt-1 text-xs text-slate-400">
                    JPG, JPEG, or PNG up to 10 MB. Text is extracted locally with Tesseract OCR on the backend.
                  </p>
                  <div className="mt-4">
                    <FileDropzone
                      accept={IMAGE_ACCEPT}
                      label="Upload a screenshot"
                      hint="JPG, JPEG or PNG up to 10 MB"
                      file={imageFile}
                      onFile={setImageFile}
                      validate={validateImage}
                      preview
                      uploading={loading}
                    />
                  </div>
                  <button
                    onClick={() => void runQuickAnalysis('screenshot', () => analyzeScreenshot(imageFile!))}
                    disabled={!imageFile || loading}
                    className="btn-primary mt-4 w-full"
                  >
                    <Radar className="h-4 w-4" /> Analyse Screenshot
                  </button>
                </section>
              )}

              {quickTab === 'url' && (
                <section className="card card-pad">
                  <h2 className="text-base font-semibold text-white">Website URL Investigation</h2>
                  <p className="mt-1 mb-4 text-xs text-slate-400">
                    Safely fetches and assesses a public HTTP(S) webpage. Private and internal addresses are rejected.
                  </p>
                  <URLInput
                    value={url}
                    onChange={setUrl}
                    onAnalyse={() => void runQuickAnalysis('url', () => analyzeUrl(url))}
                    busy={loading}
                  />
                </section>
              )}

              {quickTab === 'text' && (
                <section className="card card-pad">
                  <h2 className="text-base font-semibold text-white">Pasted Text Analysis</h2>
                  <p className="mt-1 mb-4 text-xs text-slate-400">
                    Paste a suspicious investment pitch, forwarded message, or promotional text to check for risk indicators.
                  </p>
                  <TextInput
                    value={text}
                    onChange={setText}
                    onAnalyse={() => void runQuickAnalysis('text', () => analyzeText(text))}
                    busy={loading}
                  />
                </section>
              )}
            </>
          )}
        </div>
      )}
    </div>
  );
}
