import { useEffect, useState, useCallback } from 'react';
import { Check, Circle, Copy, ChevronDown, ChevronRight, AlertTriangle, ExternalLink } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router-dom';
import { apiGet } from '../lib/api';
import useAuthStore from '../store/auth';
import SearchInput from '../components/SearchInput';
import Pagination from '../components/Pagination';
import TimeRangePicker, { type TimeRange } from '../components/TimeRangePicker';
import ExportCsvButton from '../components/ExportCsvButton';
import SavedFilters from '../components/SavedFilters';
import { usePagination } from '../lib/usePagination';
import { toCsv, downloadCsv, downloadJson, dateStamp, type CsvColumn } from '../lib/csv';
import { dedupKey } from '../lib/dedup';
import { formatCriteria, formatTemporal, formatStall, type Temporal, type Stall } from '../lib/nextStep';

const PAGE_SIZE = 8;

/* ──────────────────────────── Types ─────────────────────────────────────── */
interface MatchedStep {
  step_id: number;
  name: string;
  host: string;
  timestamp?: string | null;
}
interface MissingStep {
  step_id: number;
  name: string;
  matching_criteria?: Record<string, unknown>;
  temporal?: Temporal | null;
}
interface HuntingQuery {
  engine: string;
  query?: string;
  query_path?: string;
}
export interface Detection {
  scenario_id: string;
  name: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  proximity: number;
  matched_steps: MatchedStep[];
  missing_steps: MissingStep[];
  affected_hosts: string[];
  affected_zones: string[];
  hunting_queries: HuntingQuery[];
  stall?: Stall;
}

/** Serialisable saved-filter snapshot for the Dashboard. */
export interface DashboardFilter {
  severity: string;
  zone: string;
  minProximity: number;
  range: TimeRange;
}

/* ──────────────────────────── Toast ─────────────────────────────────────── */
interface ToastState { message: string; type: 'success' | 'error' }

/* ──────────────────────────── CSV columns ───────────────────────────────── */
const DETECTION_CSV_COLUMNS: CsvColumn<Detection>[] = [
  { header: 'scenario_id', value: (d) => d.scenario_id },
  { header: 'name', value: (d) => d.name },
  { header: 'severity', value: (d) => d.severity },
  { header: 'proximity', value: (d) => d.proximity },
  { header: 'matched_steps', value: (d) => d.matched_steps.length },
  { header: 'total_steps', value: (d) => d.matched_steps.length + d.missing_steps.length },
  { header: 'affected_hosts', value: (d) => d.affected_hosts.join('; ') },
  { header: 'affected_zones', value: (d) => d.affected_zones.join('; ') },
];

/* ──────────────────────────── Severity chip ─────────────────────────────── */
const SEV_STYLE: Record<Detection['severity'], { bg: string; fg: string }> = {
  CRITICAL: { bg: '#71221c', fg: '#ffb4ab' },
  HIGH:     { bg: '#7a4a00', fg: '#ffd28a' },
  MEDIUM:   { bg: '#39402a', fg: '#d8e08a' },
  LOW:      { bg: '#23364a', fg: '#9fc7ef' },
};

function SevChip({ level }: { level: Detection['severity'] }) {
  const { bg, fg } = SEV_STYLE[level];
  return (
    <span
      className="px-2 py-0.5 rounded-full text-xs font-bold tabular-nums uppercase tracking-wide flex-shrink-0"
      style={{ background: bg, color: fg }}
      aria-label={`Severity: ${level}`}
    >
      {level}
    </span>
  );
}

/* ──────────────────────────── Copy button ───────────────────────────────── */
function CopyButton({ text }: { text: string }) {
  const { t } = useTranslation();
  const [copied, setCopied] = useState(false);
  const handleCopy = () => {
    void navigator.clipboard.writeText(text).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1200);
    });
  };
  return (
    <button
      type="button"
      onClick={handleCopy}
      className="btn-ghost px-2 py-1 text-xs flex items-center gap-1"
      aria-label={copied ? t('dashboard.copied') : t('dashboard.copyToClipboard')}
    >
      {copied ? <Check size={12} aria-hidden /> : <Copy size={12} aria-hidden />}
      {copied ? t('dashboard.copied') : t('dashboard.copy')}
    </button>
  );
}

/* ──────────────────────────── Detection card ────────────────────────────── */
function DetectionCard({ d, onOpenCase }: { d: Detection; onOpenCase: (d: Detection) => void }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const pct = Math.round(d.proximity * 100);
  const matched = d.matched_steps.length;
  const total = matched + d.missing_steps.length;
  const { bg: sevBg } = SEV_STYLE[d.severity];

  return (
    <div
      className="rounded-xl border p-4 space-y-3 transition-shadow duration-200 hover:shadow-lg"
      style={{ background: 'var(--panel)', borderColor: 'var(--border)' }}
    >
      {/* Header row */}
      <div className="flex items-center gap-3 flex-wrap">
        <SevChip level={d.severity} />
        <span className="font-semibold text-sm flex-1 min-w-0 truncate" style={{ color: 'var(--fg)' }}>
          {d.name}
        </span>
        <div className="flex items-center gap-2 flex-shrink-0">
          {/* Proximity bar */}
          <div
            className="w-32 h-2 rounded-full overflow-hidden flex-shrink-0"
            style={{ background: 'var(--border)' }}
            role="progressbar"
            aria-valuenow={pct}
            aria-valuemin={0}
            aria-valuemax={100}
            aria-label={`Proximity ${pct}%`}
          >
            <div
              className="h-full rounded-full transition-all duration-300"
              style={{ width: `${pct}%`, background: sevBg !== '#23364a' ? 'var(--accent)' : '#9fc7ef' }}
            />
          </div>
          <span className="text-sm font-bold tabular-nums" style={{ color: 'var(--fg)' }}>
            {matched}/{total} &bull; {pct}%
          </span>
          <button
            type="button"
            onClick={() => onOpenCase(d)}
            className="btn-ghost px-2 py-1 text-xs flex items-center gap-1 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus)]"
            aria-label={t('dashboard.openCase')}
          >
            <ExternalLink size={12} aria-hidden />
            {t('dashboard.openCase')}
          </button>
        </div>
      </div>

      {/* Meta */}
      <div className="text-xs space-x-2" style={{ color: 'var(--muted)' }}>
        <span>{d.scenario_id}</span>
        <span>&bull;</span>
        <span>hosts: {d.affected_hosts.join(', ')}</span>
        <span>&bull;</span>
        <span>zones: {d.affected_zones.join(', ')}</span>
      </div>

      {/* F3 — "why it stalled" near-miss line (partial detections only) */}
      {d.stall && (
        <div className="flex items-start gap-2 text-xs" style={{ color: 'var(--muted)' }}>
          <AlertTriangle size={12} className="mt-0.5 flex-shrink-0" aria-hidden />
          <span>{t('dashboard.whyStalled', { reason: formatStall(d.stall) })}</span>
        </div>
      )}

      {/* Expandable steps + queries */}
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        className="flex items-center gap-1 text-xs transition-colors duration-150 cursor-pointer"
        style={{ color: 'var(--muted)' }}
        aria-expanded={open}
      >
        {open ? <ChevronDown size={13} aria-hidden /> : <ChevronRight size={13} aria-hidden />}
        {t('dashboard.stepsAndQueries')}
      </button>

      {open && (
        <div className="space-y-3 pt-1">
          {/* Steps */}
          <ul className="space-y-1 text-xs">
            {d.matched_steps.map((s) => (
              <li key={s.step_id} className="flex items-start gap-2" style={{ color: 'var(--accent)' }}>
                <Check size={12} className="mt-0.5 flex-shrink-0" aria-hidden />
                <span>
                  <span className="font-medium tabular-nums">{s.step_id}.</span> {s.name}
                  {s.host && (
                    <span style={{ color: 'var(--muted)' }}>
                      {' '}@{s.host}{s.timestamp ? ` ${s.timestamp}` : ''}
                    </span>
                  )}
                </span>
              </li>
            ))}
            {d.missing_steps.map((s) => {
              const criteria = formatCriteria(s.matching_criteria);
              const temporal = formatTemporal(s.temporal);
              const hasGuidance = criteria !== '' || temporal !== null;
              return (
                <li key={s.step_id} className="flex items-start gap-2" style={{ color: 'var(--muted)' }}>
                  <Circle size={12} className="mt-0.5 flex-shrink-0" aria-hidden />
                  <span>
                    <span className="font-medium tabular-nums">{s.step_id}.</span> {s.name}
                    {hasGuidance && (
                      <span className="block mt-0.5" style={{ color: 'var(--muted)' }}>
                        {t('dashboard.nextStep', { name: s.name })}
                        {criteria !== '' && <> — {t('dashboard.lookFor', { criteria })}</>}
                        {temporal !== null && <>; {temporal}</>}
                      </span>
                    )}
                  </span>
                </li>
              );
            })}
          </ul>

          {/* Hunting queries */}
          {d.hunting_queries.map((q, i) => {
            const text = q.query ?? q.query_path ?? '';
            return (
              <div
                key={i}
                className="rounded-lg border p-3 space-y-2"
                style={{ background: 'var(--bg)', borderColor: 'var(--border)' }}
              >
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium uppercase tracking-widest" style={{ color: 'var(--muted)' }}>
                    {q.engine}
                  </span>
                  <CopyButton text={text} />
                </div>
                <pre
                  className="text-xs whitespace-pre-wrap break-all font-mono"
                  style={{ color: 'var(--fg)', margin: 0 }}
                >
                  {text}
                </pre>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

/* ──────────────────────────── Dashboard page ────────────────────────────── */
export default function Dashboard() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const user = useAuthStore((s) => s.user);
  const [all, setAll] = useState<Detection[]>([]);
  const [loading, setLoading] = useState(true);
  const [fetchError, setFetchError] = useState<string | null>(null);
  const [minProximity, setMinProximity] = useState(0.3);
  const [query, setQuery] = useState('');
  const [severity, setSeverity] = useState('');
  const [zone, setZone] = useState('');
  const [range, setRange] = useState<TimeRange>({ preset: 'all', from: null, to: null });
  const [toast, setToast] = useState<ToastState | null>(null);
  const showToast = useCallback((message: string, type: 'success' | 'error' = 'success') => {
    setToast({ message, type });
    setTimeout(() => setToast(null), 4000);
  }, []);

  const applySavedFilter = useCallback((f: DashboardFilter) => {
    setSeverity(f.severity);
    setZone(f.zone);
    setMinProximity(f.minProximity);
    setRange(f.range);
  }, []);

  const openCase = useCallback(
    (d: Detection) => {
      navigate(`/alerts?dedup_key=${encodeURIComponent(dedupKey(d.scenario_id, d.affected_hosts))}`);
    },
    [navigate]
  );

  // Fetch on mount + whenever the time range changes (windowing re-runs the engine server-side).
  useEffect(() => {
    const params = new URLSearchParams({ min_proximity: '0' });
    if (range.from) params.set('from', range.from);
    if (range.to) params.set('to', range.to);
    setLoading(true);
    apiGet<Detection[]>(`/api/detections?${params.toString()}`)
      .then((data) => {
        setAll(data);
        setLoading(false);
      })
      .catch((err: unknown) => {
        setFetchError(err instanceof Error ? err.message : 'Failed to load detections');
        setLoading(false);
      });
  }, [range.from, range.to]);

  // Zone option union computed client-side from the loaded detections.
  const zoneOptions = Array.from(
    new Set(all.flatMap((d) => d.affected_zones))
  ).sort();

  // Client-side filter: severity + zone + proximity slider + free-text search
  const q = query.trim().toLowerCase();
  const filtered = all.filter((d) => {
    if (d.proximity < minProximity) return false;
    if (severity && d.severity !== severity) return false;
    if (zone && !d.affected_zones.includes(zone)) return false;
    if (!q) return true;
    return (
      d.name.toLowerCase().includes(q) ||
      d.scenario_id.toLowerCase().includes(q) ||
      d.affected_hosts.some((h) => h.toLowerCase().includes(q))
    );
  });

  const { page, setPage, pageCount, pageItems, total, start, end } = usePagination(filtered, PAGE_SIZE);

  const handleSlider = useCallback((e: React.ChangeEvent<HTMLInputElement>) => {
    setMinProximity(Number(e.target.value));
  }, []);

  const handleExport = useCallback(() => {
    downloadCsv(`augur-detections-${dateStamp()}.csv`, toCsv(filtered, DETECTION_CSV_COLUMNS));
  }, [filtered]);

  const handleExportLayer = useCallback(() => {
    const params = new URLSearchParams({
      type: 'detections',
      min_proximity: String(minProximity),  // [AUDIT #4] slider state, NOT the fetch param (0)
    });
    if (range.from) params.set('from', range.from);
    if (range.to) params.set('to', range.to);
    apiGet<unknown>(`/api/navigator_layer?${params.toString()}`)
      .then((layer) => downloadJson(`augur-attack-detections-${dateStamp()}.json`, layer))
      .catch((err: unknown) => showToast(err instanceof Error ? err.message : 'Export failed', 'error'));
  }, [minProximity, range.from, range.to, showToast]);

  return (
    <div className="w-full max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-6 space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <h1 className="text-lg font-semibold" style={{ color: 'var(--fg)' }}>
            {t('dashboard.title')}
          </h1>
          {!loading && !fetchError && (
            <p className="text-xs mt-0.5 tabular-nums" style={{ color: 'var(--muted)' }}>
              {t('dashboard.detectionCount', {
                count: filtered.length,
                proximity: minProximity.toFixed(2),
              })}
            </p>
          )}
        </div>

        {/* Time range + filters + search + slider */}
        <div className="flex items-center gap-3 flex-wrap">
        <TimeRangePicker value={range} onChange={setRange} label={t('common.timeRange.label')} />
        {!loading && !fetchError && (
          <>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            aria-label={t('dashboard.filters.severity')}
            className="px-2.5 py-1.5 text-xs rounded-lg border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus)]"
            style={{ background: 'var(--bg)', borderColor: 'var(--border)', color: 'var(--fg)' }}
          >
            <option value="">{t('dashboard.filters.allSeverities')}</option>
            {(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
          <select
            value={zone}
            onChange={(e) => setZone(e.target.value)}
            aria-label={t('dashboard.filters.zone')}
            className="px-2.5 py-1.5 text-xs rounded-lg border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus)]"
            style={{ background: 'var(--bg)', borderColor: 'var(--border)', color: 'var(--fg)' }}
          >
            <option value="">{t('dashboard.filters.allZones')}</option>
            {zoneOptions.map((z) => (
              <option key={z} value={z}>{z}</option>
            ))}
          </select>
          </>
        )}
        {!loading && !fetchError && (
          <SearchInput value={query} onChange={setQuery} label={t('common.search')} placeholder={t('dashboard.search')} />
        )}
        <label className="flex items-center gap-3 flex-shrink-0" htmlFor="min-proximity">
          <span className="text-xs" style={{ color: 'var(--muted)' }}>
            {t('dashboard.minProximity')}
          </span>
          <input
            id="min-proximity"
            type="range"
            min={0}
            max={1}
            step={0.05}
            value={minProximity}
            onChange={handleSlider}
            className="w-36"
            aria-label={`${t('dashboard.minProximity')}: ${minProximity.toFixed(2)}`}
          />
          <span className="text-sm font-bold tabular-nums w-10" style={{ color: 'var(--fg)' }}>
            {minProximity.toFixed(2)}
          </span>
        </label>
        {!loading && !fetchError && (
          <SavedFilters<DashboardFilter>
            scope="dashboard"
            user={user}
            current={{ severity, zone, minProximity, range }}
            onApply={applySavedFilter}
            show={showToast}
          />
        )}
        {!loading && !fetchError && (
          <ExportCsvButton onExport={handleExport} disabled={filtered.length === 0} label={t('common.exportCsv')} />
        )}
        {!loading && !fetchError && (
          <ExportCsvButton onExport={handleExportLayer} disabled={false} label={t('common.exportAttackLayer')} />
        )}
        </div>
      </div>

      {/* Loading */}
      {loading && (
        <div className="flex items-center gap-3 py-12 justify-center">
          <div
            className="w-6 h-6 rounded-full border-2 border-t-[var(--accent)] animate-spin"
            style={{ borderColor: 'var(--border)', borderTopColor: 'var(--accent)' }}
            aria-label={t('dashboard.loading')}
          />
          <span className="text-sm" style={{ color: 'var(--muted)' }}>
            {t('dashboard.loading')}
          </span>
        </div>
      )}

      {/* Error */}
      {fetchError && (
        <div
          className="rounded-xl border p-4 flex items-center gap-3"
          style={{ background: '#2a1a1a', borderColor: '#a02020', color: '#ffb4ab' }}
          role="alert"
        >
          <AlertTriangle size={16} aria-hidden />
          <span className="text-sm">{fetchError}</span>
        </div>
      )}

      {/* Empty */}
      {!loading && !fetchError && filtered.length === 0 && (
        <div className="text-center py-16">
          <p className="text-sm" style={{ color: 'var(--muted)' }}>
            {q ? t('common.noMatches') : t('dashboard.emptyState')}
          </p>
        </div>
      )}

      {/* Cards */}
      <div className="space-y-4">
        {pageItems.map((d) => (
          <DetectionCard key={d.scenario_id} d={d} onOpenCase={openCase} />
        ))}
      </div>

      {!loading && !fetchError && (
        <Pagination page={page} pageCount={pageCount} total={total} start={start} end={end} onPage={setPage} />
      )}

      {toast && (
        <div
          role="alert"
          aria-live="polite"
          className="fixed bottom-5 right-5 z-50 flex items-center gap-3 px-4 py-3 rounded-lg border text-sm shadow-lg"
          style={{
            background: toast.type === 'success' ? '#162920' : '#2a1a1a',
            borderColor: toast.type === 'success' ? '#3fb950' : '#a02020',
            color: toast.type === 'success' ? '#3fb950' : '#ffb4ab',
          }}
        >
          {toast.message}
        </div>
      )}
    </div>
  );
}
