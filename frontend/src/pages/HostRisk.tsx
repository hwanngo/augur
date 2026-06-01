import { useEffect, useState } from 'react';
import { ChevronUp, ChevronDown, Minus, AlertTriangle } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { apiGet, ApiError } from '../lib/api';
import SearchInput from '../components/SearchInput';
import Pagination from '../components/Pagination';
import { usePagination } from '../lib/usePagination';

const PAGE_SIZE = 12;

/* ──────────────────────────── Types ─────────────────────────────────────── */
export type Crit = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';
type Band = 'CRITICAL' | 'HIGH' | 'WATCH' | 'LOW' | 'CLEAR';

export interface TopScenario {
  scenario_id: string;
  name: string;
  severity: string;
  proximity: number;
}

export interface HostRow {
  hostname: string;
  zone: string;
  criticality: Crit;
  score: number;
  band: Band;
  detection_count: number;
  max_proximity: number;
  top_severity: string | null;
  top_scenarios: TopScenario[];
}

interface HostRiskResponse {
  hosts: HostRow[];
}

/* ──────────────────────── Criticality chip ──────────────────────────────── */
export const CRIT_STYLE: Record<Crit, { bg: string; fg: string }> = {
  CRITICAL: { bg: '#71221c', fg: '#ffb4ab' },
  HIGH:     { bg: '#7a4a00', fg: '#ffd28a' },
  MEDIUM:   { bg: '#39402a', fg: '#d8e08a' },
  LOW:      { bg: '#23364a', fg: '#9fc7ef' },
  UNKNOWN:  { bg: '#21262d', fg: '#8b949e' },
};

function CritChip({ level }: { level: Crit }) {
  const { bg, fg } = CRIT_STYLE[level];
  return (
    <span
      className="px-2 py-0.5 rounded-full text-xs font-bold uppercase tracking-wide"
      style={{ background: bg, color: fg }}
    >
      {level}
    </span>
  );
}

/* ──────────────────────────── Band chip ─────────────────────────────────── */
const BAND_STYLE: Record<Band, { bg: string; fg: string }> = {
  CRITICAL: { bg: '#71221c', fg: '#ffb4ab' },
  HIGH:     { bg: '#7a4a00', fg: '#ffd28a' },
  WATCH:    { bg: '#39402a', fg: '#d8e08a' },
  LOW:      { bg: '#23364a', fg: '#9fc7ef' },
  CLEAR:    { bg: '#21262d', fg: '#8b949e' },
};

function BandChip({ band }: { band: Band }) {
  const { t } = useTranslation();
  const { bg, fg } = BAND_STYLE[band];
  return (
    <span
      className="px-2 py-0.5 rounded-full text-xs font-bold uppercase tracking-wide"
      style={{ background: bg, color: fg }}
    >
      {t(`hostRisk.bands.${band}`)}
    </span>
  );
}

/* ──────────────────────────── Sorting ───────────────────────────────────── */
type SortKey = 'hostname' | 'zone' | 'criticality' | 'score' | 'band' | 'detection_count';
type SortDir = 'asc' | 'desc';

const CRIT_ORDER: Record<Crit, number> = {
  CRITICAL: 5, HIGH: 4, MEDIUM: 3, LOW: 2, UNKNOWN: 1,
};
const BAND_ORDER: Record<Band, number> = {
  CRITICAL: 5, HIGH: 4, WATCH: 3, LOW: 2, CLEAR: 1,
};

/* ──────────────────────────── Host Risk page ────────────────────────────── */
export default function HostRisk() {
  const { t } = useTranslation();
  const [hosts, setHosts] = useState<HostRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [sortKey, setSortKey] = useState<SortKey>('score');
  const [sortDir, setSortDir] = useState<SortDir>('desc');
  const [query, setQuery] = useState('');

  useEffect(() => {
    apiGet<HostRiskResponse>('/api/host_risk')
      .then((data) => { setHosts(data.hosts); setLoading(false); })
      .catch((err: unknown) => {
        setError(err instanceof ApiError ? err.message : t('hostRisk.failedLoad'));
        setLoading(false);
      });
  }, [t]);

  const handleSort = (key: SortKey) => {
    if (sortKey === key) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    else { setSortKey(key); setSortDir(key === 'score' ? 'desc' : 'asc'); }
  };

  const q = query.trim().toLowerCase();
  const filtered = hosts.filter((h) =>
    !q ||
    h.hostname.toLowerCase().includes(q) ||
    h.zone.toLowerCase().includes(q) ||
    h.band.toLowerCase().includes(q)
  );

  const sorted = [...filtered].sort((a, b) => {
    let cmp = 0;
    if (sortKey === 'criticality') cmp = CRIT_ORDER[a.criticality] - CRIT_ORDER[b.criticality];
    else if (sortKey === 'band') cmp = BAND_ORDER[a.band] - BAND_ORDER[b.band];
    else if (sortKey === 'score' || sortKey === 'detection_count') cmp = a[sortKey] - b[sortKey];
    else cmp = String(a[sortKey]) < String(b[sortKey]) ? -1 : String(a[sortKey]) > String(b[sortKey]) ? 1 : 0;
    return sortDir === 'asc' ? cmp : -cmp;
  });

  const { page, setPage, pageCount, pageItems, total, start, end } = usePagination(sorted, PAGE_SIZE);

  function SortIcon({ col }: { col: SortKey }) {
    if (sortKey !== col) return <Minus size={12} className="opacity-30" aria-hidden />;
    return sortDir === 'asc'
      ? <ChevronUp size={12} aria-hidden />
      : <ChevronDown size={12} aria-hidden />;
  }

  function Th({ col, label }: { col: SortKey; label: string }) {
    return (
      <th
        className="px-3 py-2.5 text-left text-xs font-medium cursor-pointer select-none whitespace-nowrap transition-colors hover:text-[var(--fg)]"
        style={{ color: 'var(--muted)' }}
        onClick={() => handleSort(col)}
        aria-sort={sortKey === col ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}
      >
        <span className="flex items-center gap-1">
          {label} <SortIcon col={col} />
        </span>
      </th>
    );
  }

  return (
    <div className="w-full max-w-screen-2xl mx-auto px-4 sm:px-6 lg:px-8 py-6 space-y-5">
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <h1 className="text-lg font-semibold" style={{ color: 'var(--fg)' }}>
            {t('hostRisk.title')}
          </h1>
          {!loading && !error && (
            <p className="text-xs mt-0.5 tabular-nums" style={{ color: 'var(--muted)' }}>
              {t('hostRisk.hostCount', { count: hosts.length })}
            </p>
          )}
        </div>
        {!loading && !error && (
          <SearchInput value={query} onChange={setQuery} label={t('common.search')} placeholder={t('hostRisk.search')} />
        )}
      </div>

      {loading && (
        <div className="flex items-center gap-3 py-12 justify-center">
          <div
            className="w-6 h-6 rounded-full border-2 animate-spin"
            style={{ borderColor: 'var(--border)', borderTopColor: 'var(--accent)' }}
            aria-label={t('hostRisk.loading')}
          />
          <span className="text-sm" style={{ color: 'var(--muted)' }}>
            {t('hostRisk.loading')}
          </span>
        </div>
      )}

      {error && (
        <div
          className="rounded-xl border p-4 flex items-center gap-3"
          style={{ background: '#2a1a1a', borderColor: '#a02020', color: '#ffb4ab' }}
          role="alert"
        >
          <AlertTriangle size={16} aria-hidden />
          {error}
        </div>
      )}

      {!loading && !error && hosts.length === 0 && (
        <div className="text-center py-16">
          <p className="text-sm" style={{ color: 'var(--muted)' }}>
            {t('hostRisk.empty')}
          </p>
        </div>
      )}

      {!loading && !error && hosts.length > 0 && (
        <div className="rounded-xl border overflow-x-auto" style={{ borderColor: 'var(--border)' }}>
          <table className="w-full min-w-[720px] text-sm" aria-label={t('hostRisk.ariaLabel')}>
            <thead style={{ background: 'var(--panel)' }}>
              <tr style={{ borderBottom: '1px solid var(--border)' }}>
                <Th col="hostname" label={t('hostRisk.table.host')} />
                <Th col="zone" label={t('hostRisk.table.zone')} />
                <Th col="criticality" label={t('hostRisk.table.criticality')} />
                <Th col="score" label={t('hostRisk.table.score')} />
                <Th col="band" label={t('hostRisk.table.band')} />
                <Th col="detection_count" label={t('hostRisk.table.detections')} />
                <th className="px-3 py-2.5 text-left text-xs font-medium" style={{ color: 'var(--muted)' }}>
                  {t('hostRisk.table.scenarios')}
                </th>
              </tr>
            </thead>
            <tbody>
              {pageItems.map((h) => (
                <tr
                  key={h.hostname}
                  className="transition-colors hover:bg-[#1e242c]"
                  style={{ borderBottom: '1px solid var(--border)' }}
                >
                  <td className="px-3 py-2.5 font-medium font-mono text-xs" style={{ color: 'var(--fg)' }}>
                    {h.hostname}
                  </td>
                  <td className="px-3 py-2.5 text-xs" style={{ color: 'var(--muted)' }}>
                    {h.zone}
                  </td>
                  <td className="px-3 py-2.5">
                    <CritChip level={h.criticality} />
                  </td>
                  <td className="px-3 py-2.5 text-xs tabular-nums" style={{ color: 'var(--fg)' }}>
                    {h.score}
                  </td>
                  <td className="px-3 py-2.5">
                    <BandChip band={h.band} />
                  </td>
                  <td className="px-3 py-2.5 text-xs tabular-nums" style={{ color: 'var(--muted)' }}>
                    {h.detection_count}
                  </td>
                  <td className="px-3 py-2.5 text-xs" style={{ color: 'var(--muted)' }}>
                    {h.top_scenarios.length === 0 ? '—' : (
                      <>
                        {h.top_scenarios[0].name}
                        {h.top_scenarios.length > 1 && (
                          <span className="ml-1 opacity-70">
                            {t('hostRisk.moreScenarios', { count: h.top_scenarios.length - 1 })}
                          </span>
                        )}
                      </>
                    )}
                  </td>
                </tr>
              ))}
              {sorted.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-3 py-8 text-center text-sm" style={{ color: 'var(--muted)' }}>
                    {t('common.noMatches')}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {!loading && !error && hosts.length > 0 && (
        <Pagination page={page} pageCount={pageCount} total={total} start={start} end={end} onPage={setPage} />
      )}
    </div>
  );
}
