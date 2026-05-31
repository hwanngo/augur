import { useEffect, useState } from 'react';
import { ChevronUp, ChevronDown, Minus, AlertTriangle, Crosshair } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { apiGet, ApiError } from '../lib/api';
import SearchInput from '../components/SearchInput';
import Pagination from '../components/Pagination';
import { usePagination } from '../lib/usePagination';

const PAGE_SIZE = 12;
const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const;

interface MitreMapping {
  tactic: string;
  technique: string;
}

export interface Scenario {
  scenario_id: string;
  name: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  steps: number;
  mitre: MitreMapping[];
}

const SEV_STYLE: Record<Scenario['severity'], { bg: string; fg: string }> = {
  CRITICAL: { bg: '#71221c', fg: '#ffb4ab' },
  HIGH:     { bg: '#7a4a00', fg: '#ffd28a' },
  MEDIUM:   { bg: '#39402a', fg: '#d8e08a' },
  LOW:      { bg: '#23364a', fg: '#9fc7ef' },
};

type SortKey = 'scenario_id' | 'name' | 'severity' | 'steps';
type SortDir = 'asc' | 'desc';

const SEV_ORDER = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

export default function Scenarios() {
  const { t } = useTranslation();
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [sortKey, setSortKey] = useState<SortKey>('severity');
  const [sortDir, setSortDir] = useState<SortDir>('desc');
  const [query, setQuery] = useState('');
  const [sevFilter, setSevFilter] = useState('');

  useEffect(() => {
    apiGet<Scenario[]>('/api/scenarios')
      .then((data) => { setScenarios(data); setLoading(false); })
      .catch((err: unknown) => {
        setError(err instanceof ApiError ? err.message : t('scenarios.failedLoad'));
        setLoading(false);
      });
  }, [t]);

  const handleSort = (key: SortKey) => {
    if (sortKey === key) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    else { setSortKey(key); setSortDir('asc'); }
  };

  const q = query.trim().toLowerCase();
  const filtered = scenarios.filter((s) => {
    if (sevFilter && s.severity !== sevFilter) return false;
    if (!q) return true;
    return (
      s.scenario_id.toLowerCase().includes(q) ||
      s.name.toLowerCase().includes(q) ||
      s.mitre.some((m) => m.technique.toLowerCase().includes(q) || m.tactic.toLowerCase().includes(q))
    );
  });

  const sorted = [...filtered].sort((a, b) => {
    let cmp = 0;
    if (sortKey === 'severity') {
      cmp = SEV_ORDER[a.severity] - SEV_ORDER[b.severity];
    } else if (sortKey === 'steps') {
      cmp = a.steps - b.steps;
    } else {
      cmp = a[sortKey] < b[sortKey] ? -1 : a[sortKey] > b[sortKey] ? 1 : 0;
    }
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
        <h1 className="text-lg font-semibold" style={{ color: 'var(--fg)' }}>
          {t('scenarios.title')}
        </h1>
        {!loading && !error && (
          <div className="flex items-center gap-2 flex-wrap">
            <SearchInput value={query} onChange={setQuery} label={t('common.search')} placeholder={t('scenarios.search')} />
            <select
              value={sevFilter}
              onChange={(e) => setSevFilter(e.target.value)}
              aria-label={t('scenarios.table.severity')}
              className="px-3 py-1.5 text-xs rounded-lg border appearance-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus)]"
              style={{ background: 'var(--bg)', borderColor: 'var(--border)', color: 'var(--fg)' }}
            >
              <option value="">{t('common.allSeverities')}</option>
              {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </div>
        )}
      </div>

      {loading && (
        <div className="flex items-center gap-3 py-12 justify-center">
          <div
            className="w-6 h-6 rounded-full border-2 animate-spin"
            style={{ borderColor: 'var(--border)', borderTopColor: 'var(--accent)' }}
            aria-label={t('scenarios.loading')}
          />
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

      {!loading && !error && (
        <div className="rounded-xl border overflow-x-auto" style={{ borderColor: 'var(--border)' }}>
          <table className="w-full min-w-[720px] text-sm" aria-label={t('scenarios.ariaLabel')}>
            <thead style={{ background: 'var(--panel)' }}>
              <tr style={{ borderBottom: '1px solid var(--border)' }}>
                <Th col="scenario_id" label={t('scenarios.table.id')} />
                <Th col="name" label={t('scenarios.table.name')} />
                <Th col="severity" label={t('scenarios.table.severity')} />
                <Th col="steps" label={t('scenarios.table.steps')} />
                <th
                  className="px-3 py-2.5 text-left text-xs font-medium"
                  style={{ color: 'var(--muted)' }}
                >
                  {t('scenarios.table.mitre')}
                </th>
                <th className="px-3 py-2.5 text-right text-xs font-medium sr-only">
                  {t('drill.proveScenario')}
                </th>
              </tr>
            </thead>
            <tbody>
              {pageItems.map((s) => {
                const { bg, fg } = SEV_STYLE[s.severity];
                return (
                  <tr
                    key={s.scenario_id}
                    className="transition-colors hover:bg-[#1e242c]"
                    style={{ borderBottom: '1px solid var(--border)' }}
                  >
                    <td className="px-3 py-2.5 text-xs font-mono tabular-nums" style={{ color: 'var(--muted)' }}>
                      {s.scenario_id}
                    </td>
                    <td className="px-3 py-2.5 font-medium" style={{ color: 'var(--fg)' }}>
                      {s.name}
                    </td>
                    <td className="px-3 py-2.5">
                      <span
                        className="px-2 py-0.5 rounded-full text-xs font-bold uppercase tracking-wide"
                        style={{ background: bg, color: fg }}
                      >
                        {s.severity}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 tabular-nums text-xs" style={{ color: 'var(--fg)' }}>
                      {s.steps}
                    </td>
                    <td className="px-3 py-2.5">
                      <div className="flex flex-wrap gap-1">
                        {s.mitre.map((m, i) => (
                          <span
                            key={i}
                            className="px-1.5 py-0.5 rounded text-[10px] font-mono border"
                            style={{ background: 'var(--bg)', borderColor: 'var(--border)', color: 'var(--muted)' }}
                            title={`${m.tactic} — ${m.technique}`}
                          >
                            {m.technique}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="px-3 py-2.5 text-right whitespace-nowrap">
                      <Link
                        to={`/drill?scenario_id=${encodeURIComponent(s.scenario_id)}`}
                        className="inline-flex items-center gap-1 text-xs font-medium transition-colors hover:text-[var(--accent)]"
                        style={{ color: 'var(--muted)' }}
                      >
                        <Crosshair size={12} aria-hidden />
                        {t('drill.proveScenario')}
                      </Link>
                    </td>
                  </tr>
                );
              })}
              {sorted.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-3 py-8 text-center text-sm" style={{ color: 'var(--muted)' }}>
                    {query || sevFilter ? t('common.noMatches') : t('scenarios.empty')}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {!loading && !error && (
        <Pagination page={page} pageCount={pageCount} total={total} start={start} end={end} onPage={setPage} />
      )}
    </div>
  );
}
