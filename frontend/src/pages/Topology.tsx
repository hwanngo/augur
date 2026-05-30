import { useEffect, useState } from 'react';
import { ChevronUp, ChevronDown, Minus, AlertTriangle } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { apiGet, ApiError } from '../lib/api';

/* ──────────────────────────── Types ─────────────────────────────────────── */
export interface Asset {
  hostname: string;
  zone: string;
  criticality: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';
  os: string;
  ip: string;
  role: string;
}

interface TopologyResponse {
  zones: string[];
  assets: Asset[];
}

/* ──────────────────────── Criticality chip ──────────────────────────────── */
const CRIT_STYLE: Record<Asset['criticality'], { bg: string; fg: string }> = {
  CRITICAL: { bg: '#71221c', fg: '#ffb4ab' },
  HIGH:     { bg: '#7a4a00', fg: '#ffd28a' },
  MEDIUM:   { bg: '#39402a', fg: '#d8e08a' },
  LOW:      { bg: '#23364a', fg: '#9fc7ef' },
  UNKNOWN:  { bg: '#21262d', fg: '#8b949e' },
};

function CritChip({ level }: { level: Asset['criticality'] }) {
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

/* ──────────────────────────── Sorting ───────────────────────────────────── */
type SortKey = keyof Asset;
type SortDir = 'asc' | 'desc';

const CRIT_ORDER: Record<Asset['criticality'], number> = {
  CRITICAL: 5, HIGH: 4, MEDIUM: 3, LOW: 2, UNKNOWN: 1,
};

/* ──────────────────────────── Topology page ─────────────────────────────── */
export default function Topology() {
  const { t } = useTranslation();
  const [assets, setAssets] = useState<Asset[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [sortKey, setSortKey] = useState<SortKey>('criticality');
  const [sortDir, setSortDir] = useState<SortDir>('desc');

  useEffect(() => {
    apiGet<TopologyResponse>('/api/topology')
      .then((data) => { setAssets(data.assets); setLoading(false); })
      .catch((err: unknown) => {
        setError(err instanceof ApiError ? err.message : t('topology.failedLoad'));
        setLoading(false);
      });
  }, [t]);

  const handleSort = (key: SortKey) => {
    if (sortKey === key) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    else { setSortKey(key); setSortDir('asc'); }
  };

  const sorted = [...assets].sort((a, b) => {
    let cmp = 0;
    if (sortKey === 'criticality') {
      cmp = CRIT_ORDER[a.criticality] - CRIT_ORDER[b.criticality];
    } else {
      cmp = String(a[sortKey]) < String(b[sortKey]) ? -1 : String(a[sortKey]) > String(b[sortKey]) ? 1 : 0;
    }
    return sortDir === 'asc' ? cmp : -cmp;
  });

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
    <div className="p-6 max-w-5xl mx-auto space-y-5">
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <h1 className="text-lg font-semibold" style={{ color: 'var(--fg)' }}>
            {t('topology.title')}
          </h1>
          {!loading && !error && (
            <p className="text-xs mt-0.5 tabular-nums" style={{ color: 'var(--muted)' }}>
              {t('topology.assetCount', { count: assets.length })}
            </p>
          )}
        </div>
      </div>

      {loading && (
        <div className="flex items-center gap-3 py-12 justify-center">
          <div
            className="w-6 h-6 rounded-full border-2 animate-spin"
            style={{ borderColor: 'var(--border)', borderTopColor: 'var(--accent)' }}
            aria-label={t('topology.loading')}
          />
          <span className="text-sm" style={{ color: 'var(--muted)' }}>
            {t('topology.loading')}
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

      {!loading && !error && assets.length === 0 && (
        <div className="text-center py-16">
          <p className="text-sm" style={{ color: 'var(--muted)' }}>
            {t('topology.empty')}
          </p>
        </div>
      )}

      {!loading && !error && assets.length > 0 && (
        <div className="rounded-xl border overflow-hidden" style={{ borderColor: 'var(--border)' }}>
          <table className="w-full text-sm" aria-label={t('topology.ariaLabel')}>
            <thead style={{ background: 'var(--panel)' }}>
              <tr style={{ borderBottom: '1px solid var(--border)' }}>
                <Th col="hostname" label={t('topology.table.hostname')} />
                <Th col="zone" label={t('topology.table.zone')} />
                <Th col="criticality" label={t('topology.table.criticality')} />
                <Th col="os" label={t('topology.table.os')} />
                <Th col="ip" label={t('topology.table.ip')} />
                <Th col="role" label={t('topology.table.role')} />
              </tr>
            </thead>
            <tbody>
              {sorted.map((asset) => (
                <tr
                  key={asset.hostname}
                  className="transition-colors hover:bg-[#1e242c]"
                  style={{ borderBottom: '1px solid var(--border)' }}
                >
                  <td className="px-3 py-2.5 font-medium font-mono text-xs" style={{ color: 'var(--fg)' }}>
                    {asset.hostname}
                  </td>
                  <td className="px-3 py-2.5 text-xs" style={{ color: 'var(--muted)' }}>
                    {asset.zone}
                  </td>
                  <td className="px-3 py-2.5">
                    <CritChip level={asset.criticality} />
                  </td>
                  <td className="px-3 py-2.5 text-xs" style={{ color: 'var(--fg)' }}>
                    {asset.os}
                  </td>
                  <td className="px-3 py-2.5 text-xs tabular-nums font-mono" style={{ color: 'var(--muted)' }}>
                    {asset.ip}
                  </td>
                  <td className="px-3 py-2.5 text-xs" style={{ color: 'var(--muted)' }}>
                    {asset.role}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
