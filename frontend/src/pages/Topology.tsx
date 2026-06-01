import { useEffect, useState } from 'react';
import { ChevronUp, ChevronDown, Minus, AlertTriangle } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useSearchParams } from 'react-router-dom';
import { apiGet, ApiError } from '../lib/api';
import SearchInput from '../components/SearchInput';
import Dropdown from '../components/Dropdown';
import Pagination from '../components/Pagination';
import DetailDrawer from '../components/DetailDrawer';
import { usePagination } from '../lib/usePagination';
import { CritChip, type Crit } from '../lib/criticality';

const PAGE_SIZE = 12;

/* ──────────────────────────── Types ─────────────────────────────────────── */
export interface Asset {
  hostname: string;
  zone: string;
  criticality: Crit;
  os: string;
  ip: string;
  role: string;
}

interface TopologyResponse {
  zones: string[];
  assets: Asset[];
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
  const [zones, setZones] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [sortKey, setSortKey] = useState<SortKey>('criticality');
  const [sortDir, setSortDir] = useState<SortDir>('desc');
  const [query, setQuery] = useState('');
  const [zoneFilter, setZoneFilter] = useState('');

  const [searchParams, setSearchParams] = useSearchParams();
  const selectedHost = searchParams.get('host');
  const selectAsset = (hostname: string | null) => {
    setSearchParams((prev) => {
      const next = new URLSearchParams(prev);
      if (hostname) next.set('host', hostname); else next.delete('host');
      return next;
    });
  };
  const selected = assets.find((a) => a.hostname === selectedHost) ?? null;

  useEffect(() => {
    apiGet<TopologyResponse>('/api/topology')
      .then((data) => { setAssets(data.assets); setZones(data.zones ?? []); setLoading(false); })
      .catch((err: unknown) => {
        setError(err instanceof ApiError ? err.message : t('topology.failedLoad'));
        setLoading(false);
      });
  }, [t]);

  const handleSort = (key: SortKey) => {
    if (sortKey === key) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    else { setSortKey(key); setSortDir('asc'); }
  };

  const q = query.trim().toLowerCase();
  const filtered = assets.filter((a) => {
    if (zoneFilter && a.zone !== zoneFilter) return false;
    if (!q) return true;
    return (
      a.hostname.toLowerCase().includes(q) ||
      a.ip.toLowerCase().includes(q) ||
      a.os.toLowerCase().includes(q) ||
      a.role.toLowerCase().includes(q) ||
      a.zone.toLowerCase().includes(q)
    );
  });

  const sorted = [...filtered].sort((a, b) => {
    let cmp = 0;
    if (sortKey === 'criticality') {
      cmp = CRIT_ORDER[a.criticality] - CRIT_ORDER[b.criticality];
    } else {
      cmp = String(a[sortKey]) < String(b[sortKey]) ? -1 : String(a[sortKey]) > String(b[sortKey]) ? 1 : 0;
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
        {!loading && !error && (
          <div className="flex items-center gap-2 flex-wrap">
            <SearchInput value={query} onChange={setQuery} label={t('common.search')} placeholder={t('topology.search')} />
            <Dropdown
              value={zoneFilter}
              onChange={setZoneFilter}
              aria-label={t('topology.table.zone')}
              options={[
                { value: '', label: t('common.allZones') },
                ...zones.map((z) => ({ value: z, label: z })),
              ]}
            />
          </div>
        )}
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
        <div className="rounded-xl border overflow-x-auto" style={{ borderColor: 'var(--border)' }}>
          <table className="w-full min-w-[720px] text-sm" aria-label={t('topology.ariaLabel')}>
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
              {pageItems.map((asset) => (
                <tr
                  key={asset.hostname}
                  className="transition-colors hover:bg-[#1e242c]"
                  style={{
                    borderBottom: '1px solid var(--border)',
                    background: selectedHost === asset.hostname ? '#1b2129' : undefined,
                  }}
                >
                  <td className="px-3 py-2.5">
                    <button
                      type="button"
                      onClick={() => selectAsset(asset.hostname)}
                      aria-selected={selectedHost === asset.hostname}
                      aria-label={t('topology.detail.open', { name: asset.hostname })}
                      className="font-medium font-mono text-xs text-left cursor-pointer hover:underline focus:underline focus:outline-none"
                      style={{
                        color: 'var(--fg)',
                        boxShadow:
                          selectedHost === asset.hostname
                            ? 'inset 2px 0 0 0 var(--accent)'
                            : undefined,
                      }}
                    >
                      {asset.hostname}
                    </button>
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
              {sorted.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-3 py-8 text-center text-sm" style={{ color: 'var(--muted)' }}>
                    {t('common.noMatches')}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {!loading && !error && assets.length > 0 && (
        <Pagination page={page} pageCount={pageCount} total={total} start={start} end={end} onPage={setPage} />
      )}

      <DetailDrawer
        open={!!selected}
        title={selected ? t('topology.detail.title', { name: selected.hostname }) : ''}
        onClose={() => selectAsset(null)}
      >
        {selected && (
          <dl className="space-y-3 text-xs">
            <div>
              <dt className="uppercase tracking-wide" style={{ color: 'var(--muted)' }}>{t('topology.detail.hostname')}</dt>
              <dd className="font-mono mt-0.5" style={{ color: 'var(--fg)' }}>{selected.hostname}</dd>
            </div>
            <div>
              <dt className="uppercase tracking-wide" style={{ color: 'var(--muted)' }}>{t('topology.detail.zone')}</dt>
              <dd className="mt-0.5" style={{ color: 'var(--fg)' }}>{selected.zone}</dd>
            </div>
            <div>
              <dt className="uppercase tracking-wide" style={{ color: 'var(--muted)' }}>{t('topology.detail.criticality')}</dt>
              <dd className="mt-1"><CritChip level={selected.criticality} /></dd>
            </div>
            <div>
              <dt className="uppercase tracking-wide" style={{ color: 'var(--muted)' }}>{t('topology.detail.os')}</dt>
              <dd className="mt-0.5" style={{ color: 'var(--fg)' }}>{selected.os}</dd>
            </div>
            <div>
              <dt className="uppercase tracking-wide" style={{ color: 'var(--muted)' }}>{t('topology.detail.ip')}</dt>
              <dd className="font-mono mt-0.5" style={{ color: 'var(--fg)' }}>{selected.ip}</dd>
            </div>
            <div>
              <dt className="uppercase tracking-wide" style={{ color: 'var(--muted)' }}>{t('topology.detail.role')}</dt>
              <dd className="mt-0.5" style={{ color: 'var(--fg)' }}>{selected.role}</dd>
            </div>
          </dl>
        )}
      </DetailDrawer>
    </div>
  );
}
