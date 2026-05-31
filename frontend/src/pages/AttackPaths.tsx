import { useEffect, useState } from 'react';
import { Activity, CircleDashed, ShieldAlert, AlertTriangle } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { apiGet, ApiError } from '../lib/api';
import ExportCsvButton from '../components/ExportCsvButton';
import { toCsv, downloadCsv, dateStamp, type CsvColumn } from '../lib/csv';

interface Stop {
  zone: string; scenario_id: string | null; scenario_name: string;
  tactic: string | null; severity: string | null;
  status: 'observed' | 'hypothetical';
  observed_proximity: number; matched_steps: number; total_steps: number; host: string | null;
}
interface AttackPath {
  entry: { zone: string };
  target: { hostname: string; zone: string; criticality: string };
  realized_pct: number; mean_observed_proximity: number;
  observed_stop_count: number; total_stop_count: number; max_severity: string | null;
  stops: Stop[]; honesty_note: string;
}
interface PathsResponse { paths: AttackPath[]; honesty_note: string; from: string; to: string }

interface ExportRow { path: AttackPath; stop: Stop; index: number }
const EXPORT_COLUMNS: CsvColumn<ExportRow>[] = [
  { header: 'entry_zone', value: (r) => r.path.entry.zone },
  { header: 'target', value: (r) => r.path.target.hostname },
  { header: 'target_criticality', value: (r) => r.path.target.criticality },
  { header: 'realized_pct', value: (r) => String(r.path.realized_pct) },
  { header: 'stop_index', value: (r) => String(r.index) },
  { header: 'zone', value: (r) => r.stop.zone },
  { header: 'scenario_id', value: (r) => r.stop.scenario_id ?? '' },
  { header: 'status', value: (r) => r.stop.status },
  { header: 'observed_proximity', value: (r) => String(r.stop.observed_proximity) },
  { header: 'matched_steps', value: (r) => String(r.stop.matched_steps) },
  { header: 'total_steps', value: (r) => String(r.stop.total_steps) },
];

export default function AttackPaths() {
  const { t } = useTranslation();
  const [data, setData] = useState<PathsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiGet<PathsResponse>('/api/attack_paths?min_proximity=0.30')
      .then((d) => { setData(d); setLoading(false); })
      .catch((err: unknown) => {
        setError(err instanceof ApiError ? err.message : t('attackPaths.failedLoad'));
        setLoading(false);
      });
  }, [t]);

  const onExport = () => {
    if (!data) return;
    const rows: ExportRow[] = [];
    data.paths.forEach((p) => p.stops.forEach((s, i) => rows.push({ path: p, stop: s, index: i })));
    downloadCsv(`augur-attack-paths-${dateStamp()}.csv`, toCsv(rows, EXPORT_COLUMNS));
  };

  return (
    <div className="w-full max-w-screen-2xl mx-auto px-4 sm:px-6 lg:px-8 py-6 space-y-5">
      <div className="flex items-start justify-between flex-wrap gap-3">
        <div>
          <h1 className="text-lg font-semibold" style={{ color: 'var(--fg)' }}>{t('attackPaths.title')}</h1>
          <p className="text-xs mt-0.5" style={{ color: 'var(--muted)' }}>{t('attackPaths.subtitle')}</p>
        </div>
        {data && data.paths.length > 0 && <ExportCsvButton onExport={onExport} label={t('attackPaths.export')} />}
      </div>

      {loading && (
        <div className="flex items-center gap-3 py-12 justify-center">
          <div className="w-6 h-6 rounded-full border-2 animate-spin"
               style={{ borderColor: 'var(--border)', borderTopColor: 'var(--accent)' }} aria-label={t('attackPaths.loading')} />
          <span className="text-sm" style={{ color: 'var(--muted)' }}>{t('attackPaths.loading')}</span>
        </div>
      )}
      {error && (
        <div className="rounded-xl border p-4 flex items-center gap-3"
             style={{ background: '#2a1a1a', borderColor: '#a02020', color: '#ffb4ab' }} role="alert">
          <AlertTriangle size={16} aria-hidden /> {error}
        </div>
      )}
      {data && !error && data.paths.length === 0 && (
        <div className="text-center py-16"><p className="text-sm" style={{ color: 'var(--muted)' }}>{t('attackPaths.empty')}</p></div>
      )}

      {data && !error && data.paths.map((p) => (
        <div key={`${p.entry.zone}->${p.target.hostname}`} className="rounded-xl border overflow-hidden"
             style={{ borderColor: 'var(--border)' }}>
          <div className="px-4 py-3 flex items-center justify-between flex-wrap gap-3" style={{ background: 'var(--panel)' }}>
            <div className="flex items-center gap-2 text-sm" style={{ color: 'var(--fg)' }}>
              <ShieldAlert size={15} aria-hidden style={{ color: '#ffb4ab' }} />
              <span className="font-mono">{p.target.hostname}</span>
              <span className="px-2 py-0.5 rounded-full text-xs font-bold uppercase"
                    style={{ background: '#71221c', color: '#ffb4ab' }}>{p.target.criticality}</span>
              <span className="text-xs" style={{ color: 'var(--muted)' }}>· {t('attackPaths.entry')}: {p.entry.zone}</span>
            </div>
            <div className="flex items-center gap-2 min-w-[160px]">
              <div className="flex-1 h-2 rounded-full overflow-hidden" style={{ background: 'var(--border)' }}>
                <div className="h-full" style={{ width: `${Math.round(p.realized_pct * 100)}%`, background: 'var(--accent)' }} />
              </div>
              <span className="text-xs tabular-nums" style={{ color: 'var(--fg)' }}>
                {t('attackPaths.realized', { pct: Math.round(p.realized_pct * 100) })}
              </span>
            </div>
          </div>
          <ol className="px-4 py-3 space-y-2">
            {p.stops.map((s, i) => {
              const obs = s.status === 'observed';
              const tone = obs ? '#7ee787' : '#8b949e';
              return (
                <li key={`${s.zone}-${i}`} className="flex items-center gap-3">
                  {obs ? <Activity size={14} style={{ color: tone }} aria-hidden />
                       : <CircleDashed size={14} style={{ color: tone }} aria-hidden />}
                  <span className="text-xs w-36 shrink-0" style={{ color: 'var(--fg)' }}>{s.zone}</span>
                  <span className="text-xs flex-1 truncate" style={{ color: 'var(--muted)' }}>
                    {s.scenario_id ? s.scenario_name : t('attackPaths.noCoverage')}
                    {s.host ? ` · ${s.host}` : ''}
                  </span>
                  <span className="text-xs tabular-nums" style={{ color: tone }}>
                    {s.matched_steps}/{s.total_steps} · {s.observed_proximity.toFixed(2)} · {obs ? t('attackPaths.observed') : t('attackPaths.hypothetical')}
                  </span>
                </li>
              );
            })}
          </ol>
          <p className="px-4 pb-3 text-xs italic" style={{ color: 'var(--muted)' }}>{p.honesty_note}</p>
        </div>
      ))}
    </div>
  );
}
