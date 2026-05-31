import { useEffect, useState, useCallback } from 'react';
import { createPortal } from 'react-dom';
import { Eye, Check, AlertTriangle, Loader2, Minus, Copy } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { apiGet, apiPost, ApiError } from '../lib/api';
import useAuthStore, { type Role } from '../store/auth';

export interface AlertStep { step_id?: number; name?: string; host?: string | null; timestamp?: string | null }
export interface AlertQuery { engine: string; query: string; query_path?: string | null }
export interface Alert {
  id: string; scenario_id: string; scenario_name: string; severity: string; affected_hosts: string[];
  proximity: number; band: string; state: 'open' | 'acknowledged' | 'resolved'; first_seen: string;
  last_seen: string; count: number; notified_band: string; created_at: string;
  detection: { matched_steps: AlertStep[]; missing_steps: AlertStep[]; hunting_queries: AlertQuery[]; affected_zones: string[] };
}
interface AlertEvent { ts: string; actor: string; event: string; detail: string }
type AlertDetail = Alert & { events: AlertEvent[] };
type StateFilter = 'open' | 'acknowledged' | 'all';

const ROLE_RANK: Record<Role, number> = { viewer: 1, analyst: 2, admin: 3 };
const SEV_COLOR: Record<string, { bg: string; fg: string }> = {
  CRITICAL: { bg: '#3a1416', fg: '#ff6b6b' }, HIGH: { bg: '#3a2600', fg: '#ffae57' },
  MEDIUM: { bg: '#2e2a00', fg: '#ffe06b' }, LOW: { bg: 'var(--panel)', fg: 'var(--muted)' },
};
const BAND_COLOR: Record<string, string> = { CONFIRMED: '#ff6b6b', HIGH: '#ffae57', WATCH: '#9aa4b2' };

interface ToastState { message: string; type: 'success' | 'error' }
function useToast() {
  const [toast, setToast] = useState<ToastState | null>(null);
  const show = useCallback((message: string, type: 'success' | 'error' = 'success') => {
    setToast({ message, type }); setTimeout(() => setToast(null), 4000);
  }, []);
  return { toast, show };
}
function Toast({ toast }: { toast: ToastState | null }) {
  if (!toast) return null;
  return (
    <div role="alert" aria-live="polite"
      className="fixed bottom-5 right-5 z-50 flex items-center gap-3 px-4 py-3 rounded-lg border text-sm shadow-lg"
      style={{ background: toast.type === 'success' ? '#162920' : '#2a1a1a',
               borderColor: toast.type === 'success' ? '#3fb950' : '#a02020',
               color: toast.type === 'success' ? '#3fb950' : '#ffb4ab' }}>
      {toast.type === 'error' ? <AlertTriangle size={14} aria-hidden /> : null}{toast.message}
    </div>
  );
}

function SeverityBadge({ severity }: { severity: string }) {
  const c = SEV_COLOR[severity] ?? SEV_COLOR.LOW;
  return <span className="px-2 py-0.5 rounded-full text-[11px] font-medium uppercase tracking-wide"
    style={{ background: c.bg, color: c.fg }}>{severity}</span>;
}

function CopyButton({ text }: { text: string }) {
  const { t } = useTranslation();
  const [done, setDone] = useState(false);
  return (
    <button type="button" className="btn-ghost px-2 py-1 text-xs"
      onClick={() => { void navigator.clipboard?.writeText(text); setDone(true); setTimeout(() => setDone(false), 1500); }}
      aria-label={t('alerts.copy')}>
      <Copy size={12} aria-hidden /> {done ? t('alerts.copied') : t('alerts.copy')}
    </button>
  );
}

export default function AlertsPage() {
  const { t } = useTranslation();
  const role = useAuthStore((s) => s.role);
  const canAck = role != null && ROLE_RANK[role] >= ROLE_RANK.analyst;
  const [items, setItems] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);
  const [stateFilter, setStateFilter] = useState<StateFilter>('all');
  const [severity, setSeverity] = useState<string>('');
  const [detail, setDetail] = useState<AlertDetail | null>(null);
  const [busy, setBusy] = useState(false);
  const { toast, show } = useToast();

  const fetchAlerts = useCallback(async () => {
    try {
      const params = new URLSearchParams();
      if (stateFilter !== 'all') params.set('state', stateFilter);
      if (severity) params.set('severity', severity);
      const qs = params.toString();
      setItems(await apiGet<Alert[]>('/api/alerts' + (qs ? `?${qs}` : '')));
    } catch (err) {
      show(err instanceof ApiError ? err.message : t('alerts.toasts.failedLoad'), 'error');
    } finally { setLoading(false); }
  }, [stateFilter, severity, show, t]);

  useEffect(() => { void fetchAlerts(); }, [fetchAlerts]);
  useEffect(() => {
    const id = setInterval(() => void fetchAlerts(), 30000);
    return () => clearInterval(id);
  }, [fetchAlerts]);

  const openDetail = async (a: Alert) => {
    try { setDetail(await apiGet<AlertDetail>(`/api/alerts/${a.id}`)); }
    catch (err) { show(err instanceof ApiError ? err.message : t('alerts.toasts.failedLoad'), 'error'); }
  };

  const ack = async (a: AlertDetail) => {
    setBusy(true);
    try {
      await apiPost(`/api/alerts/${a.id}/ack`);
      show(t('alerts.toasts.acknowledged', { id: a.scenario_id }));
      setDetail(null); await fetchAlerts();
    } catch (err) { show(err instanceof ApiError ? err.message : t('alerts.toasts.failedAck'), 'error'); }
    finally { setBusy(false); }
  };

  const FILTERS: StateFilter[] = ['open', 'acknowledged', 'all'];
  const SEVS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

  return (
    <div className="w-full max-w-screen-2xl mx-auto px-4 sm:px-6 lg:px-8 py-6 space-y-5">
      <div>
        <h1 className="text-lg font-semibold" style={{ color: 'var(--fg)' }}>{t('alerts.title')}</h1>
        <p className="text-xs mt-1 max-w-2xl" style={{ color: 'var(--muted)' }}>{t('alerts.subtitle')}</p>
      </div>

      <div className="flex items-center justify-between gap-3 flex-wrap">
        <div className="flex items-center gap-1" role="tablist" aria-label={t('alerts.table.state')}>
          {FILTERS.map((f) => (
            <button key={f} type="button" role="tab" aria-selected={stateFilter === f}
              onClick={() => setStateFilter(f)} className="px-3 py-1.5 rounded-lg text-xs font-medium transition-colors"
              style={{ background: stateFilter === f ? 'var(--accent)' : 'transparent', color: stateFilter === f ? '#0d1117' : 'var(--muted)' }}>
              {t(`alerts.filters.${f}`)}
            </button>
          ))}
        </div>
        <select value={severity} onChange={(e) => setSeverity(e.target.value)}
          aria-label={t('alerts.table.severity')}
          className="px-3 py-1.5 text-xs rounded-lg border appearance-none"
          style={{ background: 'var(--bg)', borderColor: 'var(--border)', color: 'var(--fg)' }}>
          <option value="">{t('alerts.filters.allSeverities')}</option>
          {SEVS.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
      </div>

      {loading ? (
        <div className="flex items-center gap-3 py-12 justify-center">
          <div className="w-6 h-6 rounded-full border-2 animate-spin"
            style={{ borderColor: 'var(--border)', borderTopColor: 'var(--accent)' }} aria-label={t('alerts.loading')} />
        </div>
      ) : (
        <div className="rounded-xl border overflow-x-auto" style={{ borderColor: 'var(--border)' }}>
          <table className="w-full min-w-[720px] text-sm" aria-label={t('alerts.title')}>
            <thead style={{ background: 'var(--panel)' }}>
              <tr style={{ borderBottom: '1px solid var(--border)' }}>
                {['severity', 'scenario', 'band', 'proximity', 'hosts', 'state', 'lastSeen', 'count'].map((c) => (
                  <th key={c} scope="col" className="px-3 py-2.5 text-left text-xs font-medium" style={{ color: 'var(--muted)' }}>{t(`alerts.table.${c}`)}</th>
                ))}
                <th scope="col" className="px-3 py-2.5"><span className="sr-only">{t('alerts.table.actions')}</span></th>
              </tr>
            </thead>
            <tbody>
              {items.map((a) => (
                <tr key={a.id} className="transition-colors hover:bg-[#1e242c]" style={{ borderBottom: '1px solid var(--border)' }}>
                  <td className="px-3 py-2.5"><SeverityBadge severity={a.severity} /></td>
                  <td className="px-3 py-2.5">
                    <span className="font-mono text-xs font-medium" style={{ color: 'var(--fg)' }}>{a.scenario_id}</span>
                    <span className="block text-[11px]" style={{ color: 'var(--muted)' }}>{a.scenario_name}</span>
                  </td>
                  <td className="px-3 py-2.5 text-xs font-medium" style={{ color: BAND_COLOR[a.band] ?? 'var(--muted)' }}>{a.band}</td>
                  <td className="px-3 py-2.5 tabular-nums text-xs" style={{ color: 'var(--fg)' }}>{Math.round(a.proximity * 100)}%</td>
                  <td className="px-3 py-2.5 text-xs" style={{ color: 'var(--muted)' }}>{a.affected_hosts.join(', ') || '—'}</td>
                  <td className="px-3 py-2.5 text-xs" style={{ color: a.state === 'open' ? 'var(--accent)' : 'var(--muted)' }}>{t(`alerts.status.${a.state}`)}</td>
                  <td className="px-3 py-2.5 text-xs tabular-nums" style={{ color: 'var(--muted)' }}>{a.last_seen ? new Date(a.last_seen).toLocaleString() : '—'}</td>
                  <td className="px-3 py-2.5 tabular-nums text-xs" style={{ color: 'var(--muted)' }}>{a.count}</td>
                  <td className="px-3 py-2.5">
                    <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={() => void openDetail(a)}
                      aria-label={t('alerts.actions.view', { id: a.scenario_id })} title={t('alerts.detailTitle', { id: a.scenario_id })}>
                      <Eye size={12} aria-hidden />
                    </button>
                  </td>
                </tr>
              ))}
              {items.length === 0 && (
                <tr><td colSpan={9} className="px-3 py-8 text-center text-sm" style={{ color: 'var(--muted)' }}>{t('alerts.empty')}</td></tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {detail && <AlertDrawer detail={detail} canAck={canAck} busy={busy} onClose={() => setDetail(null)} onAck={() => void ack(detail)} />}
      <Toast toast={toast} />
    </div>
  );
}

function AlertDrawer({ detail, canAck, busy, onClose, onAck }:
  { detail: AlertDetail; canAck: boolean; busy: boolean; onClose: () => void; onAck: () => void }) {
  const { t } = useTranslation();
  useEffect(() => {
    const h = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    document.addEventListener('keydown', h); return () => document.removeEventListener('keydown', h);
  }, [onClose]);
  const root = document.getElementById('modal-root') ?? document.body;
  const d = detail.detection;
  const content = (
    <div className="fixed inset-0 z-50 flex items-center justify-center px-4">
      <div className="absolute inset-0 bg-black/60" onClick={onClose} aria-hidden />
      <div className="relative z-10 w-full max-w-3xl rounded-xl border shadow-xl max-h-[85vh] overflow-auto"
        style={{ background: 'var(--panel)', borderColor: 'var(--border)' }} role="dialog" aria-modal aria-labelledby="alert-title">
        <div className="flex items-center justify-between p-4 border-b sticky top-0" style={{ borderColor: 'var(--border)', background: 'var(--panel)' }}>
          <h2 id="alert-title" className="text-sm font-semibold" style={{ color: 'var(--fg)' }}>{t('alerts.detailTitle', { id: detail.scenario_id })}</h2>
          <button type="button" onClick={onClose} className="btn-ghost p-1" aria-label="Close"><Minus size={14} aria-hidden /></button>
        </div>
        <div className="p-4 space-y-4">
          <div className="flex flex-wrap items-center gap-4 text-xs" style={{ color: 'var(--muted)' }}>
            <SeverityBadge severity={detail.severity} />
            <span>{t('alerts.table.band')}: <span style={{ color: BAND_COLOR[detail.band] ?? 'var(--fg)' }}>{detail.band}</span></span>
            <span>{t('alerts.table.proximity')}: <span className="tabular-nums" style={{ color: 'var(--fg)' }}>{Math.round(detail.proximity * 100)}%</span></span>
            <span>{t('alerts.detail.count')}: <span style={{ color: 'var(--fg)' }}>{detail.count}</span></span>
            <span>{t('alerts.detail.firstSeen')}: <span style={{ color: 'var(--fg)' }}>{new Date(detail.first_seen).toLocaleString()}</span></span>
          </div>
          <Section title={t('alerts.detail.hosts')}>
            <p className="text-xs" style={{ color: 'var(--fg)' }}>{detail.affected_hosts.join(', ') || '—'}
              {d.affected_zones?.length ? <span style={{ color: 'var(--muted)' }}> · {d.affected_zones.join(', ')}</span> : null}</p>
          </Section>
          <Section title={t('alerts.detail.matched')}>
            <ul className="text-xs space-y-0.5" style={{ color: 'var(--fg)' }}>
              {d.matched_steps.map((s, i) => <li key={i}>{s.step_id}. {s.name} {s.host ? <span style={{ color: 'var(--muted)' }}>@ {s.host}</span> : null}</li>)}
              {d.matched_steps.length === 0 && <li style={{ color: 'var(--muted)' }}>—</li>}
            </ul>
          </Section>
          {d.missing_steps.length > 0 && (
            <Section title={t('alerts.detail.missing')}>
              <ul className="text-xs space-y-0.5" style={{ color: 'var(--muted)' }}>
                {d.missing_steps.map((s, i) => <li key={i}>{s.step_id}. {s.name}</li>)}
              </ul>
            </Section>
          )}
          <Section title={t('alerts.detail.queries')}>
            {d.hunting_queries.length ? d.hunting_queries.map((q, i) => (
              <div key={i} className="mb-2">
                <div className="flex items-center justify-between"><span className="text-[11px] uppercase tracking-wide" style={{ color: 'var(--muted)' }}>{q.engine}</span><CopyButton text={q.query} /></div>
                <pre className="text-xs rounded-lg border p-2 overflow-auto font-mono" style={{ background: 'var(--bg)', borderColor: 'var(--border)', color: 'var(--fg)' }}>{q.query}</pre>
              </div>
            )) : <p className="text-xs" style={{ color: 'var(--muted)' }}>{t('alerts.detail.noQueries')}</p>}
          </Section>
          <Section title={t('alerts.detail.history')}>
            <ul className="text-xs space-y-0.5" style={{ color: 'var(--fg)' }}>
              {detail.events.map((e, i) => <li key={i}><span style={{ color: 'var(--muted)' }}>{e.ts ? new Date(e.ts).toLocaleString() : ''}</span> · {e.event} {e.actor ? <span style={{ color: 'var(--muted)' }}>({e.actor})</span> : null} {e.detail ? `— ${e.detail}` : ''}</li>)}
            </ul>
          </Section>
          {canAck && detail.state === 'open' && (
            <div className="flex justify-end pt-2 border-t" style={{ borderColor: 'var(--border)' }}>
              <button type="button" className="btn-primary" disabled={busy} onClick={onAck}>
                {busy ? <Loader2 size={14} className="animate-spin" aria-hidden /> : <Check size={14} aria-hidden />}{t('alerts.ack')}
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
  return createPortal(content, root);
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div>
      <div className="text-xs font-medium mb-1" style={{ color: 'var(--muted)' }}>{title}</div>
      {children}
    </div>
  );
}
