import { lazy, Suspense, useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { AlertTriangle } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { apiGet, ApiError } from '../lib/api';

// Lazy-load CytoscapeComponent so it is NOT in the static dep graph of this module.
// Tests mock 'react-cytoscapejs' via vi.mock() and vitest intercepts before the
// dynamic import resolves, keeping the heavy canvas library out of the test bundle.
const CytoscapeComponent = lazy(() => import('react-cytoscapejs'));
import { CRIT_STYLE, toCrit } from '../lib/criticality';
import ExportCsvButton from '../components/ExportCsvButton';
import { toCsv, downloadCsv, dateStamp, type CsvColumn } from '../lib/csv';

interface PivotNode {
  id: string; node_type: 'Host' | 'Process' | 'File'; label: string; host: string;
  criticality: string; zone: string; seed: boolean; hop: number;
  name?: string; command?: string; integrity_level?: string;
  path?: string; is_signed?: boolean; is_injected?: boolean; extension?: string;
}
interface PivotEdge {
  id: string; src: string; dst: string; edge_type: string; timestamp: string; is_injected?: boolean;
}
interface PivotResponse {
  seed: { scenario_id: string; name: string; severity: string; seed_node_ids: string[]; affected_hosts: string[] };
  nodes: PivotNode[];
  edges: PivotEdge[];
  summary: {
    node_count: number; edge_count: number; nodes_total: number; edges_total: number;
    nodes_truncated: boolean; edges_truncated: boolean; hops: number; honesty_note: string;
  };
}

export type CyElement = { data: Record<string, unknown>; classes?: string };

const NODE_EXPORT: CsvColumn<PivotNode>[] = [
  { header: 'id', value: (n) => n.id },
  { header: 'node_type', value: (n) => n.node_type },
  { header: 'label', value: (n) => n.label },
  { header: 'host', value: (n) => n.host },
  { header: 'criticality', value: (n) => n.criticality },
  { header: 'hop', value: (n) => String(n.hop) },
  { header: 'seed', value: (n) => (n.seed ? 'true' : 'false') },
];

/** Map the API result into Cytoscape elements. Deeper-than-1 hops start hidden until tapped. */
export function toElements(data: PivotResponse): CyElement[] {
  const nodes: CyElement[] = data.nodes.map((n) => ({
    data: { ...n },
    classes: n.hop > 1 ? 'hidden' : '',
  }));
  const edges: CyElement[] = data.edges.map((e) => ({
    data: { id: e.id, source: e.src, target: e.dst, label: e.edge_type,
            edge_type: e.edge_type, is_injected: e.is_injected ?? false },
    classes: 'hidden',  // edges reveal as their endpoints reveal (seed 1-hop revealed below)
  }));
  // Reveal the seed nodes' 1-hop edges up front.
  const seedSet = new Set(data.seed.seed_node_ids);
  for (const e of edges) {
    if (seedSet.has(e.data.source as string) || seedSet.has(e.data.target as string)) {
      e.classes = '';
    }
  }
  return [...nodes, ...edges];
}

/** Client-side pivot: un-hide the tapped node's direct neighbors (nodes + connecting edges). */
export function revealNeighbors(elements: CyElement[], nodeId: string): CyElement[] {
  const unhide = (c?: string) => (c ?? '').split(/\s+/).filter((x) => x && x !== 'hidden').join(' ');
  const touched = new Set<string>();
  const next = elements.map((el) => {
    const { source, target, id } = el.data as { source?: string; target?: string; id?: string };
    if (source === nodeId || target === nodeId) {
      if (source) touched.add(source);
      if (target) touched.add(target);
      return { ...el, classes: unhide(el.classes) };
    }
    if (id === nodeId) return { ...el, classes: unhide(el.classes) };
    return el;
  });
  return next.map((el) => {
    const id = (el.data as { id?: string; source?: string }).id;
    const isNode = !(el.data as { source?: string }).source;
    if (isNode && id && touched.has(id)) return { ...el, classes: unhide(el.classes) };
    return el;
  });
}

function critColor(c: string): string {
  return CRIT_STYLE[toCrit(c)].bg;
}

const STYLESHEET = [
  { selector: 'node', style: {
      label: 'data(label)', 'font-size': 9, color: '#c9d1d9', 'text-valign': 'bottom',
      'text-margin-y': 3, width: 26, height: 26, 'border-width': 1, 'border-color': '#30363d',
      'background-color': (ele: { data: (k: string) => string }) => critColor(ele.data('criticality')),
    } },
  { selector: 'node[node_type = "Host"]', style: { shape: 'round-rectangle', width: 34, height: 34 } },
  { selector: 'node[node_type = "Process"]', style: { shape: 'ellipse' } },
  { selector: 'node[node_type = "File"]', style: { shape: 'diamond' } },
  { selector: 'node[?seed]', style: { 'border-width': 3, 'border-color': '#58a6ff' } },
  { selector: '.hidden', style: { display: 'none' } },
  { selector: 'edge', style: {
      label: 'data(label)', 'font-size': 7, color: '#8b949e', width: 1, 'line-color': '#30363d',
      'target-arrow-color': '#30363d', 'target-arrow-shape': 'triangle', 'curve-style': 'bezier',
    } },
  { selector: 'edge[?is_injected]', style: { 'line-color': '#f85149', 'target-arrow-color': '#f85149',
      'line-style': 'dashed', width: 2 } },
];

const LAYOUTS = ['cose', 'breadthfirst', 'concentric'] as const;
const HOPS = [1, 2, 3] as const;

export default function Pivot() {
  const { t } = useTranslation();
  // Snapshot t into a ref so the fetch effect can use it without listing it as a dep
  // (the i18n function reference may change when the locale loads, but it is never the
  // trigger we want for re-fetching).
  const tRef = useRef(t);
  tRef.current = t;

  const [searchParams, setSearchParams] = useSearchParams();
  const detection = searchParams.get('detection')?.trim() ?? '';
  const hops = Number(searchParams.get('hops') ?? '2') || 2;

  const [data, setData] = useState<PivotResponse | null>(null);
  const [elements, setElements] = useState<CyElement[]>([]);
  const [layout, setLayout] = useState<(typeof LAYOUTS)[number]>('cose');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!detection) { setData(null); setElements([]); return; }
    setLoading(true);
    setError(null);
    setData(null);
    apiGet<PivotResponse>(`/api/pivot_graph?detection=${encodeURIComponent(detection)}&hops=${hops}`)
      .then((d) => { setData(d); setElements(toElements(d)); setLoading(false); })
      .catch((err: unknown) => {
        setError(err instanceof ApiError ? err.message : tRef.current('pivot.failedLoad'));
        setLoading(false);
      });
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [detection, hops]);

  const cyLayout = useMemo(() => ({ name: layout, animate: false }), [layout]);

  const onExport = () => {
    if (!data) return;
    downloadCsv(`augur-pivot-${dateStamp()}.csv`, toCsv(data.nodes, NODE_EXPORT));
  };

  const setHops = (h: number) => {
    const next = new URLSearchParams(searchParams);
    next.set('hops', String(h));
    setSearchParams(next);
  };

  if (!detection) {
    return (
      <div className="w-full max-w-screen-2xl mx-auto px-4 sm:px-6 lg:px-8 py-16 text-center">
        <p className="text-sm" style={{ color: 'var(--muted)' }}>{t('pivot.noDetection')}</p>
      </div>
    );
  }

  return (
    <div className="w-full max-w-screen-2xl mx-auto px-4 sm:px-6 lg:px-8 py-6 space-y-4">
      <div className="flex items-start justify-between flex-wrap gap-3">
        <div>
          <h1 className="text-lg font-semibold" style={{ color: 'var(--fg)' }}>
            {data ? data.seed.name : t('pivot.title')}
          </h1>
          <p className="text-xs mt-0.5" style={{ color: 'var(--muted)' }}>
            {data
              ? `${data.seed.scenario_id} · ${data.summary.node_count} ${t('pivot.nodes')} · ${data.summary.edge_count} ${t('pivot.edges')}`
              : t('pivot.subtitle')}
          </p>
        </div>
        <div className="flex items-center gap-3 flex-wrap">
          <label className="text-xs flex items-center gap-1" style={{ color: 'var(--muted)' }}>
            {t('pivot.hops')}
            <select aria-label={t('pivot.hops')} value={hops} onChange={(e) => setHops(Number(e.target.value))}
                    className="bg-transparent border rounded px-1 py-0.5 text-xs"
                    style={{ borderColor: 'var(--border)', color: 'var(--fg)' }}>
              {HOPS.map((h) => <option key={h} value={h}>{h}</option>)}
            </select>
          </label>
          <label className="text-xs flex items-center gap-1" style={{ color: 'var(--muted)' }}>
            {t('pivot.layout')}
            <select aria-label={t('pivot.layout')} value={layout}
                    onChange={(e) => setLayout(e.target.value as (typeof LAYOUTS)[number])}
                    className="bg-transparent border rounded px-1 py-0.5 text-xs"
                    style={{ borderColor: 'var(--border)', color: 'var(--fg)' }}>
              {LAYOUTS.map((l) => <option key={l} value={l}>{l}</option>)}
            </select>
          </label>
          {data && data.nodes.length > 0 && <ExportCsvButton onExport={onExport} label={t('pivot.export')} />}
        </div>
      </div>

      {loading && (
        <div className="flex items-center gap-3 py-12 justify-center">
          <div className="w-6 h-6 rounded-full border-2 animate-spin"
               style={{ borderColor: 'var(--border)', borderTopColor: 'var(--accent)' }} aria-label={t('pivot.loading')} />
          <span className="text-sm" style={{ color: 'var(--muted)' }}>{t('pivot.loading')}</span>
        </div>
      )}
      {error && (
        <div className="rounded-xl border p-4 flex items-center gap-3"
             style={{ background: '#2a1a1a', borderColor: '#a02020', color: '#ffb4ab' }} role="alert">
          <AlertTriangle size={16} aria-hidden /> {error}
        </div>
      )}

      {data && !error && (data.summary.nodes_truncated || data.summary.edges_truncated) && (
        <div className="text-xs rounded-lg border px-3 py-2 space-y-0.5"
             style={{ borderColor: 'var(--border)', color: 'var(--muted)', background: 'var(--panel)' }}>
          {data.summary.nodes_truncated && (
            <div>{t('pivot.truncated', { shown: data.summary.node_count, total: data.summary.nodes_total })}</div>
          )}
          {data.summary.edges_truncated && (
            <div>{t('pivot.edgesTruncated', { shown: data.summary.edge_count, total: data.summary.edges_total })}</div>
          )}
        </div>
      )}

      {data && !error && (
        <div className="rounded-xl border overflow-hidden" style={{ borderColor: 'var(--border)', height: 560 }}>
          <Suspense fallback={<div className="w-full h-full flex items-center justify-center"><span className="text-sm" style={{ color: 'var(--muted)' }}>{t('pivot.loading')}</span></div>}>
            <CytoscapeComponent
              elements={elements as never}
              stylesheet={STYLESHEET as never}
              layout={cyLayout as never}
              style={{ width: '100%', height: '100%' }}
              cy={(cy: { on: (ev: string, sel: string, cb: (e: { target: { id: () => string } }) => void) => void }) => {
                cy.on('tap', 'node', (evt) => {
                  setElements((els) => revealNeighbors(els, evt.target.id()));
                });
              }}
            />
          </Suspense>
        </div>
      )}

      {/* Legend */}
      {data && !error && (
        <div className="text-xs flex flex-wrap gap-4" style={{ color: 'var(--muted)' }}>
          <span className="font-semibold">{t('pivot.legend')}:</span>
          <span>● {t('pivot.process')} ◆ {t('pivot.file')} ▮ {t('pivot.host')}</span>
          <span className="flex items-center gap-1">
            {(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'] as const).map((c) => (
              <span key={c} className="inline-flex items-center gap-1">
                <span style={{ width: 10, height: 10, borderRadius: 2, background: CRIT_STYLE[c].bg, display: 'inline-block' }} />
                {c}
              </span>
            ))}
          </span>
        </div>
      )}

      {/* Honesty panel */}
      {data && !error && (
        <p className="text-xs italic" style={{ color: 'var(--muted)' }}>{data.summary.honesty_note}</p>
      )}
    </div>
  );
}
