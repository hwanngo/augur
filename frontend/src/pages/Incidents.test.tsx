import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import Incidents from './Incidents';
import * as api from '../lib/api';

vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (k: string, o?: Record<string, unknown>) => (o ? `${k} ${JSON.stringify(o)}` : k),
  }),
}));

const RESP = {
  incidents: [
    {
      incident_id: 'INC-0001', size: 2,
      members: [
        { scenario_id: 'SCEN-WIN-001', name: 'Recon', severity: 'HIGH', proximity: 1.0,
          affected_hosts: ['HOST-A'], latest_ts: '2026-01-01T10:00:00+00:00' },
        { scenario_id: 'SCEN-WIN-002', name: 'Exec', severity: 'CRITICAL', proximity: 0.5,
          affected_hosts: ['HOST-A'], latest_ts: '2026-01-01T10:05:00+00:00' },
      ],
      members_truncated: false,
      hosts: [{ hostname: 'HOST-A', zone: 'User_Endpoint', criticality: 'CRITICAL' }],
      techniques: ['T1059', 'T1003'],
      first_ts: '2026-01-01T10:00:00+00:00', last_ts: '2026-01-01T10:05:00+00:00',
      top_severity: 'CRITICAL', max_proximity: 1.0, score: 5.0,
      relations: ['shared_host', 'shared_technique'],
      honesty_note: 'An incident is a deterministic CORRELATION over THIS corpus …',
    },
    {
      incident_id: 'INC-0002', size: 1,
      members: [
        { scenario_id: 'SCEN-LNX-001', name: 'Cred', severity: 'LOW', proximity: 0.5,
          affected_hosts: ['HOST-B'], latest_ts: '2026-02-01T10:00:00+00:00' },
      ],
      members_truncated: false,
      hosts: [{ hostname: 'HOST-B', zone: 'User_Endpoint', criticality: 'LOW' }],
      techniques: ['T1110'],
      first_ts: '2026-02-01T10:00:00+00:00', last_ts: '2026-02-01T10:00:00+00:00',
      top_severity: 'LOW', max_proximity: 0.5, score: 0.5, relations: [],
      honesty_note: 'An incident is a deterministic CORRELATION over THIS corpus …',
    },
  ],
  rollup: {
    incidents: 2, clustered_detections: 2, singletons: 1, largest_incident_size: 2,
    detections_total: 3, truncated: false,
    honesty_note: 'An incident is a deterministic CORRELATION over THIS corpus …',
  },
};

function renderAt(path = '/incidents') {
  return render(<MemoryRouter initialEntries={[path]}><Incidents /></MemoryRouter>);
}

describe('Incidents — clustering page', () => {
  beforeEach(() => vi.restoreAllMocks());

  it('loads on mount and renders the rollup band + at least one incident card', async () => {
    const spy = vi.spyOn(api, 'apiGet').mockResolvedValue(RESP as never);
    renderAt();
    await waitFor(() => expect(screen.getByText('INC-0001')).toBeInTheDocument());
    expect(spy).toHaveBeenCalledWith('/api/incidents');
    expect(screen.getByText('INC-0002')).toBeInTheDocument();
  });

  it('renders the persistent honesty panel (verbatim note)', async () => {
    vi.spyOn(api, 'apiGet').mockResolvedValue(RESP as never);
    renderAt();
    await waitFor(() =>
      expect(screen.getByText(/deterministic CORRELATION over THIS corpus/)).toBeInTheDocument());
  });

  it('shows the relations badges for a grouped incident', async () => {
    vi.spyOn(api, 'apiGet').mockResolvedValue(RESP as never);
    renderAt();
    await waitFor(() => expect(screen.getByText('INC-0001')).toBeInTheDocument());
    expect(screen.getByText('incidents.relation.shared_host')).toBeInTheDocument();
    expect(screen.getByText('incidents.relation.shared_technique')).toBeInTheDocument();
  });

  it('expanding an incident reveals its member detections', async () => {
    vi.spyOn(api, 'apiGet').mockResolvedValue(RESP as never);
    renderAt();
    await waitFor(() => expect(screen.getByText('INC-0001')).toBeInTheDocument());
    // members are hidden until the card is expanded
    expect(screen.queryByText('SCEN-WIN-001')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /incidents.expand.*INC-0001/ }));
    await waitFor(() => expect(screen.getByText('SCEN-WIN-001')).toBeInTheDocument());
    expect(screen.getByText('SCEN-WIN-002')).toBeInTheDocument();
  });

  it('?incident=INC-0001 deep-link pre-expands that incident on mount', async () => {
    vi.spyOn(api, 'apiGet').mockResolvedValue(RESP as never);
    renderAt('/incidents?incident=INC-0001');
    await waitFor(() => expect(screen.getByText('SCEN-WIN-001')).toBeInTheDocument());
  });
});
