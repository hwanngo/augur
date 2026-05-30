import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { setupServer } from 'msw/node';
import { http, HttpResponse } from 'msw';
import AlertsPage, { type Alert } from '../Alerts';
import useAuthStore from '../../store/auth';
import { configureApi } from '../../lib/api';

const server = setupServer();
const ALERTS: Alert[] = [
  { id: 'a1', scenario_id: 'SCEN-2026-001', scenario_name: 'Cred Theft', severity: 'CRITICAL',
    affected_hosts: ['HR_User_PC'], proximity: 1.0, band: 'CONFIRMED', state: 'open',
    first_seen: '2026-01-01T00:00:00Z', last_seen: '2026-01-01T00:00:00Z', count: 1, notified_band: 'CONFIRMED',
    created_at: '2026-01-01T00:00:00Z',
    detection: { matched_steps: [{ step_id: 1, name: 'DLL Inject', host: 'HR_User_PC' }], missing_steps: [],
                 hunting_queries: [{ engine: 'KQL', query: 'DeviceEvents | take 1' }], affected_zones: ['User_Endpoint'] } },
  { id: 'a2', scenario_id: 'SCEN-2026-188', scenario_name: 'Recon', severity: 'HIGH',
    affected_hosts: ['HR_User_PC'], proximity: 0.6667, band: 'WATCH', state: 'acknowledged',
    first_seen: '2026-01-01T00:00:00Z', last_seen: '2026-01-01T00:00:00Z', count: 2, notified_band: 'WATCH',
    created_at: '2026-01-01T00:00:00Z', detection: { matched_steps: [], missing_steps: [], hunting_queries: [], affected_zones: [] } },
];

beforeEach(() => {
  server.listen({ onUnhandledRequest: 'error' });
  useAuthStore.setState({ user: 'an', role: 'analyst', csrf: 'tok', status: 'authed' });
  configureApi({ onUnauthorized: vi.fn(), getCsrf: () => 'tok' });
});
afterEach(() => { server.resetHandlers(); server.close(); });

function setup() { return render(<MemoryRouter><AlertsPage /></MemoryRouter>); }

describe('Alerts page', () => {
  it('renders alert rows', async () => {
    server.use(http.get('/api/alerts', () => HttpResponse.json(ALERTS)));
    setup();
    await waitFor(() => {
      expect(screen.getByText('SCEN-2026-001')).toBeInTheDocument();
      expect(screen.getByText('SCEN-2026-188')).toBeInTheDocument();
    });
  });

  it('filters to open only', async () => {
    server.use(http.get('/api/alerts', ({ request }) => {
      const url = new URL(request.url);
      const st = url.searchParams.get('state');
      const data = st ? ALERTS.filter((a) => a.state === st) : ALERTS;
      return HttpResponse.json(data);
    }));
    setup();
    await waitFor(() => expect(screen.getByText('SCEN-2026-188')).toBeInTheDocument());
    fireEvent.click(screen.getByRole('tab', { name: /open/i }));
    await waitFor(() => expect(screen.queryByText('SCEN-2026-188')).not.toBeInTheDocument());
    expect(screen.getByText('SCEN-2026-001')).toBeInTheDocument();
  });

  it('opens detail drawer with queries + ack for an open alert', async () => {
    server.use(http.get('/api/alerts', () => HttpResponse.json(ALERTS)),
               http.get('/api/alerts/a1', () => HttpResponse.json({ ...ALERTS[0],
                 events: [{ ts: 't', actor: 'system', event: 'created', detail: 'CONFIRMED' }] })));
    setup();
    await waitFor(() => expect(screen.getByText('SCEN-2026-001')).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', { name: /view alert scen-2026-001/i }));
    await waitFor(() => {
      expect(screen.getByRole('dialog')).toBeInTheDocument();
      expect(screen.getByText('DeviceEvents | take 1')).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Acknowledge' })).toBeInTheDocument();
    });
  });

  it('acknowledges an open alert', async () => {
    let acked = false;
    server.use(
      http.get('/api/alerts', () => HttpResponse.json(acked ? [{ ...ALERTS[0], state: 'acknowledged' }, ALERTS[1]] : ALERTS)),
      http.get('/api/alerts/a1', () => HttpResponse.json({ ...ALERTS[0], events: [] })),
      http.post('/api/alerts/a1/ack', () => { acked = true; return HttpResponse.json({ status: 'acknowledged', id: 'a1' }); }),
    );
    setup();
    await waitFor(() => expect(screen.getByText('SCEN-2026-001')).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', { name: /view alert scen-2026-001/i }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Acknowledge' })).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', { name: 'Acknowledge' }));
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent(/acknowledged/i));
  });
});
