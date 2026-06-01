import { describe, it, expect, beforeAll, afterAll, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { setupServer } from 'msw/node';
import { http, HttpResponse } from 'msw';
import Drill from '../Drill';
import { configureApi } from '../../lib/api';

const scenarios = [
  { scenario_id: 'SCEN-WIN-001', name: 'LSASS dump', severity: 'CRITICAL', steps: 4,
    os_family: 'windows', applicable_zones: ['User_Endpoint', 'Internal_Server'],
    mitre: [{ tactic: 'TA0006', technique: 'T1003' }] },
];
const topology = { zones: ['User_Endpoint', 'DMZ'], assets: [
  { hostname: 'HR_User_PC', os: 'Windows 11', zone: 'User_Endpoint', criticality: 'MEDIUM', ip: '10.0.0.1', role: null },
  { hostname: 'Reverse_Proxy_01', os: 'Linux', zone: 'DMZ', criticality: 'HIGH', ip: '10.0.0.2', role: null },
] };
const drillResult = {
  scenario_id: 'SCEN-WIN-001', host: 'HR_User_PC',
  detection: { scenario_id: 'SCEN-WIN-001', name: 'LSASS dump', severity: 'CRITICAL', proximity: 1,
    matched_steps: [], missing_steps: [], affected_hosts: ['HR_User_PC'],
    affected_zones: ['User_Endpoint'], hunting_queries: [] },
  feed_summary: { total_events: 724, baseline_events: 720, injected_events: 4 },
};

const server = setupServer(
  http.get('/api/scenarios', () => HttpResponse.json(scenarios)),
  http.get('/api/topology', () => HttpResponse.json(topology)),
  http.post('/api/drill', () => HttpResponse.json(drillResult)),
);
beforeAll(() => { server.listen(); configureApi({ onUnauthorized() {}, getCsrf: () => 'tok' }); });
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

function setup(entry = '/drill') {
  return render(<MemoryRouter initialEntries={[entry]}><Drill /></MemoryRouter>);
}

async function selectScenario() {
  const scenTrigger = await screen.findByRole('combobox', { name: /scenario/i });
  fireEvent.click(scenTrigger);
  fireEvent.click(await screen.findByRole('option', { name: /SCEN-WIN-001/i }));
}

describe('Drill page', () => {
  it('filters host options to matching os_family AND zone ∈ applicable_zones', async () => {
    setup();
    await selectScenario();
    const hostTrigger = await screen.findByRole('combobox', { name: /target host/i });
    // Open the host dropdown to check its options
    fireEvent.click(hostTrigger);
    await waitFor(() => expect(screen.getByRole('option', { name: 'HR_User_PC' })).toBeInTheDocument());
    // Reverse_Proxy_01 is linux + DMZ → excluded
    expect(screen.queryByRole('option', { name: 'Reverse_Proxy_01' })).not.toBeInTheDocument();
    // Close dropdown
    fireEvent.keyDown(hostTrigger, { key: 'Escape' });
  });

  it('runs a drill and shows the detection banner + feed summary', async () => {
    setup();
    await selectScenario();
    const hostTrigger = await screen.findByRole('combobox', { name: /target host/i });
    fireEvent.click(hostTrigger);
    await waitFor(() => expect(screen.getByRole('option', { name: 'HR_User_PC' })).toBeInTheDocument());
    fireEvent.click(screen.getByRole('option', { name: 'HR_User_PC' }));
    fireEvent.click(screen.getByRole('button', { name: /run drill/i }));
    expect(await screen.findByText(/detected at 100%/i)).toBeInTheDocument();
    expect(screen.getByText('LSASS dump')).toBeInTheDocument();
    expect(screen.getByText(/724 events/)).toBeInTheDocument();
  });

  it('preselects the scenario from ?scenario_id=', async () => {
    setup('/drill?scenario_id=SCEN-WIN-001');
    const scenTrigger = await screen.findByRole('combobox', { name: /scenario/i });
    await waitFor(() => expect(scenTrigger).toHaveTextContent('SCEN-WIN-001'));
  });

  it('shows a 422 error message on failure', async () => {
    server.use(http.post('/api/drill', () =>
      HttpResponse.json({ detail: 'host X (zone DMZ) is not in applicable_zones' }, { status: 422 })));
    setup();
    await selectScenario();
    const hostTrigger = await screen.findByRole('combobox', { name: /target host/i });
    fireEvent.click(hostTrigger);
    await waitFor(() => expect(screen.getByRole('option', { name: 'HR_User_PC' })).toBeInTheDocument());
    fireEvent.click(screen.getByRole('option', { name: 'HR_User_PC' }));
    fireEvent.click(screen.getByRole('button', { name: /run drill/i }));
    expect(await screen.findByText(/not in applicable_zones/i)).toBeInTheDocument();
  });
});
