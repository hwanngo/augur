import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { setupServer } from 'msw/node';
import { http, HttpResponse } from 'msw';
import Scenarios, { type Scenario } from '../Scenarios';
import useAuthStore from '../../store/auth';
import { configureApi } from '../../lib/api';

const server = setupServer();

const SCENARIOS: Scenario[] = [
  {
    scenario_id: 'S001',
    name: 'Lateral Movement via Pass-the-Hash',
    severity: 'CRITICAL',
    steps: 5,
    mitre: [{ tactic: 'lateral-movement', technique: 'T1550' }],
  },
  {
    scenario_id: 'S002',
    name: 'Phishing Campaign',
    severity: 'MEDIUM',
    steps: 3,
    mitre: [{ tactic: 'initial-access', technique: 'T1566' }],
  },
];

beforeEach(() => {
  server.listen({ onUnhandledRequest: 'error' });
  useAuthStore.setState({ user: 'alice', role: 'analyst', csrf: 'tok', status: 'authed' });
  configureApi({ onUnauthorized: vi.fn(), getCsrf: () => 'tok' });
});
afterEach(() => {
  server.resetHandlers();
  server.close();
});

function setup() {
  return render(
    <MemoryRouter>
      <Scenarios />
    </MemoryRouter>
  );
}

describe('Scenarios page', () => {
  it('renders scenario rows from API', async () => {
    server.use(http.get('/api/scenarios', () => HttpResponse.json(SCENARIOS)));
    setup();

    await waitFor(() => {
      expect(screen.getByText('Lateral Movement via Pass-the-Hash')).toBeInTheDocument();
      expect(screen.getByText('Phishing Campaign')).toBeInTheDocument();
    });
  });

  it('renders severity chips', async () => {
    server.use(http.get('/api/scenarios', () => HttpResponse.json(SCENARIOS)));
    setup();

    // Scope to the table so the severity-filter <option>s (same text) don't collide.
    await waitFor(() => expect(screen.getByRole('table')).toBeInTheDocument());
    const table = within(screen.getByRole('table'));
    expect(table.getByText('CRITICAL')).toBeInTheDocument();
    expect(table.getByText('MEDIUM')).toBeInTheDocument();
  });

  it('renders MITRE technique tags', async () => {
    server.use(http.get('/api/scenarios', () => HttpResponse.json(SCENARIOS)));
    setup();

    await waitFor(() => {
      expect(screen.getByText('T1550')).toBeInTheDocument();
      expect(screen.getByText('T1566')).toBeInTheDocument();
    });
  });

  it('renders step counts', async () => {
    server.use(http.get('/api/scenarios', () => HttpResponse.json(SCENARIOS)));
    setup();

    await waitFor(() => {
      expect(screen.getByText('5')).toBeInTheDocument();
      expect(screen.getByText('3')).toBeInTheDocument();
    });
  });

  it('each row has a "Prove this scenario" deep-link to /drill?scenario_id=<id>', async () => {
    server.use(http.get('/api/scenarios', () => HttpResponse.json(SCENARIOS)));
    setup();

    await waitFor(() => expect(screen.getByText('Phishing Campaign')).toBeInTheDocument());
    const links = screen.getAllByRole('link', { name: /prove this scenario/i });
    expect(links).toHaveLength(2);
    const hrefs = links.map((l) => l.getAttribute('href'));
    expect(hrefs).toContain('/drill?scenario_id=S001');
    expect(hrefs).toContain('/drill?scenario_id=S002');
  });
});
