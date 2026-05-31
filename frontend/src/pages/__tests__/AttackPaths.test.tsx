import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import AttackPaths from '../AttackPaths';
import * as api from '../../lib/api';

vi.mock('react-i18next', () => ({
  useTranslation: () => ({ t: (k: string, o?: Record<string, unknown>) => (o ? `${k} ${JSON.stringify(o)}` : k) }),
}));

const NOTE = 'Plausible technique progression over the scenario library + zone model — not a network-reachability or exploitability claim.';
const PAYLOAD = {
  from: 'x', to: 'y', honesty_note: NOTE,
  paths: [{
    entry: { zone: 'DMZ' },
    target: { hostname: 'DC01', zone: 'Active_Directory', criticality: 'CRITICAL' },
    realized_pct: 0.1538, mean_observed_proximity: 0.165, observed_stop_count: 1, total_stop_count: 4,
    max_severity: 'HIGH', honesty_note: NOTE,
    stops: [
      { zone: 'DMZ', scenario_id: 'S-DMZ', scenario_name: 'Web exploit', tactic: 'TA0001', severity: 'HIGH',
        status: 'observed', observed_proximity: 0.66, matched_steps: 2, total_steps: 3, host: 'WEB01' },
      { zone: 'Active_Directory', scenario_id: 'S-AD', scenario_name: 'DCSync', tactic: 'TA0006', severity: 'CRITICAL',
        status: 'hypothetical', observed_proximity: 0, matched_steps: 0, total_steps: 4, host: 'DC01' },
    ],
  }],
};

describe('AttackPaths', () => {
  beforeEach(() => vi.restoreAllMocks());

  it('renders a path with observed + hypothetical stops, target chip, and honesty note', async () => {
    vi.spyOn(api, 'apiGet').mockResolvedValue(PAYLOAD as never);
    render(<AttackPaths />);
    await waitFor(() => expect(screen.getByText('DC01')).toBeInTheDocument());
    expect(screen.getByText(/Web exploit/)).toBeInTheDocument();
    expect(screen.getByText(/DCSync/)).toBeInTheDocument();
    expect(screen.getByText('CRITICAL')).toBeInTheDocument();
    expect(screen.getByText(NOTE)).toBeInTheDocument();
  });

  it('shows the empty state when there are no paths', async () => {
    vi.spyOn(api, 'apiGet').mockResolvedValue({ ...PAYLOAD, paths: [] } as never);
    render(<AttackPaths />);
    await waitFor(() => expect(screen.getByText('attackPaths.empty')).toBeInTheDocument());
  });
});
