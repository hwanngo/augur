import { describe, it, expect } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import DetectionCard, { type Detection } from '../DetectionCard';

const det: Detection = {
  scenario_id: 'SCEN-WIN-001', name: 'LSASS dump', severity: 'CRITICAL',
  proximity: 1, matched_steps: [{ step_id: 1, name: 'spawn', host: 'HR_User_PC' }],
  missing_steps: [], affected_hosts: ['HR_User_PC'], affected_zones: ['User_Endpoint'],
  hunting_queries: [],
};

const partial: Detection = {
  scenario_id: 'SCEN-WIN-002', name: 'Partial chain', severity: 'HIGH',
  proximity: 0.5,
  matched_steps: [{ step_id: 1, name: 'Beacon', host: 'PC1', timestamp: null }],
  missing_steps: [{ step_id: 2, name: 'LSASS access' }],
  affected_hosts: ['PC1'], affected_zones: ['User_Endpoint'], hunting_queries: [],
  stall: { kind: 'temporal', step_id: 2, host: 'PC1', delta_seconds: 300, window_seconds: 120 },
};

describe('DetectionCard', () => {
  it('renders name, scenario id, and proximity %', () => {
    render(<MemoryRouter><DetectionCard d={det} onOpenCase={() => {}} /></MemoryRouter>);
    expect(screen.getByText('LSASS dump')).toBeInTheDocument();
    expect(screen.getByText(/SCEN-WIN-001/)).toBeInTheDocument();
    expect(screen.getByText(/100%/)).toBeInTheDocument();
  });

  it('renders matched and missing steps when expanded', () => {
    render(<MemoryRouter><DetectionCard d={partial} onOpenCase={() => {}} /></MemoryRouter>);
    fireEvent.click(screen.getByRole('button', { name: /steps/i }));
    expect(screen.getByText(/Beacon/)).toBeInTheDocument();
    expect(screen.getByText(/LSASS access/)).toBeInTheDocument();
  });

  it('renders the stall ("why it stalled") line for a partial detection', () => {
    render(<MemoryRouter><DetectionCard d={partial} onOpenCase={() => {}} /></MemoryRouter>);
    expect(screen.getByText(/Why it stalled/i)).toBeInTheDocument();
  });

  it('calls onOpenCase when the case button is clicked', () => {
    let called = false;
    render(<MemoryRouter><DetectionCard d={det} onOpenCase={() => { called = true; }} /></MemoryRouter>);
    fireEvent.click(screen.getByRole('button', { name: /open case|view case/i }));
    expect(called).toBe(true);
  });
});
