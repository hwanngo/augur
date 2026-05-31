import { describe, it, expect, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import AppShell from '../AppShell';
import useAuthStore from '../../store/auth';

beforeEach(() => {
  useAuthStore.setState({ user: 'alice', role: 'admin', csrf: 'tok', status: 'authed', error: null });
});

function setup(role: 'viewer' | 'analyst' | 'admin' = 'admin') {
  useAuthStore.setState({ user: 'alice', role, csrf: 'tok', status: 'authed' });
  return render(
    <MemoryRouter initialEntries={['/dashboard']}>
      <AppShell />
    </MemoryRouter>
  );
}

describe('AppShell nav', () => {
  it('shows Users link for admin', () => {
    setup('admin');
    expect(screen.getByRole('link', { name: /users/i })).toBeInTheDocument();
  });

  it('hides Users link for viewer', () => {
    setup('viewer');
    expect(screen.queryByRole('link', { name: /users/i })).not.toBeInTheDocument();
  });

  it('shows Dashboard and Scenarios for viewer', () => {
    setup('viewer');
    expect(screen.getByRole('link', { name: /dashboard/i })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /scenarios/i })).toBeInTheDocument();
  });

  it('shows Host Risk link for viewer', () => {
    setup('viewer');
    expect(screen.getByRole('link', { name: /host risk/i })).toBeInTheDocument();
  });

  it('shows Coverage Gaps link for viewer', () => {
    setup('viewer');
    expect(screen.getByRole('link', { name: /coverage gaps/i })).toBeInTheDocument();
  });

  it('shows Drill link for analyst', () => {
    setup('analyst');
    expect(screen.getByRole('link', { name: /drill/i })).toBeInTheDocument();
  });

  it('hides Drill link for viewer', () => {
    setup('viewer');
    expect(screen.queryByRole('link', { name: /drill/i })).not.toBeInTheDocument();
  });

  it('displays current user and role badge', () => {
    setup('admin');
    expect(screen.getByText('alice')).toBeInTheDocument();
    expect(screen.getByText('admin')).toBeInTheDocument();
  });

  it('toggles the mobile drawer from the hamburger button', async () => {
    const u = userEvent.setup();
    setup('admin');
    const hamburger = screen.getByRole('button', { name: /open navigation menu/i });
    expect(hamburger).toHaveAttribute('aria-controls', 'app-sidebar');
    expect(hamburger).toHaveAttribute('aria-expanded', 'false');
    await u.click(hamburger);
    expect(hamburger).toHaveAttribute('aria-expanded', 'true');
  });
});
