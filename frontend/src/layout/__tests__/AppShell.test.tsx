import { describe, it, expect, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';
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

  it('displays current user and role badge', () => {
    setup('admin');
    expect(screen.getByText('alice')).toBeInTheDocument();
    expect(screen.getByText('admin')).toBeInTheDocument();
  });
});
