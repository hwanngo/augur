import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { setupServer } from 'msw/node';
import { http, HttpResponse } from 'msw';
import UsersPage, { type User } from '../Users';
import useAuthStore from '../../store/auth';
import { configureApi } from '../../lib/api';

const server = setupServer();

const USERS: User[] = [
  { id: 1, username: 'admin', role: 'admin', disabled: false, created_at: '2024-01-01T00:00:00Z', updated_at: '2024-01-01T00:00:00Z' },
  { id: 2, username: 'alice', role: 'analyst', disabled: false, created_at: '2024-01-02T00:00:00Z', updated_at: '2024-01-02T00:00:00Z' },
];

beforeEach(() => {
  server.listen({ onUnhandledRequest: 'error' });
  useAuthStore.setState({ user: 'admin', role: 'admin', csrf: 'tok', status: 'authed' });
  configureApi({ onUnauthorized: vi.fn(), getCsrf: () => 'tok' });
});
afterEach(() => {
  server.resetHandlers();
  server.close();
});

function setup() {
  return render(
    <MemoryRouter>
      <UsersPage />
    </MemoryRouter>
  );
}

describe('Users page', () => {
  it('renders the user table with user rows', async () => {
    server.use(http.get('/api/users', () => HttpResponse.json(USERS)));
    setup();

    await waitFor(() => {
      expect(screen.getAllByText('admin').length).toBeGreaterThanOrEqual(1);
      expect(screen.getByText('alice')).toBeInTheDocument();
    });
  });

  it('shows delete confirmation dialog when delete button clicked', async () => {
    server.use(http.get('/api/users', () => HttpResponse.json(USERS)));
    setup();

    await waitFor(() => {
      expect(screen.getByText('alice')).toBeInTheDocument();
    });

    // Click delete button for alice
    const deleteButtons = screen.getAllByRole('button', { name: /delete/i });
    fireEvent.click(deleteButtons[0]);

    // Dialog should appear
    await waitFor(() => {
      expect(screen.getByRole('dialog')).toBeInTheDocument();
      expect(screen.getByText(/are you sure/i)).toBeInTheDocument();
    });
  });

  it('shows create user dialog when New User button clicked', async () => {
    server.use(http.get('/api/users', () => HttpResponse.json(USERS)));
    setup();

    await waitFor(() => {
      expect(screen.getByText('alice')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /create new user/i }));

    await waitFor(() => {
      expect(screen.getByRole('dialog')).toBeInTheDocument();
      expect(screen.getByText('Create User')).toBeInTheDocument();
    });
  });

  it('creates a user and refreshes list', async () => {
    let createCalled = false;
    const updatedUsers = [...USERS, { id: 3, username: 'bob', role: 'viewer', disabled: false, created_at: '2024-01-03T00:00:00Z', updated_at: '2024-01-03T00:00:00Z' }];

    server.use(
      http.get('/api/users', () => HttpResponse.json(createCalled ? updatedUsers : USERS)),
      http.post('/api/users', () => { createCalled = true; return HttpResponse.json({ id: 3 }, { status: 201 }); })
    );

    setup();

    await waitFor(() => {
      expect(screen.getAllByText('admin').length).toBeGreaterThanOrEqual(1);
    });

    // Open create dialog
    fireEvent.click(screen.getByRole('button', { name: /create new user/i }));

    await waitFor(() => {
      expect(screen.getByText('Create User')).toBeInTheDocument();
    });

    // Fill in form
    const usernameInput = screen.getByPlaceholderText('username');
    const passwordInput = screen.getByPlaceholderText('min 8 characters');
    fireEvent.change(usernameInput, { target: { value: 'bob' } });
    fireEvent.change(passwordInput, { target: { value: 'password123' } });

    // Click Create
    fireEvent.click(screen.getByRole('button', { name: 'Create' }));

    await waitFor(() => {
      expect(screen.getByText('bob')).toBeInTheDocument();
    });
  });
});
