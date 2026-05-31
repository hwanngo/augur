import { useEffect, useState, useCallback } from 'react';
import { createPortal } from 'react-dom';
import {
  UserPlus, Trash2, KeyRound, ChevronUp, ChevronDown, AlertTriangle, Minus, Plus,
  Loader2
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { apiGet, apiPost, apiPatch, apiDelete, ApiError } from '../lib/api';

/* ────────────────────────────────── Types ─────────────────────────────── */
export interface User {
  id: number;
  username: string;
  role: string;
  disabled: boolean;
  created_at: string;
  updated_at: string;
}

type SortKey = keyof User;
type SortDir = 'asc' | 'desc';

/* ─────────────────────────────── Toast ─────────────────────────────────── */
interface ToastState { message: string; type: 'success' | 'error' }

function useToast() {
  const [toast, setToast] = useState<ToastState | null>(null);
  const show = useCallback((message: string, type: 'success' | 'error' = 'success') => {
    setToast({ message, type });
    setTimeout(() => setToast(null), 4000);
  }, []);
  return { toast, show };
}

function Toast({ toast }: { toast: ToastState | null }) {
  if (!toast) return null;
  return (
    <div
      role="alert"
      aria-live="polite"
      className="fixed bottom-5 right-5 z-50 flex items-center gap-3 px-4 py-3 rounded-lg border text-sm shadow-lg"
      style={{
        background: toast.type === 'success' ? '#162920' : '#2a1a1a',
        borderColor: toast.type === 'success' ? '#3fb950' : '#a02020',
        color: toast.type === 'success' ? '#3fb950' : '#ffb4ab',
      }}
    >
      {toast.type === 'error' ? <AlertTriangle size={14} aria-hidden /> : null}
      {toast.message}
    </div>
  );
}

/* ─────────────────────────────── Dialog ────────────────────────────────── */
interface DialogProps {
  title: string;
  onClose: () => void;
  onConfirm?: () => void | Promise<void>;
  confirmLabel?: string;
  confirmDanger?: boolean;
  children: React.ReactNode;
  loading?: boolean;
}

function Dialog({ title, onClose, onConfirm, confirmLabel, confirmDanger, children, loading }: DialogProps) {
  const { t } = useTranslation();

  // ESC to close
  useEffect(() => {
    const handler = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    document.addEventListener('keydown', handler);
    return () => document.removeEventListener('keydown', handler);
  }, [onClose]);

  const modalRoot = document.getElementById('modal-root') ?? document.body;

  const content = (
    <div className="fixed inset-0 z-50 flex items-center justify-center px-4">
      <div
        className="absolute inset-0 bg-black/60"
        onClick={onClose}
        aria-hidden
      />
      <div
        className="relative z-10 w-full max-w-md rounded-xl border shadow-xl"
        style={{ background: 'var(--panel)', borderColor: 'var(--border)' }}
        role="dialog"
        aria-modal
        aria-labelledby="dialog-title"
      >
        <div className="flex items-center justify-between p-4 border-b" style={{ borderColor: 'var(--border)' }}>
          <h2 id="dialog-title" className="text-sm font-semibold" style={{ color: 'var(--fg)' }}>
            {title}
          </h2>
          <button
            type="button"
            onClick={onClose}
            className="btn-ghost p-1"
            aria-label={t('common.closeDialog')}
          >
            <Minus size={14} aria-hidden />
          </button>
        </div>
        <div className="p-4">{children}</div>
        {onConfirm && (
          <div className="flex gap-3 justify-end p-4 border-t" style={{ borderColor: 'var(--border)' }}>
            <button type="button" className="btn-secondary" onClick={onClose} disabled={loading}>
              {t('common.cancel')}
            </button>
            <button
              type="button"
              className={confirmDanger ? 'btn-danger' : 'btn-primary'}
              onClick={() => void onConfirm()}
              disabled={loading}
            >
              {loading ? <Loader2 size={14} className="animate-spin" aria-hidden /> : null}
              {confirmLabel ?? t('common.confirm')}
            </button>
          </div>
        )}
      </div>
    </div>
  );

  return createPortal(content, modalRoot);
}

/* ─────────────────────────── Field helpers ─────────────────────────────── */
function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-col gap-1">
      <label className="text-xs font-medium" style={{ color: 'var(--muted)' }}>{label}</label>
      {children}
    </div>
  );
}

function Input(props: React.InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      {...props}
      className="w-full px-3 py-2 text-sm rounded-lg border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus)]"
      style={{ background: 'var(--bg)', borderColor: 'var(--border)', color: 'var(--fg)' }}
    />
  );
}

function RoleSelect({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <select
      value={value}
      onChange={(e) => onChange(e.target.value)}
      className="w-full px-3 py-2 text-sm rounded-lg border appearance-none"
      style={{ background: 'var(--bg)', borderColor: 'var(--border)', color: 'var(--fg)' }}
    >
      <option value="viewer">viewer</option>
      <option value="analyst">analyst</option>
      <option value="admin">admin</option>
    </select>
  );
}

/* ───────────────────────────── Users page ──────────────────────────────── */
export default function UsersPage() {
  const { t } = useTranslation();
  const [users, setUsers] = useState<User[]>([]);
  const [loading, setLoading] = useState(true);
  const [sortKey, setSortKey] = useState<SortKey>('id');
  const [sortDir, setSortDir] = useState<SortDir>('asc');
  const { toast, show: showToast } = useToast();

  // Dialogs
  const [createOpen, setCreateOpen] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<User | null>(null);
  const [resetTarget, setResetTarget] = useState<User | null>(null);
  const [editTarget, setEditTarget] = useState<User | null>(null);
  const [dialogLoading, setDialogLoading] = useState(false);

  // Create form
  const [newUser, setNewUser] = useState({ username: '', password: '', role: 'viewer' });

  // Reset form
  const [newPassword, setNewPassword] = useState('');

  const fetchUsers = useCallback(async () => {
    try {
      const data = await apiGet<User[]>('/api/users');
      setUsers(data);
    } catch (err) {
      showToast(err instanceof ApiError ? err.message : t('users.toasts.failedLoad'), 'error');
    } finally {
      setLoading(false);
    }
  }, [showToast, t]);

  useEffect(() => { void fetchUsers(); }, [fetchUsers]);

  /* Sorting */
  const handleSort = (key: SortKey) => {
    if (sortKey === key) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    else { setSortKey(key); setSortDir('asc'); }
  };

  const sorted = [...users].sort((a, b) => {
    const av = a[sortKey];
    const bv = b[sortKey];
    const cmp = String(av) < String(bv) ? -1 : String(av) > String(bv) ? 1 : 0;
    return sortDir === 'asc' ? cmp : -cmp;
  });

  /* Actions */
  const handleCreate = async () => {
    setDialogLoading(true);
    try {
      await apiPost('/api/users', newUser);
      showToast(t('users.toasts.created', { username: newUser.username }));
      setCreateOpen(false);
      setNewUser({ username: '', password: '', role: 'viewer' });
      await fetchUsers();
    } catch (err) {
      showToast(err instanceof ApiError ? err.message : t('users.toasts.failedCreate'), 'error');
    } finally {
      setDialogLoading(false);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setDialogLoading(true);
    try {
      await apiDelete(`/api/users/${deleteTarget.id}`);
      showToast(t('users.toasts.deleted', { username: deleteTarget.username }));
      setDeleteTarget(null);
      await fetchUsers();
    } catch (err) {
      showToast(err instanceof ApiError ? err.message : t('users.toasts.failedDelete'), 'error');
    } finally {
      setDialogLoading(false);
    }
  };

  const handleReset = async () => {
    if (!resetTarget) return;
    setDialogLoading(true);
    try {
      await apiPost(`/api/users/${resetTarget.id}/reset-password`, { password: newPassword });
      showToast(t('users.toasts.passwordReset'));
      setResetTarget(null);
      setNewPassword('');
    } catch (err) {
      showToast(err instanceof ApiError ? err.message : t('users.toasts.failedReset'), 'error');
    } finally {
      setDialogLoading(false);
    }
  };

  const handleToggleDisabled = async (u: User) => {
    try {
      await apiPatch(`/api/users/${u.id}`, { disabled: !u.disabled });
      showToast(
        u.disabled
          ? t('users.toasts.enabled', { username: u.username })
          : t('users.toasts.disabled', { username: u.username })
      );
      await fetchUsers();
    } catch (err) {
      showToast(err instanceof ApiError ? err.message : t('users.toasts.failedUpdate'), 'error');
    }
  };

  const handleEditRole = async () => {
    if (!editTarget) return;
    setDialogLoading(true);
    try {
      await apiPatch(`/api/users/${editTarget.id}`, { role: editTarget.role });
      showToast(t('users.toasts.roleUpdated', { role: editTarget.role }));
      setEditTarget(null);
      await fetchUsers();
    } catch (err) {
      showToast(err instanceof ApiError ? err.message : t('users.toasts.failedRole'), 'error');
    } finally {
      setDialogLoading(false);
    }
  };

  /* Sort header */
  function SortIcon({ col }: { col: SortKey }) {
    if (sortKey !== col) return <Minus size={12} className="opacity-30" aria-hidden />;
    return sortDir === 'asc'
      ? <ChevronUp size={12} aria-hidden />
      : <ChevronDown size={12} aria-hidden />;
  }

  function Th({ col, label }: { col: SortKey; label: string }) {
    return (
      <th
        className="px-3 py-2.5 text-left text-xs font-medium cursor-pointer select-none whitespace-nowrap transition-colors hover:text-[var(--fg)]"
        style={{ color: 'var(--muted)' }}
        onClick={() => handleSort(col)}
        aria-sort={sortKey === col ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}
      >
        <span className="flex items-center gap-1">
          {label} <SortIcon col={col} />
        </span>
      </th>
    );
  }

  return (
    <div className="w-full max-w-screen-2xl mx-auto px-4 sm:px-6 lg:px-8 py-6 space-y-5">
      <div className="flex items-center justify-between">
        <h1 className="text-lg font-semibold" style={{ color: 'var(--fg)' }}>
          {t('users.title')}
        </h1>
        <button
          type="button"
          className="btn-primary"
          onClick={() => setCreateOpen(true)}
          aria-label={t('users.createTitle')}
        >
          <UserPlus size={14} aria-hidden />
          {t('users.newUser')}
        </button>
      </div>

      {loading ? (
        <div className="flex items-center gap-3 py-12 justify-center">
          <div
            className="w-6 h-6 rounded-full border-2 animate-spin"
            style={{ borderColor: 'var(--border)', borderTopColor: 'var(--accent)' }}
            aria-label={t('users.loading')}
          />
        </div>
      ) : (
        <div
          className="rounded-xl border overflow-x-auto"
          style={{ borderColor: 'var(--border)' }}
        >
          <table className="w-full min-w-[720px] text-sm" aria-label={t('users.title')}>
            <thead style={{ background: 'var(--panel)' }}>
              <tr style={{ borderBottom: '1px solid var(--border)' }}>
                <Th col="id" label={t('users.table.id')} />
                <Th col="username" label={t('users.table.username')} />
                <Th col="role" label={t('users.table.role')} />
                <Th col="disabled" label={t('users.table.status')} />
                <Th col="created_at" label={t('users.table.created')} />
                <th className="px-3 py-2.5 text-left text-xs font-medium" style={{ color: 'var(--muted)' }}>
                  {t('users.table.actions')}
                </th>
              </tr>
            </thead>
            <tbody>
              {sorted.map((u) => (
                <tr
                  key={u.id}
                  className="transition-colors hover:bg-[#1e242c]"
                  style={{ borderBottom: '1px solid var(--border)' }}
                >
                  <td className="px-3 py-2.5 tabular-nums text-xs" style={{ color: 'var(--muted)' }}>
                    {u.id}
                  </td>
                  <td className="px-3 py-2.5 font-medium" style={{ color: 'var(--fg)' }}>
                    {u.username}
                  </td>
                  <td className="px-3 py-2.5">
                    <span
                      className="px-2 py-0.5 rounded-full text-[11px] font-medium uppercase tracking-wide"
                      style={{
                        background: u.role === 'admin' ? '#7a4a00' : u.role === 'analyst' ? '#162920' : 'var(--panel)',
                        color: u.role === 'admin' ? '#ffd28a' : u.role === 'analyst' ? '#3fb950' : 'var(--muted)',
                      }}
                    >
                      {u.role}
                    </span>
                  </td>
                  <td className="px-3 py-2.5">
                    <span
                      className="text-xs"
                      style={{ color: u.disabled ? '#ffb4ab' : 'var(--accent)' }}
                    >
                      {u.disabled ? t('users.status.disabled') : t('users.status.active')}
                    </span>
                  </td>
                  <td className="px-3 py-2.5 text-xs tabular-nums" style={{ color: 'var(--muted)' }}>
                    {new Date(u.created_at).toLocaleDateString()}
                  </td>
                  <td className="px-3 py-2.5">
                    <div className="flex items-center gap-1">
                      {/* Toggle enabled/disabled */}
                      <button
                        type="button"
                        className="btn-ghost px-2 py-1 text-xs"
                        onClick={() => void handleToggleDisabled(u)}
                        aria-label={u.disabled ? t('users.actions.enable', { username: u.username }) : t('users.actions.disable', { username: u.username })}
                        title={u.disabled ? t('users.status.active') : t('users.status.disabled')}
                      >
                        {u.disabled ? <Plus size={12} aria-hidden /> : <Minus size={12} aria-hidden />}
                      </button>
                      {/* Change role */}
                      <button
                        type="button"
                        className="btn-ghost px-2 py-1 text-xs"
                        onClick={() => setEditTarget({ ...u })}
                        aria-label={t('users.actions.changeRole', { username: u.username })}
                        title={t('users.actions.role')}
                      >
                        {t('users.actions.role')}
                      </button>
                      {/* Reset password */}
                      <button
                        type="button"
                        className="btn-ghost px-2 py-1 text-xs"
                        onClick={() => { setResetTarget(u); setNewPassword(''); }}
                        aria-label={t('users.actions.resetPassword', { username: u.username })}
                        title={t('users.actions.resetPassword', { username: u.username })}
                      >
                        <KeyRound size={12} aria-hidden />
                      </button>
                      {/* Delete */}
                      <button
                        type="button"
                        className="btn-ghost px-2 py-1 text-xs"
                        style={{ color: '#ffb4ab' }}
                        onClick={() => setDeleteTarget(u)}
                        aria-label={t('users.actions.delete', { username: u.username })}
                        title={t('common.delete')}
                      >
                        <Trash2 size={12} aria-hidden />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
              {sorted.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-3 py-8 text-center text-sm" style={{ color: 'var(--muted)' }}>
                    {t('users.empty')}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* Create dialog */}
      {createOpen && (
        <Dialog
          title={t('users.createTitle')}
          onClose={() => setCreateOpen(false)}
          onConfirm={handleCreate}
          confirmLabel={t('common.create')}
          loading={dialogLoading}
        >
          <div className="space-y-4">
            <Field label={t('users.fields.username')}>
              <Input
                type="text"
                value={newUser.username}
                onChange={(e) => setNewUser((u) => ({ ...u, username: e.target.value }))}
                autoFocus
                placeholder={t('users.fields.usernamePlaceholder')}
              />
            </Field>
            <Field label={t('users.fields.password')}>
              <Input
                type="password"
                value={newUser.password}
                onChange={(e) => setNewUser((u) => ({ ...u, password: e.target.value }))}
                placeholder={t('users.fields.passwordPlaceholder')}
              />
              <p className="text-xs mt-1" style={{ color: 'var(--muted)' }}>
                {t('users.fields.passwordHint')}
              </p>
            </Field>
            <Field label={t('users.fields.role')}>
              <RoleSelect value={newUser.role} onChange={(v) => setNewUser((u) => ({ ...u, role: v }))} />
            </Field>
          </div>
        </Dialog>
      )}

      {/* Delete confirmation */}
      {deleteTarget && (
        <Dialog
          title={t('users.deleteTitle')}
          onClose={() => setDeleteTarget(null)}
          onConfirm={handleDelete}
          confirmLabel={t('common.delete')}
          confirmDanger
          loading={dialogLoading}
        >
          <p className="text-sm" style={{ color: 'var(--muted)' }}>
            {t('users.confirmDelete', { username: '' }).split('<strong>')[0]}
            <span className="font-semibold" style={{ color: 'var(--fg)' }}>
              {deleteTarget.username}
            </span>
            {t('users.confirmDelete', { username: '' }).split('</strong>')[1]}
          </p>
        </Dialog>
      )}

      {/* Reset password */}
      {resetTarget && (
        <Dialog
          title={t('users.resetPasswordTitle', { username: resetTarget.username })}
          onClose={() => setResetTarget(null)}
          onConfirm={handleReset}
          confirmLabel={t('common.reset')}
          loading={dialogLoading}
        >
          <Field label={t('users.fields.newPassword')}>
            <Input
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              autoFocus
              placeholder={t('users.fields.passwordPlaceholder')}
            />
          </Field>
        </Dialog>
      )}

      {/* Edit role */}
      {editTarget && (
        <Dialog
          title={t('users.editRoleTitle', { username: editTarget.username })}
          onClose={() => setEditTarget(null)}
          onConfirm={handleEditRole}
          confirmLabel={t('common.save')}
          loading={dialogLoading}
        >
          <Field label={t('users.fields.role')}>
            <RoleSelect
              value={editTarget.role}
              onChange={(v) => setEditTarget((u) => u ? { ...u, role: v } : u)}
            />
          </Field>
        </Dialog>
      )}

      <Toast toast={toast} />
    </div>
  );
}
