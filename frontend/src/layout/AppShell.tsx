import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import { Shield, LayoutDashboard, Users, BookOpen, LogOut, Languages, Network, KeyRound, MonitorSmartphone, ScrollText, Sparkles } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import useAuthStore, { setNavigate } from '../store/auth';

const ROLE_RANK = { viewer: 1, analyst: 2, admin: 3 };

const LANGS = [
  { code: 'en', label: 'EN' },
  { code: 'vi', label: 'VI' },
] as const;

export default function AppShell() {
  const { t, i18n } = useTranslation();
  const user = useAuthStore((s) => s.user);
  const role = useAuthStore((s) => s.role);
  const logout = useAuthStore((s) => s.logout);
  const navigate = useNavigate();

  // Wire navigate into the store for 401 redirects
  setNavigate(navigate);

  const navItems = [
    { to: '/dashboard', label: t('nav.dashboard'), icon: LayoutDashboard, minRole: 'viewer' as const },
    { to: '/scenarios', label: t('nav.scenarios'), icon: BookOpen, minRole: 'viewer' as const },
    { to: '/topology', label: t('nav.topology'), icon: Network, minRole: 'viewer' as const },
    { to: '/account', label: t('nav.account'), icon: KeyRound, minRole: 'viewer' as const },
    { to: '/sessions', label: t('nav.sessions'), icon: MonitorSmartphone, minRole: 'viewer' as const },
    { to: '/candidates', label: t('nav.candidates'), icon: Sparkles, minRole: 'analyst' as const },
    { to: '/users', label: t('nav.users'), icon: Users, minRole: 'admin' as const },
    { to: '/audit', label: t('nav.audit'), icon: ScrollText, minRole: 'admin' as const },
  ];

  const visibleNav = navItems.filter(
    (item) => role != null && ROLE_RANK[role] >= ROLE_RANK[item.minRole]
  );

  // Normalize language code (e.g. 'en-US' → 'en')
  const currentLang = i18n.language?.split('-')[0] ?? 'en';

  return (
    <div className="flex min-h-screen" style={{ background: 'var(--bg)' }}>
      {/* Sidebar */}
      <aside
        className="w-56 flex flex-col flex-shrink-0 border-r"
        style={{ background: 'var(--panel)', borderColor: 'var(--border)' }}
        aria-label="Main navigation"
      >
        {/* Logo */}
        <div className="flex items-center gap-2 px-4 py-4 border-b" style={{ borderColor: 'var(--border)' }}>
          <Shield size={20} style={{ color: 'var(--accent)' }} aria-hidden />
          <span className="font-semibold text-sm tracking-wide" style={{ color: 'var(--fg)' }}>
            {t('nav.appName')}
          </span>
        </div>

        {/* Nav */}
        <nav className="flex-1 py-3 space-y-0.5 px-2" aria-label="Sidebar">
          {visibleNav.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              className={({ isActive }) =>
                `flex items-center gap-2.5 px-3 py-2 rounded-lg text-sm font-medium transition-colors duration-150 ` +
                (isActive
                  ? 'bg-[#21262d] text-[var(--accent)]'
                  : 'text-[var(--muted)] hover:bg-[#21262d] hover:text-[var(--fg)]')
              }
            >
              <Icon size={16} aria-hidden />
              {label}
            </NavLink>
          ))}
        </nav>

        {/* User / logout */}
        <div className="px-3 py-3 border-t" style={{ borderColor: 'var(--border)' }}>
          <div className="flex items-center gap-2 mb-2">
            <div
              className="w-6 h-6 rounded-full flex items-center justify-center text-xs font-bold uppercase flex-shrink-0"
              style={{ background: 'var(--accent)', color: '#0d1117' }}
              aria-hidden
            >
              {user?.[0] ?? '?'}
            </div>
            <div className="min-w-0 flex-1">
              <div className="text-xs font-medium truncate" style={{ color: 'var(--fg)' }}>
                {user}
              </div>
              <div className="text-[10px] uppercase tracking-widest" style={{ color: 'var(--muted)' }}>
                {role}
              </div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => void logout()}
            className="flex items-center gap-2 w-full px-2 py-1.5 rounded-md text-xs transition-colors duration-150 cursor-pointer hover:bg-[#21262d]"
            style={{ color: 'var(--muted)' }}
            aria-label={t('nav.logout')}
          >
            <LogOut size={13} aria-hidden />
            {t('nav.logout')}
          </button>

          {/* Language switcher */}
          <div
            className="flex items-center gap-1.5 mt-2 pt-2 border-t"
            style={{ borderColor: 'var(--border)' }}
            aria-label={t('nav.toggleLanguage')}
            role="group"
          >
            <Languages size={12} style={{ color: 'var(--muted)' }} aria-hidden />
            {LANGS.map(({ code, label }) => (
              <button
                key={code}
                type="button"
                onClick={() => void i18n.changeLanguage(code)}
                className="px-2 py-0.5 rounded text-[11px] font-medium transition-colors cursor-pointer"
                style={{
                  background: currentLang === code ? 'var(--accent)' : 'transparent',
                  color: currentLang === code ? '#0d1117' : 'var(--muted)',
                }}
                aria-pressed={currentLang === code}
                aria-label={`Switch to ${label}`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>
      </aside>

      {/* Main content */}
      <main className="flex-1 min-w-0 overflow-auto">
        <Outlet />
      </main>
    </div>
  );
}
