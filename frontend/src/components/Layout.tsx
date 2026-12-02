import { ReactNode, useEffect, useState } from 'react';
import { NavLink, useLocation, useNavigate } from 'react-router-dom';
import {
  Activity,
  Bell,
  FileWarning,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Monitor,
  Moon,
  Search,
  Settings,
  Shield,
  Sun,
  X,
} from 'lucide-react';
import clsx from 'clsx';
import { AnimatePresence, motion } from 'motion/react';
import { AuthUser, HealthResponse, api } from '../api/client';
import { CommandPalette, ThemePreference } from './CommandPalette';
import { APPLE_SHEET_SPRING } from './ui/MotionPrimitives';

interface NavSection {
  title: string;
  items: Array<{
    to: string;
    label: string;
    icon: typeof LayoutDashboard;
    badge?: number;
  }>;
}

export function Layout({
  user,
  onSignOut,
  theme,
  onSetTheme,
  openAlertsCount,
  hasSyntheticData,
  children,
}: {
  user: AuthUser;
  onSignOut: () => void;
  theme: ThemePreference;
  onSetTheme: (t: ThemePreference) => void;
  openAlertsCount: number;
  hasSyntheticData: boolean;
  children: ReactNode;
}) {
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthErr, setHealthErr] = useState(false);
  const location = useLocation();
  const navigate = useNavigate();

  useEffect(() => {
    setMobileNavOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    let active = true;
    const check = async () => {
      try {
        const res = await api.health();
        if (active) {
          setHealth(res);
          setHealthErr(false);
        }
      } catch {
        if (active) setHealthErr(true);
      }
    };
    void check();
    const id = setInterval(() => void check(), 15000);
    return () => {
      active = false;
      clearInterval(id);
    };
  }, []);

  const sections: NavSection[] = [
    {
      title: 'Monitor',
      items: [
        { to: '/', label: 'Overview', icon: LayoutDashboard },
        { to: '/events', label: 'Live Telemetry', icon: Activity },
        { to: '/alerts', label: 'Alerts', icon: Bell, badge: openAlertsCount || undefined },
      ],
    },
    {
      title: 'Deception & Triage',
      items: [
        { to: '/honeytokens', label: 'Honeytokens', icon: KeyRound },
        { to: '/incidents', label: 'Incidents', icon: FileWarning },
      ],
    },
    ...(user.role === 'admin'
      ? [
          {
            title: 'System',
            items: [{ to: '/admin', label: 'Admin & Audit', icon: Settings }],
          },
        ]
      : []),
  ];

  const pageTitle =
    sections
      .flatMap((s) => s.items)
      .find((i) => (i.to === '/' ? location.pathname === '/' : location.pathname.startsWith(i.to)))
      ?.label || 'HITD';

  const sidebarContent = (
    <div className="flex h-full flex-col justify-between p-4">
      <div className="space-y-6">
        {/* Brand */}
        <div className="flex items-center justify-between px-2 pt-1">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-[10px] bg-[var(--accent)] text-white shadow-sm">
              <Shield className="h-4 w-4" />
            </div>
            <div>
              <div className="type-heading text-sm font-bold text-[var(--text-primary)]">HITD</div>
              <div className="text-[11px] text-[var(--text-secondary)]">Defensive Console</div>
            </div>
          </div>

          <span
            title={
              healthErr
                ? 'Backend unreachable'
                : health
                  ? `API ${health.status} · v${health.version}`
                  : 'Checking API…'
            }
            className={clsx(
              'inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[10px] font-medium',
              healthErr
                ? 'border-red-500/30 bg-red-500/10 text-[var(--red)]'
                : 'border-emerald-500/25 bg-emerald-500/10 text-emerald-600 dark:text-[var(--green)]',
            )}
          >
            <span
              className={clsx(
                'h-1.5 w-1.5 rounded-full',
                healthErr ? 'bg-[var(--red)]' : 'bg-emerald-500 dark:bg-[var(--green)]',
              )}
            />
            {healthErr ? 'Offline' : 'Live'}
          </span>
        </div>

        {/* Command Menu Trigger */}
        <button
          type="button"
          onClick={() => setCmdOpen(true)}
          className="apple-btn apple-inset flex w-full items-center justify-between px-3 py-2 text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
        >
          <span className="flex items-center gap-2">
            <Search className="h-3.5 w-3.5" />
            Quick Search…
          </span>
          <kbd className="rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 font-mono text-[10px] border border-[var(--border-subtle)]">
            ⌘K
          </kbd>
        </button>

        {/* Grouped Navigation */}
        <nav aria-label="Primary" className="space-y-5">
          {sections.map((section) => (
            <div key={section.title}>
              <div className="mb-1.5 px-2.5 text-[11px] font-semibold uppercase tracking-wider text-[var(--text-tertiary)]">
                {section.title}
              </div>
              <div className="space-y-0.5">
                {section.items.map((item) => {
                  const Icon = item.icon;
                  return (
                    <NavLink
                      key={item.to}
                      to={item.to}
                      end={item.to === '/'}
                      className={({ isActive }) =>
                        clsx(
                          'apple-btn flex items-center justify-between rounded-[10px] px-2.5 py-2 text-[13px] font-medium',
                          isActive
                            ? 'bg-[var(--accent)] text-white shadow-sm'
                            : 'text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]',
                        )
                      }
                    >
                      {({ isActive }) => (
                        <>
                          <span className="flex items-center gap-2.5">
                            <Icon className="h-4 w-4 shrink-0" />
                            <span>{item.label}</span>
                          </span>
                          {item.badge !== undefined && item.badge > 0 && (
                            <span
                              className={clsx(
                                'tabular-nums rounded-full px-1.5 py-0.5 text-[10px] font-bold leading-none',
                                isActive
                                  ? 'bg-white/25 text-white'
                                  : 'bg-red-500/15 text-[var(--red)]',
                              )}
                            >
                              {item.badge}
                            </span>
                          )}
                        </>
                      )}
                    </NavLink>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>
      </div>

      {/* Bottom Appearance & Account */}
      <div className="space-y-3 border-t border-[var(--border-subtle)] pt-4">
        {/* Theme Switcher */}
        <div className="apple-inset flex items-center justify-between p-1" role="group" aria-label="Appearance">
          {(
            [
              { id: 'system', label: 'Auto', icon: Monitor },
              { id: 'light', label: 'Light', icon: Sun },
              { id: 'dark', label: 'Dark', icon: Moon },
            ] as const
          ).map((opt) => {
            const Icon = opt.icon;
            const active = theme === opt.id;
            return (
              <button
                key={opt.id}
                type="button"
                onClick={() => onSetTheme(opt.id)}
                className={clsx(
                  'apple-btn flex flex-1 items-center justify-center gap-1 rounded-[8px] py-1.5 text-[11px] font-medium',
                  active
                    ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-sm border border-[var(--border-subtle)]'
                    : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]',
                )}
              >
                <Icon className="h-3 w-3" />
                {opt.label}
              </button>
            );
          })}
        </div>

        {/* User Card */}
        <div className="flex items-center justify-between gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3 py-2.5">
          <div className="min-w-0">
            <div className="truncate text-xs font-semibold text-[var(--text-primary)]">
              {user.username}
            </div>
            <div className="font-mono text-[10px] uppercase tracking-wide text-[var(--text-secondary)]">
              {user.role}
            </div>
          </div>
          <button
            type="button"
            onClick={onSignOut}
            title="Sign out"
            aria-label="Sign out"
            className="apple-btn rounded-lg p-1.5 text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--red)]"
          >
            <LogOut className="h-4 w-4" />
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-[var(--bg-page)]">
      <a href="#main-content" className="visually-hidden">
        Skip to main content
      </a>

      {/* Desktop Translucent Sidebar */}
      <aside className="apple-glass-sidebar hidden w-64 shrink-0 lg:sticky lg:top-0 lg:block lg:h-screen">
        {sidebarContent}
      </aside>

      {/* Mobile Drawer */}
      <AnimatePresence>
        {mobileNavOpen && (
          <div className="fixed inset-0 z-50 flex lg:hidden">
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.18 }}
              onClick={() => setMobileNavOpen(false)}
              className="fixed inset-0 bg-[var(--bg-scrim)]"
            />
            <motion.aside
              initial={{ x: '-100%' }}
              animate={{ x: 0 }}
              exit={{ x: '-100%' }}
              transition={APPLE_SHEET_SPRING}
              className="apple-glass-sidebar relative z-10 h-full w-68 max-w-[82vw]"
            >
              <button
                type="button"
                onClick={() => setMobileNavOpen(false)}
                aria-label="Close navigation"
                className="apple-btn absolute right-3 top-3 rounded-full p-1.5 text-[var(--text-secondary)]"
              >
                <X className="h-4 w-4" />
              </button>
              {sidebarContent}
            </motion.aside>
          </div>
        )}
      </AnimatePresence>

      {/* Main Content Shell */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Translucent Floating Top Header */}
        <header className="apple-glass sticky top-0 z-30 flex items-center justify-between gap-4 border-x-0 border-t-0 px-4 py-3 sm:px-8">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation"
              className="apple-btn rounded-lg p-1.5 text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] lg:hidden"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div>
              <h1 className="type-heading text-base font-semibold text-[var(--text-primary)] sm:text-lg">
                {pageTitle}
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            {hasSyntheticData && (
              <span className="hidden items-center gap-1.5 rounded-full border border-amber-500/30 bg-amber-500/12 px-2.5 py-1 text-[11px] font-medium text-amber-600 dark:text-[var(--amber)] sm:inline-flex">
                <span className="h-1.5 w-1.5 rounded-full bg-amber-500" />
                Synthetic Telemetry Active
              </span>
            )}
            <span className="hidden text-[11px] text-[var(--text-tertiary)] md:inline">
              Evidence, not proof
            </span>
          </div>
        </header>

        <main id="main-content" tabIndex={-1} className="mx-auto w-full max-w-[1400px] flex-1 p-4 sm:p-8">
          {children}
        </main>
      </div>

      <CommandPalette
        open={cmdOpen}
        onOpenChange={setCmdOpen}
        role={user.role}
        onSetTheme={onSetTheme}
        onOpenNewToken={() => navigate('/honeytokens?new=1')}
        onOpenSimulator={() => navigate('/events?sim=1')}
      />
    </div>
  );
}
