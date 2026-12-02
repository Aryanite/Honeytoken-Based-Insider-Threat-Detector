import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Command } from 'cmdk';
import {
  Activity,
  Bell,
  FileWarning,
  KeyRound,
  LayoutDashboard,
  Moon,
  Search,
  Settings,
  ShieldCheck,
  Sun,
  Monitor,
} from 'lucide-react';
import { UserRole } from '../api/client';

export type ThemePreference = 'system' | 'light' | 'dark';

export function CommandPalette({
  open,
  onOpenChange,
  role,
  onSetTheme,
  onOpenNewToken,
  onOpenSimulator,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  role: UserRole;
  onSetTheme: (theme: ThemePreference) => void;
  onOpenNewToken: () => void;
  onOpenSimulator: () => void;
}) {
  const navigate = useNavigate();
  const [search, setSearch] = useState('');

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        onOpenChange(!open);
      } else if (e.key === 'Escape' && open) {
        onOpenChange(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onOpenChange]);

  useEffect(() => {
    if (!open) setSearch('');
  }, [open]);

  if (!open) return null;

  const run = (fn: () => void) => {
    onOpenChange(false);
    fn();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center pt-[14vh] px-4"
      role="dialog"
      aria-modal="true"
      aria-label="Command menu"
    >
      <div className="fixed inset-0 bg-[var(--bg-scrim)]" onClick={() => onOpenChange(false)} />
      {/* Zero open/close animation per emil-design-eng for high-frequency keyboard-initiated UI */}
      <div className="apple-card relative z-10 w-full max-w-lg overflow-hidden shadow-[var(--shadow-floating)]">
        <Command label="HITD Command Menu">
          <div className="flex items-center border-b border-[var(--border-subtle)] px-3">
            <Search className="h-4 w-4 shrink-0 text-[var(--text-tertiary)]" />
            <Command.Input
              autoFocus
              value={search}
              onValueChange={setSearch}
              placeholder="Jump to view, action, or theme…"
            />
            <kbd className="rounded bg-[var(--bg-inset)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text-tertiary)] border border-[var(--border-subtle)]">
              ESC
            </kbd>
          </div>

          <Command.List className="max-h-80 overflow-y-auto p-2">
            <Command.Empty className="py-8 text-center text-sm text-[var(--text-secondary)]">
              No matching command.
            </Command.Empty>

            <Command.Group heading="Navigation">
              <Command.Item onSelect={() => run(() => navigate('/'))}>
                <span className="flex items-center gap-2.5">
                  <LayoutDashboard className="h-4 w-4" /> Security Overview
                </span>
                <span className="text-xs text-[var(--text-tertiary)]">Dashboard</span>
              </Command.Item>
              <Command.Item onSelect={() => run(() => navigate('/honeytokens'))}>
                <span className="flex items-center gap-2.5">
                  <KeyRound className="h-4 w-4" /> Honeytokens
                </span>
                <span className="text-xs text-[var(--text-tertiary)]">Decoys</span>
              </Command.Item>
              <Command.Item onSelect={() => run(() => navigate('/events'))}>
                <span className="flex items-center gap-2.5">
                  <Activity className="h-4 w-4" /> Live Telemetry
                </span>
                <span className="text-xs text-[var(--text-tertiary)]">SSE Stream</span>
              </Command.Item>
              <Command.Item onSelect={() => run(() => navigate('/alerts'))}>
                <span className="flex items-center gap-2.5">
                  <Bell className="h-4 w-4" /> Alerts Triage
                </span>
                <span className="text-xs text-[var(--text-tertiary)]">Triage</span>
              </Command.Item>
              <Command.Item onSelect={() => run(() => navigate('/incidents'))}>
                <span className="flex items-center gap-2.5">
                  <FileWarning className="h-4 w-4" /> Incidents
                </span>
                <span className="text-xs text-[var(--text-tertiary)]">Investigate</span>
              </Command.Item>
              {role === 'admin' && (
                <Command.Item onSelect={() => run(() => navigate('/admin'))}>
                  <span className="flex items-center gap-2.5">
                    <Settings className="h-4 w-4" /> Administration & Audit
                  </span>
                  <span className="text-xs text-[var(--text-tertiary)]">Admin</span>
                </Command.Item>
              )}
            </Command.Group>

            {(role === 'analyst' || role === 'admin') && (
              <Command.Group heading="Quick Actions">
                <Command.Item onSelect={() => run(onOpenNewToken)}>
                  <span className="flex items-center gap-2.5">
                    <ShieldCheck className="h-4 w-4 text-[var(--accent)]" /> Create Synthetic Honeytoken
                  </span>
                  <span className="text-xs text-[var(--text-tertiary)]">New</span>
                </Command.Item>
                <Command.Item onSelect={() => run(onOpenSimulator)}>
                  <span className="flex items-center gap-2.5">
                    <Activity className="h-4 w-4 text-[var(--amber)]" /> Simulate Honeytoken Event
                  </span>
                  <span className="text-xs text-[var(--text-tertiary)]">Test</span>
                </Command.Item>
              </Command.Group>
            )}

            <Command.Group heading="Appearance">
              <Command.Item onSelect={() => run(() => onSetTheme('light'))}>
                <span className="flex items-center gap-2.5">
                  <Sun className="h-4 w-4" /> Light Appearance
                </span>
              </Command.Item>
              <Command.Item onSelect={() => run(() => onSetTheme('dark'))}>
                <span className="flex items-center gap-2.5">
                  <Moon className="h-4 w-4" /> Dark Appearance
                </span>
              </Command.Item>
              <Command.Item onSelect={() => run(() => onSetTheme('system'))}>
                <span className="flex items-center gap-2.5">
                  <Monitor className="h-4 w-4" /> Match System Appearance
                </span>
              </Command.Item>
            </Command.Group>
          </Command.List>
        </Command>
      </div>
    </div>
  );
}
