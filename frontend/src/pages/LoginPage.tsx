import { FormEvent, useState } from 'react';
import { Eye, EyeOff, Lock, Shield, User } from 'lucide-react';
import { AuthUser, api } from '../api/client';

export function LoginPage({ onLogin }: { onLogin: (user: AuthUser) => void }) {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [showPwd, setShowPwd] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!username.trim() || !password) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.login(username.trim(), password);
      onLogin({
        username: res.username,
        role: res.role,
        token: res.access_token,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign in failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <main
      id="main-content"
      className="relative flex min-h-screen items-center justify-center overflow-hidden bg-[var(--bg-page)] px-4 py-12"
    >
      {/* Subtle Apple-like ambient radial tint */}
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-0 opacity-60"
        style={{
          background:
            'radial-gradient(60% 50% at 50% 15%, var(--accent-soft), transparent 70%)',
        }}
      />

      <div className="relative z-10 w-full max-w-[400px]">
        <div className="mb-8 text-center">
          <div className="mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-[var(--accent)] text-white shadow-[var(--shadow-floating)]">
            <Shield className="h-7 w-7" />
          </div>
          <h1 className="type-display text-2xl font-bold text-[var(--text-primary)]">
            Sign in to HITD
          </h1>
          <p className="mt-1.5 text-sm text-[var(--text-secondary)]">
            Honeytoken Insider Threat Detector · Defensive Console
          </p>
        </div>

        <form
          onSubmit={handleSubmit}
          method="POST"
          aria-labelledby="login-heading"
          className="apple-card space-y-5 p-6 sm:p-7"
        >
          <span id="login-heading" className="visually-hidden">
            Sign in form
          </span>

          {error && (
            <div
              role="alert"
              className="rounded-xl border border-red-500/30 bg-red-500/10 px-3.5 py-2.5 text-xs font-medium text-[var(--red)]"
            >
              {error}
            </div>
          )}

          <div className="space-y-1.5">
            <label htmlFor="login-username" className="block text-xs font-medium text-[var(--text-secondary)]">
              Username
            </label>
            <div className="relative">
              <User className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--text-tertiary)]" />
              <input
                id="login-username"
                name="username"
                type="text"
                required
                autoComplete="username"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="apple-input w-full py-2.5 pl-9 pr-3 text-sm"
                placeholder="admin"
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <label htmlFor="login-password" className="block text-xs font-medium text-[var(--text-secondary)]">
                Password
              </label>
              <button
                type="button"
                aria-pressed={showPwd}
                onClick={() => setShowPwd((v) => !v)}
                className="apple-btn inline-flex items-center gap-1 text-[11px] font-medium text-[var(--accent)]"
              >
                {showPwd ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
                {showPwd ? 'Hide' : 'Show'}
              </button>
            </div>
            <div className="relative">
              <Lock className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--text-tertiary)]" />
              <input
                id="login-password"
                name="password"
                type={showPwd ? 'text' : 'password'}
                required
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="apple-input w-full py-2.5 pl-9 pr-3 text-sm"
                placeholder="Enter password"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={busy}
            className="apple-btn w-full rounded-xl bg-[var(--accent)] py-2.5 text-sm font-semibold text-white shadow-sm hover:bg-[var(--accent-hover)]"
          >
            {busy ? 'Signing in…' : 'Sign In'}
          </button>

          <p className="text-center text-[11px] text-[var(--text-tertiary)]">
            Local defensive lab environment · Argon2id + JWT RBAC
          </p>
        </form>
      </div>
    </main>
  );
}
