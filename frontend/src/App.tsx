import { FormEvent, useState } from 'react';
import { BrowserRouter, NavLink, Route, Routes } from 'react-router-dom';
import { AuthUser, api } from './api/client';
import { AdminPage } from './pages/AdminPage';
import { HoneytokensPage } from './pages/HoneytokensPage';
import { IncidentsPage } from './pages/IncidentsPage';
import { LiveEventsPage } from './pages/LiveEventsPage';
import { OverviewPage } from './pages/OverviewPage';

function LoginView({ onLogin }: { onLogin: (u: AuthUser) => void }) {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [showPwd, setShowPwd] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await api.login(username.trim(), password);
      onLogin({ username: res.username, role: res.role, token: res.access_token });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Login failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <main id="main-content" className="mx-auto flex min-h-screen max-w-md items-center px-4">
      <form
        onSubmit={handleSubmit}
        method="POST"
        aria-labelledby="login-heading"
        className="surface-card w-full space-y-5 p-6"
      >
        <div>
          <h1 id="login-heading" className="text-2xl font-bold">
            HITD Sign In
          </h1>
          <p className="mt-1 text-sm opacity-75">
            Honeytoken Insider Threat Detector (Defensive Local Console)
          </p>
        </div>

        {error && (
          <div role="alert" className="rounded border border-red-500 bg-red-500/10 p-3 text-sm">
            {error}
          </div>
        )}

        <div className="flex flex-col gap-1">
          <label htmlFor="login-username" className="text-sm font-medium">
            Username *
          </label>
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
            className="rounded border px-3 py-2 min-h-[48px] bg-transparent"
          />
        </div>

        <div className="flex flex-col gap-1">
          <div className="flex items-center justify-between">
            <label htmlFor="login-password" className="text-sm font-medium">
              Password *
            </label>
            <button
              type="button"
              aria-pressed={showPwd}
              onClick={() => setShowPwd((v) => !v)}
              className="text-xs underline"
            >
              {showPwd ? 'Hide password' : 'Show password'}
            </button>
          </div>
          <input
            id="login-password"
            name="password"
            type={showPwd ? 'text' : 'password'}
            required
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="rounded border px-3 py-2 min-h-[48px] bg-transparent"
          />
        </div>

        <button
          type="submit"
          disabled={busy}
          className="w-full rounded bg-sky-600 py-2.5 text-sm font-semibold text-white min-h-[48px]"
        >
          {busy ? 'Signing in...' : 'Sign In'}
        </button>
      </form>
    </main>
  );
}

export function App() {
  const [user, setUser] = useState<AuthUser | null>(null);

  if (!user) {
    return <LoginView onLogin={setUser} />;
  }

  const navLinks = [
    { to: '/', label: 'Overview' },
    { to: '/honeytokens', label: 'Honeytokens' },
    { to: '/events', label: 'Live Events' },
    { to: '/incidents', label: 'Incidents' },
    ...(user.role === 'admin' ? [{ to: '/admin', label: 'Admin' }] : []),
  ];

  return (
    <BrowserRouter>
      <div className="min-h-screen">
        <a href="#main-content" className="skip-link visually-hidden">
          Skip to main content
        </a>

        <header className="surface-card rounded-none border-x-0 border-t-0 px-6 py-3">
          <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-6">
              <span className="text-lg font-bold tracking-tight">HITD</span>
              <nav aria-label="Primary" className="flex flex-wrap gap-2">
                {navLinks.map((item) => (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.to === '/'}
                    className={({ isActive }) =>
                      `rounded px-3 py-2 text-sm font-medium min-h-[40px] flex items-center ${
                        isActive ? 'bg-sky-600 text-white' : 'hover:bg-sky-500/10'
                      }`
                    }
                  >
                    {item.label}
                  </NavLink>
                ))}
              </nav>
            </div>

            <div className="flex items-center gap-3 text-sm">
              <span>
                {user.username} (<span className="font-mono">{user.role}</span>)
              </span>
              <button
                type="button"
                onClick={() => setUser(null)}
                className="rounded border px-3 py-1.5 text-xs min-h-[36px]"
              >
                Sign Out
              </button>
            </div>
          </div>
        </header>

        <main id="main-content" tabIndex={-1} className="mx-auto max-w-7xl p-6">
          <Routes>
            <Route path="/" element={<OverviewPage user={user} />} />
            <Route path="/honeytokens" element={<HoneytokensPage user={user} />} />
            <Route path="/events" element={<LiveEventsPage user={user} />} />
            <Route path="/incidents" element={<IncidentsPage user={user} />} />
            <Route path="/admin" element={<AdminPage user={user} />} />
          </Routes>
        </main>
      </div>
    </BrowserRouter>
  );
}

export default App;
