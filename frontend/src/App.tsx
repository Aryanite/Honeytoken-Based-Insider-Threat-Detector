import { useCallback, useEffect, useState } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { MotionConfig } from 'motion/react';
import { Toaster, toast } from 'sonner';
import {
  AnalyticsSummary,
  AuthUser,
  api,
  setUnauthorizedHandler,
} from './api/client';
import { ThemePreference } from './components/CommandPalette';
import { Layout } from './components/Layout';
import { AdminPage } from './pages/AdminPage';
import { AlertsPage } from './pages/AlertsPage';
import { HoneytokensPage } from './pages/HoneytokensPage';
import { IncidentsPage } from './pages/IncidentsPage';
import { LiveEventsPage } from './pages/LiveEventsPage';
import { LoginPage } from './pages/LoginPage';
import { OverviewPage } from './pages/OverviewPage';

const AUTH_STORAGE_KEY = 'hitd-auth';
const THEME_STORAGE_KEY = 'hitd-theme';

function loadStoredUser(): AuthUser | null {
  try {
    const raw = localStorage.getItem(AUTH_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as AuthUser;
    if (parsed && typeof parsed.token === 'string' && parsed.username && parsed.role) {
      return parsed;
    }
  } catch {
    // ignore storage errors
  }
  return null;
}

function loadStoredTheme(): ThemePreference {
  try {
    const t = localStorage.getItem(THEME_STORAGE_KEY);
    if (t === 'light' || t === 'dark' || t === 'system') return t;
  } catch {
    // ignore storage errors
  }
  return 'system';
}

export function App() {
  const [user, setUser] = useState<AuthUser | null>(loadStoredUser);
  const [theme, setTheme] = useState<ThemePreference>(loadStoredTheme);
  const [openAlertsCount, setOpenAlertsCount] = useState(0);
  const [hasSyntheticData, setHasSyntheticData] = useState(false);

  const handleSetTheme = useCallback((next: ThemePreference) => {
    setTheme(next);
    try {
      localStorage.setItem(THEME_STORAGE_KEY, next);
    } catch {
      // ignore
    }
    if (next === 'system') {
      document.documentElement.removeAttribute('data-theme');
    } else {
      document.documentElement.setAttribute('data-theme', next);
    }
  }, []);

  const handleLogin = useCallback((nextUser: AuthUser) => {
    setUser(nextUser);
    try {
      localStorage.setItem(AUTH_STORAGE_KEY, JSON.stringify(nextUser));
    } catch {
      // ignore
    }
  }, []);

  const handleSignOut = useCallback(() => {
    setUser(null);
    setOpenAlertsCount(0);
    setHasSyntheticData(false);
    try {
      localStorage.removeItem(AUTH_STORAGE_KEY);
    } catch {
      // ignore
    }
  }, []);

  // Validate stored token on mount & wire 401 auto-logout
  useEffect(() => {
    setUnauthorizedHandler(() => {
      handleSignOut();
      toast.error('Session expired — please sign in again.');
    });
    return () => setUnauthorizedHandler(null);
  }, [handleSignOut]);

  useEffect(() => {
    if (!user) return;
    let active = true;
    api
      .me(user.token)
      .then((me) => {
        if (!active) return;
        if (me.username && me.role) {
          setUser((prev) =>
            prev ? { ...prev, username: me.username, role: me.role, user_id: me.user_id } : prev,
          );
        }
      })
      .catch(() => {
        // 401 handler takes care of expired tokens
      });
    return () => {
      active = false;
    };
  }, [user?.token]);

  const refreshShellStats = useCallback(async () => {
    if (!user) return;
    try {
      const s = await api.summary(user.token);
      setOpenAlertsCount(s.open_alerts);
      setHasSyntheticData(s.has_synthetic_data);
    } catch {
      // ignore transient errors
    }
  }, [user]);

  useEffect(() => {
    if (!user) return;
    void refreshShellStats();
    const id = setInterval(() => void refreshShellStats(), 10000);

    const sseUrl = `/api/v1/events/stream?token=${encodeURIComponent(user.token)}`;
    const es = new EventSource(sseUrl);
    es.addEventListener('live_event', (msg) => {
      try {
        const parsed = JSON.parse((msg as MessageEvent).data) as {
          alert_id?: string | null;
          token_name?: string;
          identity?: string;
          suppressed?: boolean;
        };
        void refreshShellStats();
        if (parsed.alert_id && !parsed.suppressed) {
          toast.warning(
            `Live Alert: ${parsed.token_name || 'Honeytoken'} touched by ${parsed.identity || 'unknown'}`,
          );
        }
      } catch {
        // ignore parse errors
      }
    });

    return () => {
      clearInterval(id);
      es.close();
    };
  }, [user, refreshShellStats]);

  const handleSummaryChange = useCallback((s: AnalyticsSummary) => {
    setOpenAlertsCount(s.open_alerts);
    setHasSyntheticData(s.has_synthetic_data);
  }, []);

  return (
    <MotionConfig reducedMotion="user">
      <Toaster theme={theme} richColors position="bottom-right" />
      {!user ? (
        <LoginPage onLogin={handleLogin} />
      ) : (
        <BrowserRouter>
          <Layout
            user={user}
            onSignOut={handleSignOut}
            theme={theme}
            onSetTheme={handleSetTheme}
            openAlertsCount={openAlertsCount}
            hasSyntheticData={hasSyntheticData}
          >
            <Routes>
              <Route
                path="/"
                element={<OverviewPage user={user} onSummaryChange={handleSummaryChange} />}
              />
              <Route path="/honeytokens" element={<HoneytokensPage user={user} />} />
              <Route path="/events" element={<LiveEventsPage user={user} />} />
              <Route
                path="/alerts"
                element={<AlertsPage user={user} onAlertsChanged={refreshShellStats} />}
              />
              <Route path="/incidents" element={<IncidentsPage user={user} />} />
              <Route path="/admin" element={<AdminPage user={user} />} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </Layout>
        </BrowserRouter>
      )}
    </MotionConfig>
  );
}

export default App;
