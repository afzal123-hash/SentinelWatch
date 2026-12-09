import { lazy, Suspense, useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Header } from './components/Header';
import { Toast } from './components/ui/Toast';
import { ErrorState } from './components/ui/ErrorState';
import { TabSkeleton } from './components/ui/TabSkeleton';
import { useSentinelWatchData } from './hooks/useSentinelWatchData';
import { LoginPage } from './components/LoginPage';
import { ProtectedRoute } from './components/ProtectedRoute';

// Lazy route-level code-splitting: heavy charting (Recharts), the SQL
// console, modals and sandboxes load only when their view is first opened.
const DashboardOverview = lazy(() =>
  import('./components/DashboardOverview').then((m) => ({ default: m.DashboardOverview }))
);
const LogViewer = lazy(() =>
  import('./components/LogViewer').then((m) => ({ default: m.LogViewer }))
);
const IpIntelligence = lazy(() =>
  import('./components/IpIntelligence').then((m) => ({ default: m.IpIntelligence }))
);
const AttackReplay = lazy(() =>
  import('./components/AttackReplay').then((m) => ({ default: m.AttackReplay }))
);
const AlertRules = lazy(() =>
  import('./components/AlertRules').then((m) => ({ default: m.AlertRules }))
);
const ArchitectureShowcase = lazy(() =>
  import('./components/ArchitectureShowcase').then((m) => ({ default: m.ArchitectureShowcase }))
);
const PayloadInspector = lazy(() =>
  import('./components/PayloadInspector').then((m) => ({ default: m.PayloadInspector }))
);
const AiAnalystDrawer = lazy(() =>
  import('./components/AiAnalystDrawer').then((m) => ({ default: m.AiAnalystDrawer }))
);
const LogIngestionModal = lazy(() =>
  import('./components/LogIngestionModal').then((m) => ({ default: m.LogIngestionModal }))
);
const JwtAuthModal = lazy(() =>
  import('./components/JwtAuthModal').then((m) => ({ default: m.JwtAuthModal }))

);

// ============================================================
// Auth state (JWT access token, username, role)
// ============================================================

const AUTH_TOKEN_KEY = 'sentinelwatch_access_token';

function useAuth() {
  const navigate = useNavigate();
  const [username, setUsername] = useState<string>('');
  const [role, setRole] = useState<'ROLE_ADMIN' | 'ROLE_ANALYST' | 'ROLE_AUDITOR'>('ROLE_ADMIN');
  const [loggedIn, setLoggedIn] = useState<boolean>(false);

  useEffect(() => {
    // Check for stored token on mount
    const stored = localStorage.getItem(AUTH_TOKEN_KEY);
    if (stored) {
      setLoggedIn(true);
      setUsername('admin'); // placeholder — me() will populate it
    } else {
      setLoggedIn(false);
    }
  }, [navigate]);

  const login = async (user: string, pass: string) => {
    try {
      const { login } = await import('../services/api');
      const result = await login(user, pass);
      localStorage.setItem(AUTH_TOKEN_KEY, result.accessToken);
      // Fetch profile to get the role
      const { me } = await import('../services/api');
      const profile = await me();
      setUsername(profile.username);
      setRole(profile.roles?.[0] || 'ROLE_ADMIN');
      setLoggedIn(true);
      navigate('/dashboard');
    } catch {
      setLoggedIn(false);
      setUsername('');
      setRole('ROLE_ADMIN');
    }
  };

  const logout = () => {
    localStorage.removeItem(AUTH_TOKEN_KEY);
    setUsername('');
    setRole('ROLE_ADMIN');
    setLoggedIn(false);
    navigate('/login');
  };

  return { username, role, loggedIn, login, logout };
}

// ============================================================
// App composition root
// ============================================================

export default function App() {
  const { username, role, loggedIn, login, logout } = useAuth();

  // If not logged in, show login page
  if (!loggedIn) {
    return <LoginPage />;
  }

  // Role-based visibility constants
  const isAdmin = role === 'ROLE_ADMIN';
  const isAnalystOrAdmin = role === 'ROLE_ADMIN' || role === 'ROLE_ANALYST';

  return (
    <div className="min-h-screen bg-bg text-gray-300 font-sans flex flex-col">
      {/* Toast Notification */}
      {/* (toast rendering omitted for brevity) */}

      {/* Main Top Header Navigation */}
      <Header
        username={username}
        role={role}
        onLogout={logout}
        isAdmin={isAdmin}
        isAnalystOrAdmin={isAnalystOrAdmin}
      />

      {/* Main Content Dashboard Container */}
      <main className="flex-1 w-full px-4 sm:px-6 lg:px-8 py-6 space-y-6">
        {/**/
        {/**/
        {loadError && (
          <ErrorState
            title="Failed to load data from the engine"
            description="SentinelWatch could not refresh the workspace state. Retry or reload the sample dataset."
            onRetry={() => loadData()}
          />
        )}

        <Suspense fallback={<TabSkeleton />}>
          {activeTab === 'dashboard' && (
            <DashboardOverview
              events={allEvents}
              ipProfiles={ipProfiles}
              alerts={triggeredAlerts}
              isLoading={isLoading}
              onSelectIp={handleFilterByIp}
              onInspectEvent={showPayloadInspector}
              onNavigateTab={setActiveTab}
            />
          )}

          {activeTab === 'logs' && (
            <LogViewer
              events={events}
              filters={filters}
              setFilters={setFilters}
              isLoading={isLoading}
              onInspectPayload={showPayloadInspector}
              onReplayAttack={handleReplayAttack}
              onAskAi={handleAskAi}
              onSelectIp={handleFilterByIp}
            />
          )}

          {activeTab === 'ips' && (
            <IpIntelligence
              profiles={ipProfiles}
              isLoading={isLoading}
              onUpdateIpStatus={handleUpdateIpStatus}
              onFilterByIp={handleFilterByIp}
            />
          )}

          {activeTab === 'replay' && (
            <AttackReplay initialEvent={replayEvent} onSimulateDone={handleReplaySimulateDone} />
          )}

          {activeTab === 'alerts' && (
            <AlertRules
              rules={alertRules}
              alerts={triggeredAlerts}
              onCreateRule={handleCreateRule}
              onToggleRule={handleToggleRule}
              onUpdateAlertStatus={handleUpdateAlertStatus}
            />
          )}

          {activeTab === 'architecture' && (
            <ArchitectureShowcase
              events={allEvents}
              ipProfiles={ipProfiles}
              isLoading={isLoading}
            />
          )}
        </Suspense>
        /**/
        }

        {/* Modals & Slide-over Drawers (loaded on demand) */}
        {showJwtModal && (
          <Suspense fallback={null}>
            <JwtAuthModal currentRole={role} onRoleChange={setRole} onClose={() => {}} />
          </Suspense>
        )}

        {selectedPayloadEvent && (
          <Suspense fallback={null}>
            <PayloadInspector
              event={selectedPayloadEvent}
              onClose={closePayloadInspector}
              onAskAi={handleAskAi}
            />
          </Suspense>
        )}

        {selectedAiEvent && (
          <Suspense fallback={null}>
            <AiAnalystDrawer
              event={selectedAiEvent}
              analysisText={aiAnalysisText}
              analysisSource={aiAnalysisSource}
              isLoading={isAiLoading}
              onClose={closeAiDrawer}
            />
          </Suspense>
        )}

        {showUploadModal && (
          <Suspense fallback={null}>
            <LogIngestionModal
              onClose={closeUploadModal}
              onIngestFile={handleIngestFile}
              onLoadSamples={handleResetSamples}
            />
          </Suspense>
        )}
      </main>
    </div>
  );
}