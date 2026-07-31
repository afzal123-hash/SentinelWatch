import { lazy, Suspense, useCallback, useState } from 'react';
import { Header } from './components/Header';
import { Toast } from './components/ui/Toast';
import { ErrorState } from './components/ui/ErrorState';
import { TabSkeleton } from './components/ui/TabSkeleton';
import { useSentinelWatchData } from './hooks/useSentinelWatchData';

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

export default function App() {
  const {
    activeTab,
    setActiveTab,
    allEvents,
    events,
    ipProfiles,
    alertRules,
    triggeredAlerts,
    filters,
    setFilters,
    isLoading,
    loadError,
    loadData,
    isSimulating,
    toastMessage,
    dismissToast,
    selectedPayloadEvent,
    closePayloadInspector,
    showPayloadInspector,
    selectedAiEvent,
    aiAnalysisText,
    aiAnalysisSource,
    isAiLoading,
    closeAiDrawer,
    showUploadModal,
    closeUploadModal,
    openUploadModal,
    replayEvent,
    blockedCount,
    newAlertsCount,
    handleSimulateAttack,
    handleResetSamples,
    handleIngestFile,
    handleUpdateIpStatus,
    handleAskAi,
    handleReplayAttack,
    handleFilterByIp,
    handleExportSocReport,
    handleExportPdf,
    handleExportCsv,
    handleCreateRule,
    handleToggleRule,
    handleUpdateAlertStatus,
  } = useSentinelWatchData();

  const [showJwtModal, setShowJwtModal] = useState(false);
  const [currentRole, setCurrentRole] = useState<'ROLE_ADMIN' | 'ROLE_ANALYST' | 'ROLE_AUDITOR'>('ROLE_ADMIN');

  const openJwtModal = useCallback(() => setShowJwtModal(true), []);
  const closeJwtModal = useCallback(() => setShowJwtModal(false), []);
  const handleReplaySimulateDone = useCallback(() => {
    loadData(filters);
  }, [loadData, filters]);

  return (
    <div className="min-h-screen bg-bg text-gray-300 font-sans flex flex-col">
      {/* Toast Notification */}
      {toastMessage && <Toast toast={toastMessage} onDismiss={dismissToast} />}

      {/* Main Top Header Navigation */}
      <Header
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        onOpenUpload={openUploadModal}
        onSimulateLiveAttack={handleSimulateAttack}
        onExportReport={handleExportSocReport}
        onExportPdf={handleExportPdf}
        onExportCsv={handleExportCsv}
        onResetSamples={handleResetSamples}
        onOpenJwtModal={openJwtModal}
        currentRole={currentRole}
        isSimulating={isSimulating}
        totalEventsCount={allEvents.length}
        activeAlertsCount={newAlertsCount}
        blockedCount={blockedCount}
      />

      {/* Main Content Dashboard Container */}
      <main className="flex-1 w-full px-4 sm:px-6 lg:px-8 py-6 space-y-6">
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
      </main>

      {/* Modals & Slide-over Drawers (loaded on demand) */}
      {showJwtModal && (
        <Suspense fallback={null}>
          <JwtAuthModal currentRole={currentRole} onRoleChange={setCurrentRole} onClose={closeJwtModal} />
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
    </div>
  );
}
