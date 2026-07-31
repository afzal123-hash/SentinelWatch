import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertRule,
  FilterState,
  IpProfile,
  LogEvent,
  TriggeredAlert,
} from '../types';
import { api } from '../services/api';
import { useDebouncedValue } from './useDebouncedValue';
import type { ToastType } from '../components/ui/Toast';

const DEFAULT_FILTERS: FilterState = {
  searchQuery: '',
  category: 'ALL',
  severity: 'ALL',
  action: 'ALL',
  ipFilter: '',
  dateRange: 'ALL',
};

export type Tab = 'dashboard' | 'logs' | 'ips' | 'replay' | 'alerts' | 'architecture';

/**
 * Owns all SentinelWatch data fetching, filtering, toasts and cross-view
 * actions. Centralizing this in a hook keeps App.tsx a pure composition root
 * and makes every handler referentially stable for memoized consumers.
 */
export function useSentinelWatchData() {
  const [activeTab, setActiveTab] = useState<Tab>('dashboard');

  const [allEvents, setAllEvents] = useState<LogEvent[]>([]);
  const [events, setEvents] = useState<LogEvent[]>([]);
  const [ipProfiles, setIpProfiles] = useState<IpProfile[]>([]);
  const [alertRules, setAlertRules] = useState<AlertRule[]>([]);
  const [triggeredAlerts, setTriggeredAlerts] = useState<TriggeredAlert[]>([]);

  const [filters, setFilters] = useState<FilterState>(DEFAULT_FILTERS);
  const debouncedFilters = useDebouncedValue(filters, 300);

  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState(false);

  const [selectedPayloadEvent, setSelectedPayloadEvent] = useState<LogEvent | null>(null);
  const [selectedAiEvent, setSelectedAiEvent] = useState<LogEvent | null>(null);
  const [aiAnalysisText, setAiAnalysisText] = useState<string | null>(null);
  const [aiAnalysisSource, setAiAnalysisSource] = useState<'gemini' | 'fallback' | null>(null);
  const [isAiLoading, setIsAiLoading] = useState(false);
  const [showUploadModal, setShowUploadModal] = useState(false);
  const [replayEvent, setReplayEvent] = useState<LogEvent | null>(null);

  const [isSimulating, setIsSimulating] = useState(false);
  const [toastMessage, setToastMessage] = useState<{ type: ToastType; text: string } | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  const loadData = useCallback(
    async (filtersOverride?: FilterState) => {
      const activeFilters = filtersOverride ?? debouncedFilters;
      try {
        const [allLogs, logs, ips, rules, alerts] = await Promise.all([
          api.getLogs(),
          api.getLogs(activeFilters),
          api.getIpProfiles(),
          api.getAlertRules(),
          api.getTriggeredAlerts(),
        ]);

        setAllEvents(allLogs);
        setEvents(logs);
        setIpProfiles(ips);
        setAlertRules(rules);
        setTriggeredAlerts(alerts);
        setLoadError(false);
      } catch (err) {
        console.error(err);
        setLoadError(true);
      } finally {
        setIsLoading(false);
      }
    },
    [debouncedFilters]
  );

  useEffect(() => {
    loadData();
  }, [loadData]);

  // Clear toast timers on unmount
  useEffect(
    () => () => {
      if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
    },
    []
  );

  const dismissToast = useCallback(() => setToastMessage(null), []);

  const showToast = useCallback((text: string, type: ToastType = 'info') => {
    if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
    setToastMessage({ text, type });
    toastTimerRef.current = window.setTimeout(() => setToastMessage(null), 4000);
  }, []);

  const handleSimulateAttack = useCallback(async () => {
    setIsSimulating(true);
    try {
      const newEvent = await api.generateLiveSimulatedEvent();
      await loadData(filters);
      showToast(
        `LIVE ATTACK SIMULATED: ${newEvent.attackCategory} payload detected from ${newEvent.clientIp} (${newEvent.country})`,
        'alert'
      );
    } catch (err) {
      console.error(err);
    } finally {
      setIsSimulating(false);
    }
  }, [filters, loadData, showToast]);

  const handleResetSamples = useCallback(async () => {
    await api.resetToSampleLogs();
    await loadData();
    showToast('Reset workspace to default ModSecurity OWASP sample logs dataset.', 'success');
  }, [loadData, showToast]);

  const handleIngestFile = useCallback(
    async (content: string, fileName: string) => {
      const ingested = await api.ingestLogFile(content, fileName);
      await loadData(filters);
      showToast(`Successfully ingested ${ingested.length} log events from ${fileName}`, 'success');
    },
    [filters, loadData, showToast]
  );

  const handleUpdateIpStatus = useCallback(
    async (ip: string, status: IpProfile['status']) => {
      await api.updateIpStatus(ip, status);
      await loadData(filters);
      showToast(`Updated status for IP ${ip} to ${status}`, 'info');
    },
    [filters, loadData, showToast]
  );

  const handleAskAi = useCallback(async (event: LogEvent) => {
    setSelectedAiEvent(event);
    setIsAiLoading(true);
    setAiAnalysisText(null);
    setAiAnalysisSource(null);

    try {
      const result = await api.getAiAnalysisWithSource(event);
      setAiAnalysisText(result.text);
      setAiAnalysisSource(result.source);
    } catch {
      setAiAnalysisText('Failed to generate AI analysis report.');
    } finally {
      setIsAiLoading(false);
    }
  }, []);

  const handleReplayAttack = useCallback((event: LogEvent) => {
    setReplayEvent(event);
    setActiveTab('replay');
  }, []);

  const handleFilterByIp = useCallback((ip: string) => {
    setFilters((prev) => ({ ...prev, searchQuery: ip }));
    setActiveTab('logs');
  }, []);

  const handleExportSocReport = useCallback(() => {
    void import('../utils/exporter').then(({ generateSocExecutiveBrief, downloadTextFile }) => {
      const reportMd = generateSocExecutiveBrief(allEvents, ipProfiles, triggeredAlerts);
      downloadTextFile(
        `SentinelWatch_SOC_Executive_Brief_${new Date().toISOString().split('T')[0]}.md`,
        reportMd
      );
      showToast('Downloaded SOC Executive Threat Briefing Report (.md)', 'success');
    });
  }, [allEvents, ipProfiles, triggeredAlerts, showToast]);

  const handleExportPdf = useCallback(() => {
    void import('../utils/exporter').then(({ exportPdfReport }) =>
      exportPdfReport(allEvents, ipProfiles, triggeredAlerts)
    );
  }, [allEvents, ipProfiles, triggeredAlerts]);

  const handleExportCsv = useCallback(() => {
    void import('../utils/exporter').then(({ exportLogsToCsv, downloadTextFile }) => {
      const csv = exportLogsToCsv(allEvents);
      downloadTextFile(
        `SentinelWatch_Events_${new Date().toISOString().split('T')[0]}.csv`,
        csv,
        'text/csv;charset=utf-8'
      );
      showToast('Downloaded event log export (.csv)', 'success');
    });
  }, [allEvents, showToast]);

  const handleCreateRule = useCallback(
    async (ruleData: Omit<AlertRule, 'id' | 'triggerCount' | 'createdDate'>) => {
      await api.createAlertRule(ruleData);
      await loadData(filters);
      showToast(`Created new alert rule: "${ruleData.name}"`, 'success');
    },
    [filters, loadData, showToast]
  );

  const handleToggleRule = useCallback(
    async (id: string) => {
      await api.toggleAlertRule(id);
      await loadData(filters);
    },
    [filters, loadData]
  );

  const handleUpdateAlertStatus = useCallback(
    async (id: string, status: TriggeredAlert['status'], notes?: string) => {
      await api.updateAlertStatus(id, status, notes);
      await loadData(filters);
      showToast(`Updated alert status to ${status}`, 'info');
    },
    [filters, loadData, showToast]
  );

  const closePayloadInspector = useCallback(() => setSelectedPayloadEvent(null), []);
  const closeAiDrawer = useCallback(() => setSelectedAiEvent(null), []);
  const closeUploadModal = useCallback(() => setShowUploadModal(false), []);
  const openUploadModal = useCallback(() => setShowUploadModal(true), []);

  const blockedCount = useMemo(
    () => allEvents.filter((e) => e.action === 'BLOCKED').length,
    [allEvents]
  );
  const newAlertsCount = useMemo(
    () => triggeredAlerts.filter((a) => a.status === 'NEW').length,
    [triggeredAlerts]
  );

  return {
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
    showPayloadInspector: setSelectedPayloadEvent,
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
  };
}
