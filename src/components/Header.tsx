import React, { useEffect, useRef, useState } from 'react';
import {
  Activity,
  Upload,
  Play,
  FileText,
  AlertTriangle,
  Cpu,
  RefreshCw,
  Terminal,
  Crosshair,
  Key,
  Database,
} from 'lucide-react';
import type { Tab } from '../hooks/useSentinelWatchData';

// Role label mapping
const ROLE_LABELS: Record<string, string> = {
  ROLE_ADMIN: 'Admin Mode Active',
  ROLE_ANALYST: 'Analyst Mode Active',
  ROLE_AUDITOR: 'Audit Mode Active',
};

// Navigation items — some are conditionally hidden based on role
const NAV_ITEMS: {
  id: Tab;
  label: string;
  icon: React.ReactNode;
  amber?: boolean;
  adminOnly?: boolean; // hidden from ANALYST and AUDITOR
}[] = [
  {
    id: 'dashboard',
    label: 'Attack Timeline & Analytics',
    icon: <Activity className="w-4 h-4" />,
  },
  {
    id: 'logs',
    label: 'WAF Log Stream',
    icon: <Terminal className="w-4 h-4" />,
  },
  {
    id: 'ips',
    label: 'IP Threat Intelligence',
    icon: <Crosshair className="w-4 h-4" />,
    adminOnly: true, // hidden from ANALYST and AUDITOR
  },
  {
    id: 'replay',
    label: 'Attack Replay Sandbox',
    icon: <Cpu className="w-4 h-4" />,
  },
  {
    id: 'alerts',
    label: 'Alert Rules & Triage',
    icon: <AlertTriangle className="w-4 h-4" />,
  },
  {
    id: 'architecture',
    label: 'Java 21 & SQL Architecture',
    icon: <Database className="w-4 h-4" />,
    amber: true,
  },
];

// Compute which nav items are visible for the given role
const visibleNavItems = (role: string, items: typeof NAV_ITEMS) =>
  items.filter(
    (item) => !item.adminOnly || role === 'ROLE_ADMIN'
  );

interface HeaderProps {
  activeTab: Tab;
  setActiveTab: (tab: Tab) => void;
  onOpenUpload: () => void;
  onSimulateLiveAttack: () => void;
  onExportReport: () => void;
  onExportPdf: () => void;
  onExportCsv: () => void;
  onResetSamples: () => void;
  onOpenJwtModal: () => void;
  currentRole: string;
  isSimulating: boolean;
  totalEventsCount: number;
  activeAlertsCount: number;
  blockedCount: number;
  username: string; // logged-in username
  onLogout: () => void; // logout handler
}

export const Header: React.FC<HeaderProps> = React.memo(
  ({
    activeTab,
    setActiveTab,
    onOpenUpload,
    onSimulateLiveAttack,
    onExportReport,
    onExportPdf,
    onExportCsv,
    onResetSamples,
    onOpenJwtModal,
    currentRole,
    isSimulating,
    totalEventsCount,
    activeAlertsCount,
    blockedCount,
    username,
    onLogout,
  }) => {
    const [showExportMenu, setShowExportMenu] = useState(false);
    const exportMenuRef = useRef<HTMLDivElement>(null);

    // Close the export dropdown on Escape or outside click
    useEffect(() => {
      if (!showExportMenu) return;

      const handleKeyDown = (e: KeyboardEvent) => {
        if (e.key === 'Escape') setShowExportMenu(false);
      };
      const handlePointerDown = (e: PointerEvent) => {
        if (exportMenuRef.current && !exportMenuRef.current.contains(e.target as Node)) {
          setShowExportMenu(false);
        }
      };

      document.addEventListener('keydown', handleKeyDown);
      document.addEventListener('pointerdown', handlePointerDown);
      return () => {
        document.removeEventListener('keydown', handleKeyDown);
        document.removeEventListener('pointerdown', handlePointerDown);
      };
    }, [showExportMenu]);

    // Determine which nav items are visible for this role
    const filteredNavItems = visibleNavItems(currentRole, NAV_ITEMS);

    return (
      <header className="bg-surface-3 border-b border-gray-800 text-gray-200 sticky top-0 z-40 shadow-xl">
        {/* Top Banner Status Bar */}
        <div className="bg-bg border-b border-gray-800/80 px-4 py-2 text-xs sm:text-sm flex flex-wrap items-center justify-between gap-3 text-gray-300 font-mono">
          <div className="flex items-center gap-4">
            <span className="flex items-center gap-2 text-green-400 font-semibold">
              <span className="relative flex h-2.5 w-2.5" aria-hidden="true">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-green-400 opacity-75"></span>
                <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-green-500"></span>
              </span>
              DETECTION ENGINE: ACTIVE
            </span>
            <span className="text-gray-700">|</span>
            <span className="text-gray-300">SENTINELWATCH RULE ENGINE v2.4 · 43 RULES</span>
            <span className="text-gray-700">|</span>
            <span className="text-amber-400 font-bold">
              Mitigation Ratio: {totalEventsCount > 0 ? ((blockedCount / totalEventsCount) * 100).toFixed(1) : 0}%
            </span>
          </div>

          <div className="flex items-center gap-3">
            {/* Show username and role */}
            <div className="flex items-center gap-2">
              <span className="text-gray-300 font-medium">Welcome, {username}</span>
              <button
                onClick={onLogout}
                className="ml-2 text-xs text-red-400 hover:text-red-300 transition-colors"
                title="Logout"
              >
                Logout
              </button>
            </div>

            <span className="text-gray-700">|</span>
            <span className="text-gray-300 font-medium">{ROLE_LABELS[currentRole] || 'Role Mode Active'}</span>
          </div>
        </div>

        {/* Main Header Bar */}
        <div className="w-full px-4 sm:px-6 lg:px-8 py-4 flex flex-col md:flex-row items-center justify-between gap-4">
          {/* Brand Logo & Title */}
          <div className="flex items-center gap-3.5">
            <div className="w-11 h-11 bg-blue-600 rounded-xl flex items-center justify-center text-white font-bold text-xl shadow-lg shadow-blue-600/30">
              SW
            </div>
            <div>
              <div className="flex items-center gap-2.5">
                <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-white font-sans">
                  SentinelWatch
                </h1>
                <span className="text-xs font-mono text-gray-400 border border-gray-700 px-2.5 py-0.5 rounded-md uppercase font-semibold">
                  v2.4.0-stable
                </span>
              </div>
              <p className="text-sm text-gray-300 mt-1 font-sans">
                Web Application Firewall Event Analyzer & SOC Threat Intelligence Sandbox
              </p>
            </div>
          </div>

          {/* Action Buttons */}
          <div className="flex flex-wrap items-center gap-3">
            <button
              onClick={onOpenJwtModal}
              className="flex items-center gap-2 px-3.5 py-2 rounded-lg bg-blue-950/80 text-blue-300 border border-blue-700 hover:bg-blue-900/80 text-sm font-mono font-bold transition-all shadow-sm"
              title="Spring Security JWT Authentication & RBAC Status"
            >
              <Key className="w-4 h-4 text-blue-400" />
              JWT Auth ({currentRole})
            </button>

            <button
              onClick={onSimulateLiveAttack}
              disabled={isSimulating}
              className="flex items-center gap-2 px-3.5 py-2 rounded-lg bg-amber-500/15 text-amber-300 border border-amber-500/40 hover:bg-amber-500/25 text-sm font-semibold transition-all active:scale-95 disabled:opacity-50"
            >
              <Play className={`w-4 h-4 ${isSimulating ? 'animate-spin' : ''}`} />
              Simulate Attack
            </button>

            <button
              onClick={onOpenUpload}
              className="flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-600 text-white hover:bg-blue-500 text-sm font-bold transition-all shadow-md shadow-blue-600/25 active:scale-95 border border-blue-400/40"
            >
              <Upload className="w-4 h-4" />
              UPLOAD LOGS
            </button>

            {/* Conditional: IP management only visible to ADMIN */}
            {role === 'ROLE_ADMIN' && (
              <button
                className="flex items-center gap-2 px-4 py-2 rounded-lg bg-green-600 text-white hover:bg-green-500 text-sm font-bold transition-all shadow-md shadow-green-600/25 active:scale-95 border border-green-400/40"
                title="IP Block/Whitelist Management"
              >
                <Key className="w-4 h-4" />
                IP Management
              </button>
            )}

            <div className="relative" ref={exportMenuRef}>
              <button
                onClick={() => setShowExportMenu(!showExportMenu)}
                aria-haspopup="menu"
                aria-expanded={showExportMenu}
                className="flex items-center gap-2 px-3.5 py-2 rounded-lg bg-gray-800 text-gray-100 border border-gray-700 hover:bg-gray-700 text-sm font-semibold transition-all active:scale-95"
              >
                <Download className="w-4 h-4 text-gray-300" />
                Export Reports
              </button>

              {showExportMenu && (
                <div
                  role="menu"
                  aria-label="Export report options"
                  className="absolute right-0 mt-2 w-52 bg-surface border border-gray-700 rounded-xl shadow-2xl z-50 p-1.5 font-mono text-sm"
                >
                  <button
                    role="menuitem"
                    onClick={() => {
                      onExportReport();
                      setShowExportMenu(false);
                    }}
                    className="w-full text-left px-3 py-2.5 hover:bg-gray-800 text-gray-200 rounded-lg flex items-center gap-2.5 font-medium"
                  >
                    <FileText className="w-4 h-4 text-blue-400" />
                    Markdown Brief (.md)
                  </button>
                  <button
                    role="menuitem"
                    onClick={() => {
                      onExportPdf();
                      setShowExportMenu(false);
                    }}
                    className="w-full text-left px-3 py-2.5 hover:bg-gray-800 text-gray-200 rounded-lg flex items-center gap-2.5 font-medium"
                  >
                    <FileText className="w-4 h-4 text-amber-400" />
                    Print / PDF Brief
                  </button>
                  <button
                    role="menuitem"
                    onClick={() => {
                      onExportCsv();
                      setShowExportMenu(false);
                    }}
                    className="w-full text-left px-3 py-2.5 hover:bg-gray-800 text-gray-200 rounded-lg flex items-center gap-2.5 font-medium"
                  >
                    <FileText className="w-4 h-4 text-emerald-400" />
                    CSV Events (.csv)
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>
      </header>

      {/* Navigation Tabs Bar */}
      <div className="bg-surface border-t border-gray-800">
        <div className="w-full px-4 sm:px-6 lg:px-8 flex items-center justify-between overflow-x-auto">
          <nav className="flex space-x-2 py-2" aria-label="Main navigation">
            {filteredNavItems.map((item) => {
              const isActive = activeTab === item.id;
              const activeClass = item.amber
                ? 'bg-amber-600/25 text-amber-400 border border-amber-500/40 font-bold shadow-sm'
                : 'bg-blue-600/25 text-blue-400 border border-blue-500/40 font-bold shadow-sm';
              const idleClass = item.amber
                ? 'text-amber-400/90 hover:text-amber-300 hover:bg-gray-800/60'
                : 'text-gray-300 hover:text-white hover:bg-gray-800/60';

              return (
                <button
                  key={item.id}
                  onClick={() => setActiveTab(item.id)}
                  aria-current={isActive ? 'page' : undefined}
                  className={`flex items-center gap-2.5 px-4 py-2 text-sm font-semibold rounded-lg transition-all whitespace-nowrap ${
                    isActive ? activeClass : idleClass
                  }`}
                >
                  {item.icon}
                  {item.label}
                  {item.id === 'logs' && (
                    <span className="bg-gray-800 text-gray-200 text-xs px-2 py-0.5 rounded-md font-mono font-bold tabular-nums">
                      {totalEventsCount}
                    </span>
                  )}
                  {item.id === 'alerts' && activeAlertsCount > 0 && (
                    <span className="bg-red-500/20 text-red-400 border border-red-500/40 text-xs px-2 py-0.5 rounded-md font-bold tabular-nums">
                      {activeAlertsCount}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>
      </div>
    );
  }
);