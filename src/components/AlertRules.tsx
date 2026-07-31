import React, { useState } from 'react';
import { AlertTriangle, Plus } from 'lucide-react';
import { AlertRule, AttackCategory, SeverityLevel, TriggeredAlert } from '../types';
import { Badge } from './ui/Badge';
import { EmptyState } from './ui/EmptyState';
import { ModalShell } from './ui/ModalShell';
import { PageHeader } from './ui/PageHeader';
import { SearchInput } from './ui/SearchInput';
import { FilterSelect } from './ui/FilterSelect';
import { ALERT_STATUS_TONE } from '../utils/colorMeta';

interface AlertRulesProps {
  rules: AlertRule[];
  alerts: TriggeredAlert[];
  onCreateRule: (rule: Omit<AlertRule, 'id' | 'triggerCount' | 'createdDate'>) => void;
  onToggleRule: (id: string) => void;
  onUpdateAlertStatus: (id: string, status: TriggeredAlert['status'], notes?: string) => void;
}

const ALERT_STATUS_OPTIONS = [
  { value: 'ALL', label: 'All Statuses' },
  { value: 'NEW', label: 'NEW' },
  { value: 'INVESTIGATING', label: 'INVESTIGATING' },
  { value: 'RESOLVED', label: 'RESOLVED' },
  { value: 'FALSE_POSITIVE', label: 'FALSE POSITIVE' },
];

export const AlertRules: React.FC<AlertRulesProps> = ({
  rules,
  alerts,
  onCreateRule,
  onToggleRule,
  onUpdateAlertStatus,
}) => {
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<AttackCategory | 'ANY'>('ANY');
  const [severityFilter, setSeverityFilter] = useState<SeverityLevel | 'ANY'>('ANY');
  const [thresholdCount, setThresholdCount] = useState(5);
  const [timeWindowMinutes, setTimeWindowMinutes] = useState(10);
  const [action, setAction] = useState<'NOTIFY_SOC' | 'AUTO_BLOCK_IP' | 'LOG_ONLY'>('AUTO_BLOCK_IP');

  const [activeTab, setActiveTab] = useState<'alerts' | 'rules'>('alerts');

  // Local list filters
  const [alertSearch, setAlertSearch] = useState('');
  const [alertStatusFilter, setAlertStatusFilter] = useState<string>('ALL');
  const [ruleSearch, setRuleSearch] = useState('');

  const newAlertsCount = alerts.filter((a) => a.status === 'NEW').length;

  const filteredAlerts = alerts.filter((a) => {
    const matchesSearch =
      a.ruleName.toLowerCase().includes(alertSearch.toLowerCase()) ||
      a.clientIp.toLowerCase().includes(alertSearch.toLowerCase()) ||
      a.message.toLowerCase().includes(alertSearch.toLowerCase());
    const matchesStatus = alertStatusFilter === 'ALL' || a.status === alertStatusFilter;
    return matchesSearch && matchesStatus;
  });

  const filteredRules = rules.filter((r) => {
    const q = ruleSearch.toLowerCase();
    return r.name.toLowerCase().includes(q) || r.description.toLowerCase().includes(q);
  });

  const handleFormSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim() || thresholdCount < 1 || timeWindowMinutes < 1) return;

    onCreateRule({
      name,
      description,
      categoryFilter,
      severityFilter,
      thresholdCount,
      timeWindowMinutes,
      action,
      enabled: true,
    });

    setName('');
    setDescription('');
    setShowCreateModal(false);
  };

  return (
    <div className="space-y-6 font-mono">
      {/* Header Bar */}
      <PageHeader
        icon={<AlertTriangle className="w-5 h-5 text-red-400" />}
        title="Alert Rules Engine & SOC Triage Queue"
        description="Define detection thresholds and triage active security incident alerts"
        actions={
          <>
            <div className="bg-bg p-1 border border-gray-800 rounded flex gap-1" role="tablist" aria-label="Alert views">
              <button
                onClick={() => setActiveTab('alerts')}
                aria-pressed={activeTab === 'alerts'}
                className={`px-3 py-1 text-xs font-medium rounded transition-all ${
                  activeTab === 'alerts'
                    ? 'bg-gray-800 text-blue-400 shadow-sm'
                    : 'text-gray-400 hover:text-gray-200'
                }`}
              >
                Triggered Alerts ({newAlertsCount} New)
              </button>
              <button
                onClick={() => setActiveTab('rules')}
                aria-pressed={activeTab === 'rules'}
                className={`px-3 py-1 text-xs font-medium rounded transition-all ${
                  activeTab === 'rules'
                    ? 'bg-gray-800 text-blue-400 shadow-sm'
                    : 'text-gray-400 hover:text-gray-200'
                }`}
              >
                Detection Rules ({rules.length})
              </button>
            </div>

            <button
              onClick={() => setShowCreateModal(true)}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium transition-all shadow"
            >
              <Plus className="w-3.5 h-3.5" />
              New Rule
            </button>
          </>
        }
      />

      {/* Tab Content 1: Triggered Alerts Queue */}
      {activeTab === 'alerts' && (
        <div className="space-y-3">
          {/* List Toolbar */}
          <div className="bg-surface border border-gray-800 rounded-lg p-3 flex flex-col sm:flex-row items-center justify-between gap-3">
            <SearchInput
              label="Search triggered alerts"
              placeholder="Search rule, IP, message..."
              value={alertSearch}
              onChange={(e) => setAlertSearch(e.target.value)}
              className="w-full sm:w-80"
            />

            <div className="flex items-center gap-3">
              <FilterSelect
                label="Status"
                options={ALERT_STATUS_OPTIONS}
                value={alertStatusFilter}
                onChange={(e) => setAlertStatusFilter(e.target.value)}
                className="w-44"
              />

              <span className="text-xs text-gray-500 font-mono" aria-live="polite">
                {filteredAlerts.length} of {alerts.length} alerts
              </span>
            </div>
          </div>

          {filteredAlerts.length === 0 ? (
            <div className="bg-surface border border-gray-800 rounded-lg">
              <EmptyState
                icon={<AlertTriangle className="w-6 h-6" />}
                title="No alerts in the triage queue"
                description={
                  alertSearch || alertStatusFilter !== 'ALL'
                    ? 'No alerts match the current search or status filter.'
                    : 'Alert rules will generate queued incidents here when detection thresholds are crossed.'
                }
              />
            </div>
          ) : (
            filteredAlerts.map((alert) => (
              <div
                key={alert.id}
                className={`bg-surface border rounded-lg p-4 shadow-sm space-y-3 transition-all ${
                  alert.status === 'NEW' ? 'border-red-500/40' : 'border-gray-800'
                }`}
              >
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-bold text-sm text-gray-100">{alert.ruleName}</span>
                    <Badge tone={ALERT_STATUS_TONE[alert.status] || 'neutral'}>
                      {alert.status}
                    </Badge>
                  </div>

                  <div className="text-xs text-gray-400 tabular-nums">
                    Triggered: {new Date(alert.triggeredAt).toLocaleString()}
                  </div>
                </div>

                <p className="text-xs text-gray-300 bg-bg p-3 rounded border border-gray-800 leading-relaxed font-mono">
                  {alert.message}
                </p>

                {alert.notes && (
                  <div className="text-xs text-gray-400 bg-bg p-2 rounded border border-gray-800">
                    <strong className="text-blue-400">SOC Analyst Note:</strong> {alert.notes}
                  </div>
                )}

                {/* Status Triage Controls */}
                <div className="flex items-center justify-between pt-2 border-t border-gray-800 text-xs">
                  <div className="text-gray-400">
                    Target IP: <strong className="text-blue-400">{alert.clientIp}</strong>
                  </div>

                  <div className="flex items-center gap-2">
                    {alert.status !== 'RESOLVED' && (
                      <button
                        onClick={() => onUpdateAlertStatus(alert.id, 'RESOLVED')}
                        className="px-2.5 py-1 bg-emerald-600 hover:bg-emerald-500 text-white rounded text-[11px] font-medium transition-all"
                      >
                        Mark Resolved
                      </button>
                    )}
                    {alert.status === 'NEW' && (
                      <button
                        onClick={() => onUpdateAlertStatus(alert.id, 'INVESTIGATING')}
                        className="px-2.5 py-1 bg-amber-600 hover:bg-amber-500 text-white rounded text-[11px] font-medium transition-all"
                      >
                        Investigate
                      </button>
                    )}
                    {(alert.status === 'RESOLVED' || alert.status === 'FALSE_POSITIVE') && (
                      <button
                        onClick={() => onUpdateAlertStatus(alert.id, 'NEW')}
                        className="px-2.5 py-1 bg-sky-600 hover:bg-sky-500 text-white rounded text-[11px] font-medium transition-all"
                        title="Reopen the alert back into the active queue"
                      >
                        Reopen
                      </button>
                    )}
                  </div>
                </div>
              </div>
            ))
          )}
        </div>
      )}

      {/* Tab Content 2: Rules Directory */}
      {activeTab === 'rules' && (
        <div className="space-y-3">
          {/* List Toolbar */}
          <div className="bg-surface border border-gray-800 rounded-lg p-3 flex flex-col sm:flex-row items-center justify-between gap-3">
            <SearchInput
              label="Search detection rules"
              placeholder="Search detection rules..."
              value={ruleSearch}
              onChange={(e) => setRuleSearch(e.target.value)}
              className="w-full sm:w-80"
            />
            <span className="text-xs text-gray-500 font-mono" aria-live="polite">
              {filteredRules.length} of {rules.length} rules
            </span>
          </div>

          {filteredRules.length === 0 ? (
            <div className="bg-surface border border-gray-800 rounded-lg">
              <EmptyState
                icon={<AlertTriangle className="w-6 h-6" />}
                title="No detection rules found"
                description="Clear the search or create a new custom threshold alert rule."
              />
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {filteredRules.map((rule) => (
                <div
                  key={rule.id}
                  className="bg-surface border border-gray-800 rounded-lg p-4 shadow-sm space-y-3 flex flex-col justify-between"
                >
                  <div className="space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="font-bold text-sm text-gray-100">{rule.name}</span>
                      <button
                        onClick={() => onToggleRule(rule.id)}
                        aria-pressed={rule.enabled}
                        className={`px-2.5 py-0.5 rounded-full text-[10px] font-bold ${
                          rule.enabled
                            ? 'bg-emerald-900/30 text-emerald-400 border border-emerald-800/50'
                            : 'bg-gray-800 text-gray-500 border border-gray-700'
                        }`}
                      >
                        {rule.enabled ? 'ENABLED' : 'DISABLED'}
                      </button>
                    </div>

                    <p className="text-xs text-gray-400 font-sans">{rule.description}</p>

                    <div className="grid grid-cols-2 gap-2 text-[11px] text-gray-300 bg-bg p-2.5 rounded border border-gray-800">
                      <div>
                        Threshold: <strong>&gt; {rule.thresholdCount} events</strong>
                      </div>
                      <div>
                        Window: <strong>{rule.timeWindowMinutes} mins</strong>
                      </div>
                      <div>
                        Category: <strong>{rule.categoryFilter}</strong>
                      </div>
                      <div>
                        Action: <strong className="text-amber-400">{rule.action}</strong>
                      </div>
                    </div>
                  </div>

                  <div className="pt-2 border-t border-gray-800 flex items-center justify-between text-xs text-gray-500">
                    <span>Triggers: {rule.triggerCount} times</span>
                    <span>Created: {rule.createdDate}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Create Rule Modal */}
      {showCreateModal && (
        <ModalShell onClose={() => setShowCreateModal(false)} labelledBy="create-rule-title" size="sm">
          <div className="p-6 space-y-4">
            <h3
              id="create-rule-title"
              className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2"
            >
              <AlertTriangle className="w-4 h-4 text-red-400" />
              Create Custom Threshold Alert Rule
            </h3>

            <form onSubmit={handleFormSubmit} className="space-y-3 text-xs">
              <div>
                <label htmlFor="rule-name" className="text-gray-400 block mb-1">
                  Rule Name
                </label>
                <input
                  id="rule-name"
                  type="text"
                  required
                  placeholder="e.g. High-Velocity SQLi Probe"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="w-full bg-bg border border-gray-800 rounded p-2 text-gray-100 focus:outline-none focus:border-blue-500"
                />
              </div>

              <div>
                <label htmlFor="rule-description" className="text-gray-400 block mb-1">
                  Description
                </label>
                <textarea
                  id="rule-description"
                  rows={2}
                  placeholder="Explain when this rule should trigger..."
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  className="w-full bg-bg border border-gray-800 rounded p-2 text-gray-100 focus:outline-none focus:border-blue-500 font-sans"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label htmlFor="rule-category" className="text-gray-400 block mb-1">
                    Category Filter
                  </label>
                  <select
                    id="rule-category"
                    value={categoryFilter}
                    onChange={(e) => setCategoryFilter(e.target.value as AttackCategory | 'ANY')}
                    className="w-full bg-bg border border-gray-800 rounded p-2 text-gray-200"
                  >
                    <option value="ANY">ANY Category</option>
                    <option value="SQLi">SQLi</option>
                    <option value="XSS">XSS</option>
                    <option value="Path Traversal">Path Traversal</option>
                    <option value="SSRF">SSRF</option>
                    <option value="Command Injection">Command Injection</option>
                    <option value="Scanner / Bot">Scanner / Bot</option>
                  </select>
                </div>

                <div>
                  <label htmlFor="rule-threshold" className="text-gray-400 block mb-1">
                    Threshold Count
                  </label>
                  <input
                    id="rule-threshold"
                    type="number"
                    min={1}
                    max={100}
                    required
                    value={thresholdCount}
                    onChange={(e) => setThresholdCount(Number(e.target.value))}
                    className="w-full bg-bg border border-gray-800 rounded p-2 text-gray-100"
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label htmlFor="rule-window" className="text-gray-400 block mb-1">
                    Time Window (Mins)
                  </label>
                  <input
                    id="rule-window"
                    type="number"
                    min={1}
                    max={60}
                    required
                    value={timeWindowMinutes}
                    onChange={(e) => setTimeWindowMinutes(Number(e.target.value))}
                    className="w-full bg-bg border border-gray-800 rounded p-2 text-gray-100"
                  />
                </div>

                <div>
                  <label htmlFor="rule-action" className="text-gray-400 block mb-1">
                    Action
                  </label>
                  <select
                    id="rule-action"
                    value={action}
                    onChange={(e) =>
                      setAction(e.target.value as 'NOTIFY_SOC' | 'AUTO_BLOCK_IP' | 'LOG_ONLY')
                    }
                    className="w-full bg-bg border border-gray-800 rounded p-2 text-gray-200"
                  >
                    <option value="AUTO_BLOCK_IP">AUTO_BLOCK_IP</option>
                    <option value="NOTIFY_SOC">NOTIFY_SOC</option>
                    <option value="LOG_ONLY">LOG_ONLY</option>
                  </select>
                </div>
              </div>

              <div className="flex items-center justify-end gap-2 pt-3">
                <button
                  type="button"
                  onClick={() => setShowCreateModal(false)}
                  className="px-4 py-2 bg-gray-800 text-gray-300 rounded hover:bg-gray-700"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 bg-blue-600 text-white rounded hover:bg-blue-500 font-medium"
                >
                  Create Rule
                </button>
              </div>
            </form>
          </div>
        </ModalShell>
      )}
    </div>
  );
};
