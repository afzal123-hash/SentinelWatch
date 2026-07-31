import React, { useEffect, useState } from 'react';
import { ChevronDown, ChevronRight, Code, Cpu, Sparkles, X } from 'lucide-react';
import { FilterState, LogEvent } from '../types';
import { usePagination } from '../hooks/usePagination';
import { Badge } from './ui/Badge';
import { EmptyState } from './ui/EmptyState';
import { Skeleton } from './ui/Skeleton';
import { Pagination } from './ui/Pagination';
import { SearchInput } from './ui/SearchInput';
import { FilterSelect } from './ui/FilterSelect';
import { CopyButton } from './ui/CopyButton';
import { CATEGORY_TONE, SEVERITY_TONE } from '../utils/colorMeta';

interface LogViewerProps {
  events: LogEvent[];
  filters: FilterState;
  setFilters: React.Dispatch<React.SetStateAction<FilterState>>;
  isLoading?: boolean;
  onInspectPayload: (event: LogEvent) => void;
  onReplayAttack: (event: LogEvent) => void;
  onAskAi: (event: LogEvent) => void;
  onSelectIp: (ip: string) => void;
}

const DEFAULT_FILTERS: FilterState = {
  searchQuery: '',
  category: 'ALL',
  severity: 'ALL',
  action: 'ALL',
  ipFilter: '',
  dateRange: 'ALL',
};

const CATEGORY_OPTIONS = [
  { value: 'ALL', label: 'All Categories' },
  { value: 'SQLi', label: 'SQL Injection (SQLi)' },
  { value: 'XSS', label: 'Cross-Site Scripting (XSS)' },
  { value: 'Path Traversal', label: 'Path Traversal / LFI' },
  { value: 'SSRF', label: 'Server-Side Request Forgery' },
  { value: 'Command Injection', label: 'Command Injection (RCE)' },
  { value: 'Scanner / Bot', label: 'Scanner / Bot Agent' },
  { value: 'Benign', label: 'Benign Traffic' },
];

const SEVERITY_OPTIONS = [
  { value: 'ALL', label: 'All Severities' },
  { value: 'CRITICAL', label: 'CRITICAL' },
  { value: 'HIGH', label: 'HIGH' },
  { value: 'MEDIUM', label: 'MEDIUM' },
  { value: 'LOW', label: 'LOW' },
  { value: 'BENIGN', label: 'BENIGN' },
];

const ACTION_OPTIONS = [
  { value: 'ALL', label: 'All Actions' },
  { value: 'BLOCKED', label: 'BLOCKED (403)' },
  { value: 'ALLOWED', label: 'ALLOWED (200)' },
];

const DATE_RANGE_OPTIONS = [
  { value: 'ALL', label: 'All Time' },
  { value: '1H', label: 'Last 1 Hour' },
  { value: '24H', label: 'Last 24 Hours' },
  { value: '7D', label: 'Last 7 Days' },
];

const LogRow: React.FC<{
  event: LogEvent;
  isExpanded: boolean;
  onToggle: (id: string) => void;
  onInspectPayload: (event: LogEvent) => void;
  onReplayAttack: (event: LogEvent) => void;
  onAskAi: (event: LogEvent) => void;
  onSelectIp: (ip: string) => void;
}> = React.memo(
  ({ event, isExpanded, onToggle, onInspectPayload, onReplayAttack, onAskAi, onSelectIp }) => {
    const isBlocked = event.action === 'BLOCKED';
    const fullUri = event.uri + (event.queryString ? '?' + event.queryString : '');

    return (
      <React.Fragment>
        <tr
          onClick={() => onToggle(event.id)}
          className={`hover:bg-blue-500/10 cursor-pointer transition-colors ${
            isBlocked ? 'border-l-4 border-red-600/70 bg-red-500/5' : ''
          } ${isExpanded ? 'bg-blue-500/15' : ''}`}
        >
          <td className="p-3.5 text-gray-400 text-center">
            {isExpanded ? (
              <ChevronDown className="w-4 h-4 text-blue-400" />
            ) : (
              <ChevronRight className="w-4 h-4" />
            )}
          </td>

          {/* Time */}
          <td className="p-3.5 text-gray-400 whitespace-nowrap font-medium tabular-nums">
            {new Date(event.timestamp).toLocaleTimeString()}
          </td>

          {/* Source IP */}
          <td className="p-3.5 text-blue-400 font-bold whitespace-nowrap">
            <button
              onClick={(e) => {
                e.stopPropagation();
                onSelectIp(event.clientIp);
              }}
              className="hover:underline flex items-center gap-1.5"
            >
              {event.clientIp}
              {event.countryCode && (
                <span className="text-xs text-gray-400 font-normal font-sans">
                  ({event.countryCode})
                </span>
              )}
            </button>
          </td>

          {/* Type / Category */}
          <td className="p-3.5 whitespace-nowrap">
            <div className="flex items-center gap-1.5">
              <Badge tone={CATEGORY_TONE[event.attackCategory] || 'neutral'}>
                {event.attackCategory}
              </Badge>
              {event.attackType && event.attackType !== event.attackCategory && (
                <span
                  className="text-[10px] text-gray-400 border border-gray-700 px-1.5 py-0.5 rounded font-semibold"
                  title={event.attackType}
                >
                  {event.attackType.length > 32
                    ? event.attackType.slice(0, 32) + '…'
                    : event.attackType}
                </span>
              )}
            </div>
          </td>

          {/* URI Pattern */}
          <td className="p-3.5 max-w-sm truncate text-gray-200">
            <span className="text-amber-300 font-bold mr-1.5">{event.method}</span>
            <span title={fullUri}>
              {event.uri}
              {event.queryString && <span className="text-gray-400">?{event.queryString}</span>}
            </span>
          </td>

          {/* Status */}
          <td className="p-3.5 whitespace-nowrap font-bold">
            <span
              className={
                event.action === 'BLOCKED'
                  ? 'text-red-400'
                  : event.action === 'ALLOWED'
                    ? 'text-green-400'
                    : 'text-gray-400'
              }
            >
              {event.statusCode} {event.action}
            </span>
          </td>

          {/* Action Buttons */}
          <td className="p-3.5 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
            <div className="flex items-center justify-end gap-1.5">
              <button
                onClick={() => onInspectPayload(event)}
                className="p-1.5 bg-gray-800 hover:bg-gray-700 text-blue-400 rounded-md transition-all"
                title="Payload Decoder"
                aria-label={`Inspect payload for event ${event.id}`}
              >
                <Code className="w-4 h-4" />
              </button>
              <button
                onClick={() => onReplayAttack(event)}
                className="p-1.5 bg-gray-800 hover:bg-gray-700 text-amber-400 rounded-md transition-all"
                title="Attack Replay Sandbox"
                aria-label={`Replay attack for event ${event.id}`}
              >
                <Cpu className="w-4 h-4" />
              </button>
              <button
                onClick={() => onAskAi(event)}
                className="p-1.5 bg-gray-800 hover:bg-gray-700 text-green-400 rounded-md transition-all"
                title="Gemini AI Analyst"
                aria-label={`Ask AI analyst about event ${event.id}`}
              >
                <Sparkles className="w-4 h-4" />
              </button>
            </div>
          </td>
        </tr>

        {/* Expanded Details Panel */}
        {isExpanded && (
          <tr className="bg-bg border-b border-gray-800">
            <td colSpan={7} className="p-5 space-y-4 font-mono">
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                {/* Headers Box */}
                <div className="bg-surface border border-gray-800 p-4 rounded-xl space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-xs text-gray-400 uppercase font-bold">
                      Raw Request Headers
                    </span>
                    <CopyButton text={JSON.stringify(event.headers, null, 2)} />
                  </div>
                  <pre className="bg-bg p-3 rounded-lg border border-gray-800 text-xs text-gray-200 max-h-36 overflow-y-auto whitespace-pre-wrap leading-relaxed">
                    {Object.entries(event.headers).map(([k, v]) => `${k}: ${v}`).join('\n')}
                  </pre>
                </div>

                {/* Payload & Rule Matches */}
                <div className="bg-surface border border-gray-800 p-4 rounded-xl space-y-2">
                  <span className="text-xs text-gray-400 uppercase block font-bold">
                    Request Body Payload
                  </span>
                  <div className="bg-bg p-3 rounded-lg border border-gray-800 text-xs text-amber-300 break-all max-h-28 overflow-y-auto leading-relaxed">
                    {event.requestBody || event.queryString || '(No payload in body)'}
                  </div>

                  <span className="text-xs text-gray-400 uppercase block pt-2 font-bold">
                    Triggered Rules ({event.matchedRules.length})
                  </span>
                  <div className="space-y-1.5">
                    {event.matchedRules.length === 0 ? (
                      <p className="text-xs text-gray-500">No rules matched.</p>
                    ) : (
                      event.matchedRules.map((r) => (
                        <div
                          key={r.ruleId}
                          className="p-2 bg-red-950/40 border border-red-900/60 rounded-lg text-xs text-red-200 flex justify-between items-center"
                        >
                          <span className="font-medium">
                            [{r.ruleId}] {r.ruleMessage}
                            {r.mitreTechnique && (
                              <span className="ml-2 text-purple-300/80 font-mono">
                                ({r.mitreTechnique})
                              </span>
                            )}
                            {r.confidenceScore != null && (
                              <span className="ml-2 text-blue-300/80 font-mono">
                                {r.confidenceScore}% conf
                              </span>
                            )}
                          </span>
                          <Badge tone={SEVERITY_TONE[r.severity] || 'neutral'}>{r.severity}</Badge>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>

              <div className="flex items-center justify-between pt-3 border-t border-gray-800 text-sm">
                <span className="text-gray-300">
                  Risk Score:{' '}
                  <strong className="text-red-400 text-base">{event.riskScore}/100</strong>
                </span>
                <div className="flex items-center gap-3">
                  <button
                    onClick={() => onInspectPayload(event)}
                    className="px-3.5 py-1.5 bg-blue-600/20 text-blue-300 border border-blue-600/50 rounded-lg text-xs sm:text-sm hover:bg-blue-600/35 font-bold"
                  >
                    Inspect Payload
                  </button>
                  <button
                    onClick={() => onReplayAttack(event)}
                    className="px-3.5 py-1.5 bg-amber-500/20 text-amber-300 border border-amber-500/50 rounded-lg text-xs sm:text-sm hover:bg-amber-500/35 font-bold"
                  >
                    Replay Sandbox
                  </button>
                  <button
                    onClick={() => onAskAi(event)}
                    className="px-3.5 py-1.5 bg-green-500/20 text-green-300 border border-green-500/50 rounded-lg text-xs sm:text-sm hover:bg-green-500/35 font-bold"
                  >
                    Ask Gemini AI
                  </button>
                </div>
              </div>
            </td>
          </tr>
        )}
      </React.Fragment>
    );
  }
);

export const LogViewer: React.FC<LogViewerProps> = ({
  events,
  filters,
  setFilters,
  isLoading = false,
  onInspectPayload,
  onReplayAttack,
  onAskAi,
  onSelectIp,
}) => {
  const [expandedRowId, setExpandedRowId] = useState<string | null>(null);

  const { page, setPage, pageSize, setPageSize, pageCount, slice } = usePagination(
    events.length,
    20
  );
  const pageEvents = slice(events);

  useEffect(() => {
    setPage(1);
  }, [filters, setPage]);

  const toggleExpand = (id: string) => {
    setExpandedRowId(expandedRowId === id ? null : id);
  };

  const activeFilters: { label: string; onClear: () => void }[] = [];
  if (filters.searchQuery) {
    activeFilters.push({
      label: `Search: "${filters.searchQuery}"`,
      onClear: () => setFilters((prev) => ({ ...prev, searchQuery: '' })),
    });
  }
  if (filters.category !== 'ALL') {
    activeFilters.push({
      label: `Category: ${filters.category}`,
      onClear: () => setFilters((prev) => ({ ...prev, category: 'ALL' })),
    });
  }
  if (filters.severity !== 'ALL') {
    activeFilters.push({
      label: `Severity: ${filters.severity}`,
      onClear: () => setFilters((prev) => ({ ...prev, severity: 'ALL' })),
    });
  }
  if (filters.action !== 'ALL') {
    activeFilters.push({
      label: `Action: ${filters.action}`,
      onClear: () => setFilters((prev) => ({ ...prev, action: 'ALL' })),
    });
  }
  if (filters.dateRange !== 'ALL') {
    activeFilters.push({
      label: `Window: ${filters.dateRange}`,
      onClear: () => setFilters((prev) => ({ ...prev, dateRange: 'ALL' })),
    });
  }

  const clearAllFilters = () => setFilters(DEFAULT_FILTERS);

  return (
    <div className="space-y-4 font-mono">
      {/* Search & Filter Control Bar */}
      <div className="bg-surface border border-gray-800 rounded-xl p-4 space-y-3">
        <div className="flex flex-col md:flex-row items-center justify-between gap-3">
          <SearchInput
            label="Search the event stream"
            placeholder="Search IP, URI, payload, user agent, rule..."
            value={filters.searchQuery}
            onChange={(e) =>
              setFilters((prev) => ({ ...prev, searchQuery: e.target.value }))
            }
            className="md:w-96"
            containerClassName="md:w-96"
          />

          <div className="flex items-center gap-3 text-sm text-gray-300">
            <span aria-live="polite">
              <strong className="text-white font-bold tabular-nums">{events.length}</strong> Events
              Match Filters
            </span>
          </div>
        </div>

        {/* Active Filter Chips */}
        {activeFilters.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 pt-2">
            <span className="text-xs text-gray-500 uppercase font-semibold">Active Filters:</span>
            {activeFilters.map((f) => (
              <span
                key={f.label}
                className="inline-flex items-center gap-1.5 bg-blue-950/50 text-blue-300 border border-blue-800/60 rounded-md px-2 py-1 text-[11px] font-semibold"
              >
                {f.label}
                <button
                  onClick={f.onClear}
                  aria-label={`Clear filter: ${f.label}`}
                  className="p-0.5 hover:bg-blue-800 rounded transition-colors"
                >
                  <X className="w-3 h-3" />
                </button>
              </span>
            ))}
            <button
              onClick={clearAllFilters}
              className="text-xs text-gray-400 hover:text-white underline underline-offset-2 transition-colors"
            >
              Clear all
            </button>
          </div>
        )}

        {/* Filter Selects */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-3 border-t border-gray-800/80 text-sm">
          <FilterSelect
            label="Attack Category"
            options={CATEGORY_OPTIONS}
            value={filters.category}
            onChange={(e) => setFilters((prev) => ({ ...prev, category: e.target.value }))}
          />
          <FilterSelect
            label="Severity Level"
            options={SEVERITY_OPTIONS}
            value={filters.severity}
            onChange={(e) => setFilters((prev) => ({ ...prev, severity: e.target.value }))}
          />
          <FilterSelect
            label="WAF Action"
            options={ACTION_OPTIONS}
            value={filters.action}
            onChange={(e) => setFilters((prev) => ({ ...prev, action: e.target.value }))}
          />
          <FilterSelect
            label="Time Window"
            options={DATE_RANGE_OPTIONS}
            value={filters.dateRange}
            onChange={(e) =>
              setFilters((prev) => ({ ...prev, dateRange: e.target.value as FilterState['dateRange'] }))
            }
          />
        </div>
      </div>

      {/* Log Event Stream Table */}
      <div className="bg-surface border border-gray-800 rounded-xl overflow-hidden flex flex-col min-h-0">
        <div className="px-5 py-3.5 border-b border-gray-800 flex justify-between items-center bg-surface-3">
          <h3 className="text-sm font-bold text-gray-300 uppercase tracking-widest font-mono">
            Attack Event Stream
          </h3>
          <span className="text-xs text-gray-400 font-sans">
            Click row to expand HTTP payload &amp; rule matches
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs sm:text-sm">
            <caption className="sr-only">
              WAF log events with time, source IP, attack type, URI, status, and row actions
            </caption>
            <thead className="sticky top-0 bg-surface-3 border-b border-gray-800 text-gray-400 uppercase text-xs font-bold">
              <tr>
                <th scope="col" className="p-3.5 w-10"></th>
                <th scope="col" className="p-3.5">Time</th>
                <th scope="col" className="p-3.5">Source IP</th>
                <th scope="col" className="p-3.5">Type</th>
                <th scope="col" className="p-3.5">URI Pattern</th>
                <th scope="col" className="p-3.5">Status</th>
                <th scope="col" className="p-3.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-800/50">
              {isLoading ? (
                Array.from({ length: 6 }).map((_, i) => (
                  <tr key={`skeleton-${i}`}>
                    <td className="p-3.5" colSpan={7}>
                      <Skeleton className="h-8 w-full" />
                    </td>
                  </tr>
                ))
              ) : events.length === 0 ? (
                <tr>
                  <td colSpan={7}>
                    <EmptyState
                      title="No log events match your filters"
                      description="Adjust the filters above, ingest a log file, or simulate a live attack to populate the stream."
                    />
                  </td>
                </tr>
              ) : (
                pageEvents.map((event) => (
                  <LogRow
                    key={event.id}
                    event={event}
                    isExpanded={expandedRowId === event.id}
                    onToggle={toggleExpand}
                    onInspectPayload={onInspectPayload}
                    onReplayAttack={onReplayAttack}
                    onAskAi={onAskAi}
                    onSelectIp={onSelectIp}
                  />
                ))
              )}
            </tbody>
          </table>
        </div>

        {!isLoading && events.length > 0 && (
          <Pagination
            page={page}
            pageCount={pageCount}
            totalItems={events.length}
            pageSize={pageSize}
            onPageChange={setPage}
            onPageSizeChange={setPageSize}
            itemLabel="events"
          />
        )}
      </div>
    </div>
  );
};
