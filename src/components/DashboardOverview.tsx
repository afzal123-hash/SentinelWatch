import React, { useMemo } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Globe,
  Crosshair,
  TrendingUp,
  FileCode,
  ArrowRight,
  Activity,
  Radar,
} from 'lucide-react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar,
} from 'recharts';
import { IpProfile, LogEvent, TriggeredAlert } from '../types';
import { Card, CardHeader, CardTitle } from './ui/Card';
import { MetricCard } from './ui/MetricCard';
import { Skeleton } from './ui/Skeleton';
import { EmptyState } from './ui/EmptyState';
import { CATEGORY_HEX } from '../utils/colorMeta';

interface DashboardOverviewProps {
  events: LogEvent[];
  ipProfiles: IpProfile[];
  alerts: TriggeredAlert[];
  isLoading?: boolean;
  onSelectIp: (ip: string) => void;
  onInspectEvent: (event: LogEvent) => void;
  onNavigateTab: (tab: 'logs' | 'ips' | 'alerts') => void;
}

const ATTACK_CATEGORIES = [
  'SQLi',
  'XSS',
  'Path Traversal',
  'SSRF',
  'Command Injection',
  'Scanner / Bot',
] as const;

const TOOLTIP_STYLE = {
  backgroundColor: '#1c1c21',
  borderColor: '#3f3f46',
  borderRadius: '8px',
  color: '#f4f4f5',
  fontSize: '12px',
  fontFamily: 'monospace',
};

export const DashboardOverview: React.FC<DashboardOverviewProps> = React.memo(
  ({ events, ipProfiles, alerts, isLoading = false, onSelectIp, onNavigateTab }) => {
    // Single-pass metrics derivation to avoid filtering the dataset repeatedly.
    const { totalCount, blockedCount, criticalCount, highCount, activeAttackerIps, uniqueIps, systemRiskScore } =
      useMemo(() => {
        let blocked = 0;
        let critical = 0;
        let high = 0;
        let riskSum = 0;
        const ips = new Set<string>();

        for (const e of events) {
          if (e.action === 'BLOCKED') blocked++;
          if (e.severity === 'CRITICAL') critical++;
          else if (e.severity === 'HIGH') high++;
          riskSum += e.riskScore;
          ips.add(e.clientIp);
        }

        const activeAttackers = ipProfiles.filter(
          (p) => p.status === 'ACTIVE_ATTACKER' || p.riskScore >= 80
        ).length;

        return {
          totalCount: events.length,
          blockedCount: blocked,
          criticalCount: critical,
          highCount: high,
          activeAttackerIps: activeAttackers,
          uniqueIps: ips.size,
          systemRiskScore: events.length === 0 ? '0.0' : (riskSum / events.length / 10).toFixed(1),
        };
      }, [events, ipProfiles]);

    // Category Distribution for Donut Chart (excludes Benign)
    const categoryCounts = useMemo(() => {
      const counts: Record<string, number> = {};
      for (const e of events) {
        if (e.attackCategory !== 'Benign') {
          counts[e.attackCategory] = (counts[e.attackCategory] || 0) + 1;
        }
      }
      return counts;
    }, [events]);

    const categoryData = useMemo(
      () => Object.entries(categoryCounts).map(([name, value]) => ({ name, value })),
      [categoryCounts]
    );

    const topCategory = useMemo(() => {
      let best = '';
      let bestCount = 0;
      for (const [name, count] of Object.entries(categoryCounts)) {
        if (count > bestCount) {
          best = name;
          bestCount = count;
        }
      }
      return best;
    }, [categoryCounts]);

    // Timeline Data for Time-Series Area Chart (most recent 12 x 15-min buckets)
    const timelineData = useMemo(() => {
      const buckets = new Map<string, Record<string, number>>();

      for (const e of events) {
        if (e.attackCategory === 'Benign') continue;
        const d = new Date(e.timestamp);
        const minutes = Math.floor(d.getMinutes() / 15) * 15;
        const timeKey = `${d.getHours().toString().padStart(2, '0')}:${minutes
          .toString()
          .padStart(2, '0')}`;

        const bucket =
          buckets.get(timeKey) ||
          Object.fromEntries(ATTACK_CATEGORIES.map((c) => [c, 0]));
        bucket[e.attackCategory] = (bucket[e.attackCategory] || 0) + 1;
        buckets.set(timeKey, bucket);
      }

      return Array.from(buckets.entries())
        .sort(([a], [b]) => a.localeCompare(b))
        .slice(-12)
        .map(([time, cats]) => ({ time, ...cats }));
    }, [events]);

    // Top Attacker IPs Bar Chart Data
    const topIpsData = useMemo(
      () =>
        ipProfiles.slice(0, 6).map((ip) => ({
          ip: ip.ip,
          country: ip.country,
          attacks: ip.attackCount,
          risk: ip.riskScore,
        })),
      [ipProfiles]
    );

    // Top Triggered WAF Rules
    const topRules = useMemo(() => {
      const ruleMap = new Map<
        string,
        { id: string; msg: string; count: number; cat: string }
      >();
      for (const e of events) {
        for (const r of e.matchedRules) {
          const existing =
            ruleMap.get(r.ruleId) || {
              id: r.ruleId,
              msg: r.ruleMessage,
              count: 0,
              cat: r.category,
            };
          existing.count++;
          ruleMap.set(r.ruleId, existing);
        }
      }
      return Array.from(ruleMap.values())
        .sort((a, b) => b.count - a.count)
        .slice(0, 5);
    }, [events]);

    // Top Targeted Endpoints
    const topEndpoints = useMemo(() => {
      const epMap = new Map<string, number>();
      for (const e of events) {
        if (e.attackCategory !== 'Benign') {
          epMap.set(e.uri, (epMap.get(e.uri) || 0) + 1);
        }
      }
      return Array.from(epMap.entries())
        .map(([uri, count]) => ({ uri, count }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 5);
    }, [events]);

    return (
      <div className="space-y-6">
        {/* 1. Metric Overview Cards */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <MetricCard
            icon={<Activity className="w-4 h-4" />}
            label="Total Requests"
            value={String(totalCount)}
            isLoading={isLoading}
            footer={<span className="truncate">{uniqueIps} unique source IPs correlated</span>}
          />

          <MetricCard
            icon={<ShieldCheck className="w-4 h-4" />}
            iconClassName="text-red-400"
            label="Blocked Attacks"
            labelClassName="text-red-400"
            value={String(blockedCount)}
            isLoading={isLoading}
            footer={
              <span className="text-red-400">
                {totalCount > 0 ? ((blockedCount / totalCount) * 100).toFixed(1) : 0}% Mitigated at Edge
              </span>
            }
          />

          <MetricCard
            icon={<Crosshair className="w-4 h-4" />}
            iconClassName="text-amber-500"
            label="Unique Attacking IPs"
            value={String(activeAttackerIps)}
            isLoading={isLoading}
            footer={<span>{ipProfiles.length} total correlated IP profiles</span>}
          />

          <MetricCard
            icon={<Radar className="w-4 h-4" />}
            iconClassName="text-amber-500"
            label="System Risk Score"
            labelClassName="text-amber-500"
            value={`${systemRiskScore}/10`}
            isLoading={isLoading}
            accentClassName="border-l-4 border-l-amber-500"
            footer={
              <span className="text-amber-400 truncate">
                {topCategory
                  ? `Top vector: ${topCategory} • ${criticalCount} Critical, ${highCount} High`
                  : 'No attack activity recorded'}
              </span>
            }
          />
        </div>

        {/* 2. Main Attack Volume Timeline & OWASP Vector Donut */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Time-Series Area Chart (Col 8) */}
          <Card className="lg:col-span-8 flex flex-col space-y-4">
            <CardHeader>
              <CardTitle icon={<TrendingUp className="w-5 h-5 text-blue-500" />}>
                Attack Timeline
              </CardTitle>
            </CardHeader>

            <div
              className="h-64 w-full pt-2"
              role="img"
              aria-label="Attack timeline chart grouped by attack category per 15-minute bucket"
            >
              {isLoading ? (
                <Skeleton className="h-full w-full" />
              ) : timelineData.length === 0 ? (
                <EmptyState
                  title="No attack volume to display"
                  description="Ingest or simulate WAF log events to populate the attack timeline."
                />
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={timelineData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                    <defs>
                      {ATTACK_CATEGORIES.map((cat) => (
                        <linearGradient
                          key={`grad-${cat}`}
                          id={`grad-${cat}`}
                          x1="0"
                          y1="0"
                          x2="0"
                          y2="1"
                        >
                          <stop offset="5%" stopColor={CATEGORY_HEX[cat]} stopOpacity={0.8} />
                          <stop offset="95%" stopColor={CATEGORY_HEX[cat]} stopOpacity={0.0} />
                        </linearGradient>
                      ))}
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="#27272a" opacity={0.6} />
                    <XAxis dataKey="time" stroke="#a1a1aa" fontSize={12} tickLine={false} />
                    <YAxis stroke="#a1a1aa" fontSize={12} tickLine={false} />
                    <Tooltip contentStyle={TOOLTIP_STYLE} />
                    {ATTACK_CATEGORIES.map((cat) => (
                      <Area
                        key={cat}
                        type="monotone"
                        dataKey={cat}
                        stackId="1"
                        stroke={CATEGORY_HEX[cat]}
                        fill={`url(#grad-${cat})`}
                      />
                    ))}
                  </AreaChart>
                </ResponsiveContainer>
              )}
            </div>

            <div className="flex flex-wrap gap-4 text-xs uppercase font-mono text-gray-300 font-semibold">
              {ATTACK_CATEGORIES.map((cat) => (
                <span key={cat} className="flex items-center gap-1.5">
                  <span className="w-2.5 h-2.5 rounded" style={{ backgroundColor: CATEGORY_HEX[cat] }} />
                  {cat === 'Path Traversal' ? 'PATH' : cat === 'Command Injection' ? 'RCE' : cat}
                </span>
              ))}
            </div>
          </Card>

          {/* OWASP Category Breakdown Donut (Col 4) */}
          <Card className="lg:col-span-4 flex flex-col justify-between space-y-4">
            <CardHeader>
              <CardTitle icon={<ShieldAlert className="w-5 h-5 text-red-500" />}>
                Category Breakdown
              </CardTitle>
            </CardHeader>

            <div
              className="h-48 w-full relative flex items-center justify-center"
              role="img"
              aria-label="Donut chart of attack categories and their event counts"
            >
              {isLoading ? (
                <Skeleton className="h-40 w-40 rounded-full" />
              ) : categoryData.length === 0 ? (
                <EmptyState
                  title="No attack categories"
                  description="No flagged OWASP attack vectors detected in the current dataset."
                />
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={categoryData}
                      cx="50%"
                      cy="50%"
                      innerRadius={48}
                      outerRadius={72}
                      paddingAngle={4}
                      dataKey="value"
                    >
                      {categoryData.map((entry) => (
                        <Cell key={entry.name} fill={CATEGORY_HEX[entry.name] || '#71717a'} />
                      ))}
                    </Pie>
                    <Tooltip contentStyle={TOOLTIP_STYLE} />
                  </PieChart>
                </ResponsiveContainer>
              )}
            </div>

            <div className="grid grid-cols-2 gap-2 text-xs font-mono">
              {categoryData.length === 0 ? (
                <p className="col-span-full text-center text-xs text-gray-500">
                  No category data available.
                </p>
              ) : (
                categoryData.map((item) => (
                  <div
                    key={item.name}
                    className="flex items-center justify-between p-2 bg-surface-2 rounded-lg border border-gray-800"
                  >
                    <div className="flex items-center gap-2 truncate">
                      <span
                        className="w-2.5 h-2.5 rounded-full inline-block shrink-0"
                        style={{ backgroundColor: CATEGORY_HEX[item.name] || '#71717a' }}
                      />
                      <span className="text-gray-200 font-medium truncate">{item.name}</span>
                    </div>
                    <span className="text-gray-100 font-bold ml-1.5 text-sm tabular-nums">
                      {item.value}
                    </span>
                  </div>
                ))
              )}
            </div>
          </Card>
        </div>

        {/* 3. Top Attacker IPs Bar & Top Rules / Endpoints */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Top Attacker IPs */}
          <Card className="space-y-4">
            <CardHeader>
              <CardTitle icon={<Crosshair className="w-5 h-5 text-amber-500" />}>
                Top Attacking IP Sources
              </CardTitle>
              <button
                onClick={() => onNavigateTab('ips')}
                className="text-xs sm:text-sm text-blue-400 hover:underline flex items-center gap-1 font-mono font-semibold"
              >
                View Directory <ArrowRight className="w-4 h-4" />
              </button>
            </CardHeader>

            <div
              className="h-52 w-full"
              role="img"
              aria-label="Bar chart of the top attacking IP addresses by attack attempt count"
            >
              {isLoading ? (
                <Skeleton className="h-full w-full" />
              ) : topIpsData.length === 0 ? (
                <EmptyState
                  title="No attacker IP data"
                  description="Correlated IP threat profiles will appear here as events are ingested."
                />
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={topIpsData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#27272a" opacity={0.6} />
                    <XAxis dataKey="ip" stroke="#a1a1aa" fontSize={11} tickLine={false} />
                    <YAxis stroke="#a1a1aa" fontSize={12} tickLine={false} />
                    <Tooltip contentStyle={TOOLTIP_STYLE} />
                    <Bar dataKey="attacks" fill="#3b82f6" radius={[4, 4, 0, 0]} name="Attack Attempts" />
                  </BarChart>
                </ResponsiveContainer>
              )}
            </div>

            <div className="divide-y divide-gray-800/80">
              {topIpsData.slice(0, 3).map((ip) => (
                <div
                  key={ip.ip}
                  role="button"
                  tabIndex={0}
                  aria-label={`Filter the log stream by IP ${ip.ip}`}
                  onClick={() => onSelectIp(ip.ip)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      onSelectIp(ip.ip);
                    }
                  }}
                  className="py-2.5 flex items-center justify-between text-sm font-mono cursor-pointer hover:bg-gray-800/40 px-2.5 rounded-lg transition-colors focus-visible:bg-gray-800/60"
                >
                  <div className="flex items-center gap-2.5 text-blue-400 font-bold">
                    <span>{ip.ip}</span>
                    <span className="text-xs text-gray-400 font-sans font-normal">({ip.country})</span>
                  </div>
                  <div className="flex items-center gap-3">
                    <span className="text-gray-200">{ip.attacks} attacks</span>
                    <span className="bg-red-900/40 text-red-300 border border-red-700 font-bold text-xs px-2.5 py-0.5 rounded-md">
                      Risk {ip.risk}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </Card>

          {/* Top Triggered WAF Rules & Endpoints */}
          <Card className="space-y-5">
            <div>
              <CardHeader>
                <CardTitle icon={<FileCode className="w-5 h-5 text-blue-400" />}>
                  Top Triggered WAF Rules
                </CardTitle>
              </CardHeader>
              <div className="space-y-2 mt-3">
                {isLoading ? (
                  <>
                    <Skeleton className="h-12 w-full" />
                    <Skeleton className="h-12 w-full" />
                    <Skeleton className="h-12 w-full" />
                  </>
                ) : topRules.length === 0 ? (
                  <EmptyState
                    title="No rules triggered"
                    description="Matched WAF core rules will be listed here once attacks are detected."
                  />
                ) : (
                  topRules.map((rule) => (
                    <div
                      key={rule.id}
                      className="p-3 bg-surface-2 border border-gray-800 rounded-lg flex items-center justify-between gap-3 text-sm font-mono"
                    >
                      <div className="flex items-center gap-2.5 min-w-0">
                        <span className="bg-gray-800 text-blue-400 px-2 py-0.5 rounded text-xs font-bold border border-gray-700">
                          [{rule.id}]
                        </span>
                        <span className="text-gray-200 truncate font-medium" title={rule.msg}>
                          {rule.msg}
                        </span>
                      </div>
                      <span className="bg-red-900/40 text-red-300 font-bold px-2.5 py-0.5 rounded border border-red-800/60 text-xs shrink-0 tabular-nums">
                        {rule.count} hits
                      </span>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div>
              <CardHeader>
                <CardTitle icon={<Globe className="w-5 h-5 text-gray-300" />}>
                  Top Targeted Endpoints
                </CardTitle>
              </CardHeader>
              <div className="space-y-2 mt-3">
                {isLoading ? (
                  <>
                    <Skeleton className="h-10 w-full" />
                    <Skeleton className="h-10 w-full" />
                  </>
                ) : topEndpoints.length === 0 ? (
                  <EmptyState
                    title="No targeted endpoints"
                    description="Endpoints under attack will be listed here once events are ingested."
                  />
                ) : (
                  topEndpoints.map((ep) => (
                    <div
                      key={ep.uri}
                      className="p-2.5 bg-surface-2 border border-gray-800 rounded-lg flex items-center justify-between gap-3 text-sm font-mono"
                    >
                      <span className="text-amber-300 truncate font-medium">{ep.uri}</span>
                      <span className="text-gray-400 shrink-0 font-medium tabular-nums">
                        {ep.count} attacks
                      </span>
                    </div>
                  ))
                )}
              </div>
            </div>
          </Card>
        </div>

        {/* 4. Active SOC Triage Alert Banner */}
        <div className="bg-blue-600/10 border border-blue-600/30 rounded-xl p-5 shadow-sm space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-base font-bold text-blue-400 uppercase tracking-widest font-mono flex items-center gap-2">
              <AlertTriangle className="w-5 h-5 text-blue-400" />
              Alert Notification Stream
            </h3>
            <button
              onClick={() => onNavigateTab('alerts')}
              className="text-xs sm:text-sm bg-blue-600/20 text-blue-300 border border-blue-600/50 px-3.5 py-1.5 rounded-lg font-mono font-semibold hover:bg-blue-600/35 transition-all"
            >
              Manage Rules & Queue
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-1">
            {isLoading ? (
              <>
                <Skeleton className="h-28 w-full" />
                <Skeleton className="h-28 w-full" />
                <Skeleton className="h-28 w-full" />
              </>
            ) : alerts.length === 0 ? (
              <p className="col-span-full text-center text-xs text-gray-400 font-mono p-6">
                No alerts currently triggered in the SOC triage queue.
              </p>
            ) : (
              alerts.slice(0, 3).map((alert) => (
                <div
                  key={alert.id}
                  className="p-3.5 bg-surface-2 border border-gray-800 rounded-lg space-y-2 text-sm font-mono"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-gray-100 truncate">{alert.ruleName}</span>
                    <span className="bg-red-900/40 text-red-300 text-xs px-2 py-0.5 rounded font-bold uppercase">
                      {alert.severity}
                    </span>
                  </div>
                  <p className="text-gray-300 text-xs line-clamp-2 leading-relaxed font-sans">
                    {alert.message}
                  </p>
                  <div className="flex items-center justify-between text-xs text-gray-400 pt-1.5 border-t border-gray-800/80">
                    <span>
                      IP: <strong className="text-blue-300">{alert.clientIp}</strong>
                    </span>
                    <span>{new Date(alert.triggeredAt).toLocaleTimeString()}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    );
  }
);
