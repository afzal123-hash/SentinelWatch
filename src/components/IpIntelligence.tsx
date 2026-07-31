import React, { useEffect, useState } from 'react';
import { Crosshair, ExternalLink } from 'lucide-react';
import { IpProfile } from '../types';
import { usePagination } from '../hooks/usePagination';
import { Badge } from './ui/Badge';
import { EmptyState } from './ui/EmptyState';
import { Card } from './ui/Card';
import { Pagination } from './ui/Pagination';
import { Skeleton } from './ui/Skeleton';
import { SearchInput } from './ui/SearchInput';
import { FilterSelect } from './ui/FilterSelect';
import { IP_STATUS_TONE } from '../utils/colorMeta';

interface IpIntelligenceProps {
  profiles: IpProfile[];
  isLoading?: boolean;
  onUpdateIpStatus: (ip: string, status: IpProfile['status']) => void;
  onFilterByIp: (ip: string) => void;
}

const STATUS_OPTIONS = [
  { value: 'ALL', label: 'All Statuses' },
  { value: 'ACTIVE_ATTACKER', label: 'ACTIVE ATTACKER' },
  { value: 'BLOCKED', label: 'BLOCKED' },
  { value: 'INVESTIGATING', label: 'INVESTIGATING' },
  { value: 'WHITELISTED', label: 'WHITELISTED' },
];

const IpCard: React.FC<{
  profile: IpProfile;
  onUpdateIpStatus: (ip: string, status: IpProfile['status']) => void;
  onFilterByIp: (ip: string) => void;
}> = React.memo(({ profile: p, onUpdateIpStatus, onFilterByIp }) => (
  <Card className="space-y-4 flex flex-col justify-between hover:border-gray-700 transition-all">
    <div className="space-y-3">
      {/* IP & Status Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <span className="font-bold text-base text-blue-400">{p.ip}</span>
          <span className="text-xs text-gray-400 font-sans font-medium">({p.countryCode})</span>
        </div>

        <Badge tone={IP_STATUS_TONE[p.status] || 'neutral'}>{p.status}</Badge>
      </div>

      {/* Location & Network Metadata */}
      <div className="text-xs sm:text-sm text-gray-300 space-y-1.5 bg-bg p-3 rounded-lg border border-gray-800">
        <div className="flex justify-between">
          <span className="text-gray-400 font-medium">Location:</span>
          <span className="text-gray-100 font-semibold">
            {p.city}, {p.country}
          </span>
        </div>
        <div className="flex justify-between">
          <span className="text-gray-400 font-medium">ISP / ASN:</span>
          <span className="text-gray-100 truncate max-w-[180px] font-semibold" title={p.isp}>
            {p.isp} ({p.asn})
          </span>
        </div>
        <div className="flex justify-between">
          <span className="text-gray-400 font-medium">First / Last Seen:</span>
          <span className="text-gray-300 font-mono text-xs">
            {new Date(p.lastSeen).toLocaleTimeString()}
          </span>
        </div>
      </div>

      {/* Risk Score & Attack Metrics */}
      <div className="grid grid-cols-3 gap-2.5 text-center text-xs">
        <div className="bg-bg p-2.5 rounded-lg border border-gray-800">
          <span className="text-xs text-gray-400 block uppercase font-medium">Risk Score</span>
          <span className="font-bold text-red-400 text-base tabular-nums">{p.riskScore}/100</span>
        </div>
        <div className="bg-bg p-2.5 rounded-lg border border-gray-800">
          <span className="text-xs text-gray-400 block uppercase font-medium">Attacks</span>
          <span className="font-bold text-amber-400 text-base tabular-nums">{p.attackCount}</span>
        </div>
        <div className="bg-bg p-2.5 rounded-lg border border-gray-800">
          <span className="text-xs text-gray-400 block uppercase font-medium">Mitigated</span>
          <span className="font-bold text-green-400 text-base tabular-nums">{p.blockedRequests}</span>
        </div>
      </div>

      {/* Threat Tags */}
      <div className="flex flex-wrap gap-1.5 pt-1">
        {p.threatTags.map((tag) => (
          <span
            key={tag}
            className="px-2.5 py-1 bg-bg text-gray-300 border border-gray-700 rounded-md text-xs font-medium"
          >
            {tag}
          </span>
        ))}
      </div>
    </div>

    {/* Action Controls */}
    <div className="pt-3 border-t border-gray-800 flex items-center justify-between gap-2">
      <button
        onClick={() => onFilterByIp(p.ip)}
        className="text-xs sm:text-sm text-blue-400 hover:underline flex items-center gap-1 font-bold"
      >
        View Logs <ExternalLink className="w-3.5 h-3.5" />
      </button>

      <div className="flex items-center gap-2">
        {p.status !== 'BLOCKED' && (
          <button
            onClick={() => onUpdateIpStatus(p.ip, 'BLOCKED')}
            className="px-3 py-1.5 bg-red-950 text-red-200 border border-red-700 hover:bg-red-900/60 rounded-md text-xs font-bold transition-all"
          >
            BLOCK IP
          </button>
        )}
        {p.status !== 'WHITELISTED' && (
          <button
            onClick={() => onUpdateIpStatus(p.ip, 'WHITELISTED')}
            className="px-3 py-1.5 bg-gray-800 text-gray-200 border border-gray-700 hover:bg-gray-700 rounded-md text-xs font-bold transition-all"
          >
            Allow
          </button>
        )}
      </div>
    </div>
  </Card>
));

export const IpIntelligence: React.FC<IpIntelligenceProps> = ({
  profiles,
  isLoading = false,
  onUpdateIpStatus,
  onFilterByIp,
}) => {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<string>('ALL');

  const filteredProfiles = profiles.filter((p) => {
    const matchesSearch =
      p.ip.toLowerCase().includes(search.toLowerCase()) ||
      p.country.toLowerCase().includes(search.toLowerCase()) ||
      p.isp.toLowerCase().includes(search.toLowerCase()) ||
      p.threatTags.some((t) => t.toLowerCase().includes(search.toLowerCase()));

    const matchesStatus = statusFilter === 'ALL' || p.status === statusFilter;

    return matchesSearch && matchesStatus;
  });

  const { page, setPage, pageSize, setPageSize, pageCount, slice } = usePagination(
    filteredProfiles.length,
    12
  );
  const pageProfiles = slice(filteredProfiles);

  useEffect(() => {
    setPage(1);
  }, [search, statusFilter, setPage]);

  return (
    <div className="space-y-6 font-mono">
      {/* Search & Filter Header Bar */}
      <div className="bg-surface border border-gray-800 rounded-xl p-5 space-y-3">
        <div className="flex flex-col sm:flex-row items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-bold text-white flex items-center gap-2">
              <Crosshair className="w-5 h-5 text-amber-500" />
              IP Threat Intelligence Directory
            </h2>
            <p className="text-sm text-gray-300 font-sans mt-0.5">
              Correlation and risk assessment of unique source IP addresses across WAF events
            </p>
          </div>

          <div className="flex items-end gap-3 w-full sm:w-auto">
            <SearchInput
              label="Search IP profiles"
              placeholder="Search IP, ISP, country, tag..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="flex-1 sm:w-72"
            />
            <FilterSelect
              label="Status"
              options={STATUS_OPTIONS}
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="w-40 shrink-0"
            />
          </div>
        </div>

        <div className="text-xs text-gray-500 font-mono" aria-live="polite">
          {filteredProfiles.length === profiles.length
            ? `${profiles.length} correlated IP profiles`
            : `${filteredProfiles.length} of ${profiles.length} profiles match`}
        </div>
      </div>

      {/* IP Profile Cards Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
        {isLoading ? (
          Array.from({ length: 6 }).map((_, i) => (
            <Card key={`ip-skeleton-${i}`} className="space-y-3">
              <div className="flex items-center justify-between">
                <Skeleton className="h-5 w-36" />
                <Skeleton className="h-5 w-24 rounded-full" />
              </div>
              <Skeleton className="h-20 w-full" />
              <div className="grid grid-cols-3 gap-2.5">
                <Skeleton className="h-14 w-full" />
                <Skeleton className="h-14 w-full" />
                <Skeleton className="h-14 w-full" />
              </div>
              <div className="flex gap-1.5 pt-1">
                <Skeleton className="h-6 w-20 rounded-md" />
                <Skeleton className="h-6 w-20 rounded-md" />
                <Skeleton className="h-6 w-20 rounded-md" />
              </div>
            </Card>
          ))
        ) : filteredProfiles.length === 0 ? (
          <div className="col-span-full bg-surface border border-gray-800 rounded-xl">
            <EmptyState
              icon={<Crosshair className="w-6 h-6" />}
              title="No IP threat profiles match"
              description="Clear the search or status filter, or ingest more WAF log events to build new IP profiles."
            />
          </div>
        ) : (
          pageProfiles.map((p) => (
            <IpCard
              key={p.ip}
              profile={p}
              onUpdateIpStatus={onUpdateIpStatus}
              onFilterByIp={onFilterByIp}
            />
          ))
        )}
      </div>

      {!isLoading && filteredProfiles.length > 0 && (
        <Pagination
          page={page}
          pageCount={pageCount}
          totalItems={filteredProfiles.length}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
          itemLabel="IP profiles"
        />
      )}
    </div>
  );
};
