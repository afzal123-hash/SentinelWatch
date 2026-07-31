import type { BadgeTone } from '../components/ui/Badge';

/**
 * Hex colors used by chart series (Recharts). Single source of truth shared
 * across DashboardOverview and any other chart surfaces.
 */
export const CATEGORY_HEX: Record<string, string> = {
  SQLi: '#ef4444',
  XSS: '#60a5fa',
  'Path Traversal': '#f59e0b',
  SSRF: '#ec4899',
  'Command Injection': '#dc2626',
  'Scanner / Bot': '#a855f7',
  Benign: '#10b981',
};

export const CATEGORY_TONE: Record<string, BadgeTone> = {
  SQLi: 'red',
  XSS: 'blue',
  'Path Traversal': 'amber',
  SSRF: 'pink',
  'Command Injection': 'redDark',
  'Scanner / Bot': 'purple',
  Benign: 'green',
};

export const SEVERITY_TONE: Record<string, BadgeTone> = {
  CRITICAL: 'red',
  HIGH: 'amber',
  MEDIUM: 'blue',
  LOW: 'gray',
  BENIGN: 'green',
};

export const ALERT_STATUS_TONE: Record<string, BadgeTone> = {
  NEW: 'red',
  INVESTIGATING: 'amber',
  RESOLVED: 'green',
  FALSE_POSITIVE: 'gray',
};

export const IP_STATUS_TONE: Record<string, BadgeTone> = {
  ACTIVE_ATTACKER: 'red',
  BLOCKED: 'redDark',
  INVESTIGATING: 'amber',
  WHITELISTED: 'green',
};
