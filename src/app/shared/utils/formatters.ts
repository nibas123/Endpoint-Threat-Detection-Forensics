/**
 * Browser-local date/time and compact display formatters for ARGUS SOC views.
 */
export function formatOsShort(os: string): string {
  return os
    .replace(/\s*\(Build[^)]*\)/gi, '')
    .replace(/\s*\b(21H2|22H2|23H2|24H2)\b/gi, '')
    .replace(/\s+Datacenter\b/gi, '')
    .replace('Windows 11 Enterprise', 'Win 11 Ent')
    .replace('Windows 11 Pro', 'Win 11 Pro')
    .replace('Windows 10 Enterprise', 'Win 10 Ent')
    .replace('Windows 10 Pro', 'Win 10 Pro')
    .replace('Windows Server 2022', 'Win Srv 2022')
    .replace('Windows Server 2019', 'Win Srv 2019')
    .trim();
}

export function parseTimestamp(ts: string): Date | null {
  if (!ts) return null;
  const utcSpaceMatch = ts.match(/^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})\s+UTC$/i);
  if (utcSpaceMatch) {
    const parsed = new Date(`${utcSpaceMatch[1]}T${utcSpaceMatch[2]}Z`);
    return Number.isNaN(parsed.getTime()) ? null : parsed;
  }
  const timeOnlyUtcMatch = ts.match(/^(\d{2}:\d{2}:\d{2})\s+UTC$/i);
  if (timeOnlyUtcMatch) {
    const todayUtc = new Date().toISOString().slice(0, 10);
    const parsed = new Date(`${todayUtc}T${timeOnlyUtcMatch[1]}Z`);
    return Number.isNaN(parsed.getTime()) ? null : parsed;
  }
  const bareTimeMatch = ts.match(/^(\d{2}):(\d{2}):(\d{2})$/);
  if (bareTimeMatch) {
    const d = new Date();
    d.setHours(Number(bareTimeMatch[1]), Number(bareTimeMatch[2]), Number(bareTimeMatch[3]), 0);
    return d;
  }
  const parsed = new Date(ts);
  return Number.isNaN(parsed.getTime()) ? null : parsed;
}

export function formatLocalDatePart(d: Date): string {
  const yyyy = d.getFullYear();
  const mm = String(d.getMonth() + 1).padStart(2, '0');
  const dd = String(d.getDate()).padStart(2, '0');
  return `${yyyy}-${mm}-${dd}`;
}

export function formatLocalTimePart(d: Date, includeSeconds = true): string {
  return d.toLocaleTimeString(undefined, {
    hour: '2-digit',
    minute: '2-digit',
    ...(includeSeconds ? { second: '2-digit' } : {})
  });
}

export function formatLocalTimestamp(ts: string | null | undefined): string {
  if (!ts) return '';
  const d = parseTimestamp(ts);
  if (!d) return ts;
  return d.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit'
  });
}

export function formatLocalTimeOnly(input: string | Date): string {
  const d = input instanceof Date ? input : parseTimestamp(input);
  if (!d) return typeof input === 'string' ? input : '';
  return d.toLocaleTimeString(undefined, {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit'
  });
}

export function formatUtcTimestamp(ts: string | null | undefined): string {
  return formatLocalTimestamp(ts);
}

export function formatCompactTimestamp(ts: string): string {
  const d = parseTimestamp(ts);
  if (!d) return ts;
  return d.toLocaleString(undefined, {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit'
  });
}

export function isTodayLocal(ts: string): boolean {
  const d = parseTimestamp(ts);
  if (!d) return false;
  return formatLocalDatePart(d) === formatLocalDatePart(new Date());
}

export function formatRelativeTime(ts: string | null | undefined): string {
  if (!ts) return 'Just now';
  if (/ago|just now/i.test(ts)) return ts;
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  const diffSec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
  if (diffSec < 15) return 'Just now';
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  return `${Math.floor(diffHr / 24)}d ago`;
}

export function formatLogSourceShort(source: string): string {
  return source
    .replace('Microsoft-Windows-Sysmon/Operational', 'Sysmon')
    .replace('Microsoft-Windows-PowerShell/Operational', 'PowerShell')
    .replace('Microsoft-Windows-Security-Auditing', 'Win Security')
    .replace('Microsoft-Windows-Sysmon', 'Sysmon')
    .replace('EventID:', 'EID');
}
