/**
 * Compact display formatters for dense SOC tables while preserving full values for tooltips and inspectors.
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

export function getLocalTimezoneLabel(): string {
  try {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
    if (tz === 'Asia/Kolkata' || tz === 'Asia/Calcutta' || new Date().getTimezoneOffset() === -330) {
      return 'IST';
    }
    const parts = new Intl.DateTimeFormat('en-US', { timeZoneName: 'short' }).formatToParts(new Date());
    return parts.find(p => p.type === 'timeZoneName')?.value || 'Local';
  } catch {
    return 'Local';
  }
}

function parseTimestamp(ts: string): Date | null {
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
  const hh = String(d.getHours()).padStart(2, '0');
  const min = String(d.getMinutes()).padStart(2, '0');
  if (!includeSeconds) {
    return `${hh}:${min}`;
  }
  const ss = String(d.getSeconds()).padStart(2, '0');
  return `${hh}:${min}:${ss}`;
}

export function formatLocalTimestamp(ts: string | null | undefined): string {
  if (!ts) return '';
  if (/^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+\S+$/i.test(ts) && !/\bUTC$/i.test(ts)) {
    return ts;
  }
  const d = parseTimestamp(ts);
  if (!d) return ts;
  return `${formatLocalDatePart(d)} ${formatLocalTimePart(d, true)} ${getLocalTimezoneLabel()}`;
}

export function formatLocalTimeOnly(input: string | Date): string {
  if (typeof input === 'string' && /^\d{2}:\d{2}:\d{2}\s+\S+$/i.test(input) && !/\bUTC$/i.test(input)) {
    return input;
  }
  const d = input instanceof Date ? input : parseTimestamp(input);
  if (!d) return typeof input === 'string' ? input : '';
  return `${formatLocalTimePart(d, true)} ${getLocalTimezoneLabel()}`;
}

export function formatUtcTimestamp(ts: string | null | undefined): string {
  return formatLocalTimestamp(ts);
}

export function formatCompactTimestamp(ts: string): string {
  const normalized = formatLocalTimestamp(ts);
  const match = normalized.match(/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2})(?::\d{2})?(?:\s+\S+)?$/i);
  return match ? match[1] : normalized;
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
