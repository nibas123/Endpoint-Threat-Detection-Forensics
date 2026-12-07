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

export function formatCompactTimestamp(ts: string): string {
  // Trim trailing seconds and UTC suffix for dense table columns while retaining full timestamp on hover
  const match = ts.match(/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2})(?::\d{2})?(?:\s+UTC)?$/i);
  return match ? match[1] : ts;
}

export function formatLogSourceShort(source: string): string {
  return source
    .replace('Microsoft-Windows-Sysmon/Operational', 'Sysmon')
    .replace('Microsoft-Windows-PowerShell/Operational', 'PowerShell')
    .replace('Microsoft-Windows-Security-Auditing', 'Win Security')
    .replace('Microsoft-Windows-Sysmon', 'Sysmon')
    .replace('EventID:', 'EID');
}
