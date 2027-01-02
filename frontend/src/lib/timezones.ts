// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

const TIMEZONES = [
  'UTC',
  // Americas
  'America/New_York', 'America/Chicago', 'America/Denver', 'America/Los_Angeles',
  'America/Anchorage', 'America/Phoenix', 'America/Toronto', 'America/Vancouver',
  'America/Mexico_City', 'America/Bogota', 'America/Lima', 'America/Santiago',
  'America/Sao_Paulo', 'America/Argentina/Buenos_Aires', 'Pacific/Honolulu',
  // Europe
  'Europe/London', 'Europe/Paris', 'Europe/Berlin', 'Europe/Madrid',
  'Europe/Rome', 'Europe/Amsterdam', 'Europe/Zurich', 'Europe/Stockholm',
  'Europe/Warsaw', 'Europe/Bucharest', 'Europe/Athens', 'Europe/Moscow',
  'Europe/Istanbul',
  // Middle East
  'Asia/Dubai', 'Asia/Riyadh', 'Asia/Tehran', 'Asia/Jerusalem',
  // Asia
  'Asia/Kolkata', 'Asia/Karachi', 'Asia/Dhaka', 'Asia/Bangkok',
  'Asia/Jakarta', 'Asia/Singapore', 'Asia/Hong_Kong', 'Asia/Shanghai',
  'Asia/Taipei', 'Asia/Seoul', 'Asia/Tokyo', 'Asia/Manila',
  // Oceania
  'Australia/Perth', 'Australia/Adelaide', 'Australia/Sydney',
  'Australia/Brisbane', 'Pacific/Auckland', 'Pacific/Fiji',
  // Africa
  'Africa/Cairo', 'Africa/Lagos', 'Africa/Johannesburg',
  'Africa/Nairobi', 'Africa/Casablanca',
];

/** Browsers still call these zones by their old names. The server knows both; people look for the present one. */
const PRESENT_NAME: Record<string, string> = {
  'Africa/Asmera': 'Africa/Asmara', 'America/Buenos_Aires': 'America/Argentina/Buenos_Aires', 'America/Catamarca': 'America/Argentina/Catamarca',
  'America/Cordoba': 'America/Argentina/Cordoba', 'America/Jujuy': 'America/Argentina/Jujuy', 'America/Mendoza': 'America/Argentina/Mendoza',
  'America/Coral_Harbour': 'America/Atikokan', 'America/Godthab': 'America/Nuuk', 'America/Indianapolis': 'America/Indiana/Indianapolis',
  'America/Louisville': 'America/Kentucky/Louisville', 'Asia/Calcutta': 'Asia/Kolkata', 'Asia/Katmandu': 'Asia/Kathmandu', 'Asia/Rangoon': 'Asia/Yangon',
  'Asia/Saigon': 'Asia/Ho_Chi_Minh', 'Atlantic/Faeroe': 'Atlantic/Faroe', 'Europe/Kiev': 'Europe/Kyiv', 'Pacific/Enderbury': 'Pacific/Kanton',
  'Pacific/Ponape': 'Pacific/Pohnpei', 'Pacific/Truk': 'Pacific/Chuuk',
};
type WithZones = typeof Intl & { supportedValuesOf?: (key: 'timeZone') => string[] };
const present = (zone: string): string => PRESENT_NAME[zone] ?? zone;

/** The time zone this browser is set to. */
export const browserZone = (): string => present(Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC');

/**
 * The time zones to choose from: first one in use that the short list lacks (typed, or the browser's own), then the
 * short list, then all others. With the short list alone nobody in New York could choose Kathmandu.
 */
export function timezoneChoices(...inUse: Array<string | null | undefined>): string[] {
  const others = (Intl as WithZones).supportedValuesOf?.('timeZone').map(present).sort() ?? [];
  return Array.from(new Set([...inUse.filter((zone): zone is string => !!zone && !TIMEZONES.includes(zone)), ...TIMEZONES, ...others]));
}
