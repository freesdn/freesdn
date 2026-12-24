// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

const TIMEZONES = [
  'UTC',
  // Americas
  'America/New_York', 'America/Chicago', 'America/Denver', 'America/Los_Angeles',
  'America/Anchorage', 'America/Phoenix', 'America/Toronto', 'America/Vancouver',
  'America/Mexico_City', 'America/Bogota', 'America/Lima', 'America/Santiago',
  'America/Sao_Paulo', 'America/Buenos_Aires', 'Pacific/Honolulu',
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

/** The time zones to choose from. One in use that the short list lacks (typed, or the browser's own) comes first. */
export function timezoneChoices(...inUse: Array<string | null | undefined>): string[] {
  return Array.from(new Set([...inUse.filter((zone): zone is string => !!zone && !TIMEZONES.includes(zone)), ...TIMEZONES]));
}
