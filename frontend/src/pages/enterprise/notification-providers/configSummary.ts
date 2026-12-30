// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A provider's `config_summary` as the page shows it. The backend stores a webhook URL encrypted and summarizes a
 * `*url` value as its first 25 characters plus "…", so an encrypted one reads as the start of a Fernet token
 * ("gAAAAAB…"), meaningless to the reader (item 31). Such a value is shown as the mask the backend uses for
 * secrets, "••••••••", which an edit may send back unchanged: the backend keeps the stored value for either mask.
 */
export const MASK = '••••••••';
// Every Fernet token starts with its version byte 0x80 and a timestamp, "gAAAAA" in base64url.
const FERNET_START = /^gAAAAA[A-Za-z0-9_=-]*…?$/;

export function summaryForDisplay(summary: Record<string, unknown> | null | undefined): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(summary ?? {})) {
    out[key] = typeof value === 'string' && FERNET_START.test(value) ? MASK : value;
  }
  return out;
}
