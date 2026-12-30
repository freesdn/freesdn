// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { clsx, type ClassValue } from 'clsx';
import i18next from 'i18next';
import { twMerge } from 'tailwind-merge';
import { relativeTimeOrNever } from '@/lib/relativeTime';
import { formatSpan } from '@/lib/duration';
import { formatDecimal } from '@/lib/number';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

/** "5m ago" in the reader's language; "Never" with no time (lib/relativeTime.ts). */
/**
 * A copy of a form with spaces trimmed from both ends of every text value, so a field holding only spaces counts as
 * empty and " 101" is not sent as an extension number. Secrets (keys naming a password, secret, PIN or key) are left
 * exactly as typed: a key is secret when one of its words (split at "_" and at capitals) is one of SECRET_WORDS, so
 * `voicemail_pin` and `vmPassword` are kept but `mac_mapping` is trimmed.
 */
const SECRET_WORDS = new Set(['password', 'passwd', 'pass', 'passphrase', 'secret', 'pin', 'psk', 'key', 'token']);

function isSecretKey(key: string): boolean {
  return key.replace(/([a-z\d])([A-Z])/g, '$1_$2').toLowerCase().split(/[_\W]+/).some((w) => SECRET_WORDS.has(w));
}

export function trimFormText<T extends object>(form: T): T {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(form)) {
    out[k] = typeof v === 'string' && !isSecretKey(k) ? v.trim() : v;
  }
  return out as T;
}

/** True when a required text field holds nothing but spaces (or nothing). */
export function isBlank(value: unknown): boolean {
  return !String(value ?? '').trim();
}

export function formatRelativeTime(dateStr: string | null | undefined): string {
  return relativeTimeOrNever(dateStr);
}

export function formatUptime(seconds: number | null | undefined): string {
  if (seconds == null) return i18next.t('common:Value.notAvailable');
  return formatSpan(seconds);
}

export function formatWatts(watts: number | null | undefined): string {
  if (watts == null) return i18next.t('common:Value.notAvailable');
  return `${formatDecimal(watts, 1)} W`;
}

/**
 * SECURITY: Validate a URL for safe use in `<a href>` / `window.open()`.
 * Blocks `javascript:`, `data:`, `vbscript:`, `file:`, etc. injected via API
 * responses or user input. Allows only http(s) and relative-path URLs.
 *
 * Returns the original URL if safe, or `null` if not. Callers should treat
 * `null` as "do not navigate".
 */
export function safeExternalUrl(url: string | null | undefined): string | null {
  if (!url) return null;
  const trimmed = String(url).trim();
  if (!trimmed) return null;
  // Allow same-origin / relative URLs (no scheme)
  if (trimmed.startsWith('/') || trimmed.startsWith('#') || trimmed.startsWith('?')) {
    return trimmed;
  }
  try {
    const parsed = new URL(trimmed, window.location.origin);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return trimmed;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * SECURITY: Open a URL in a new tab with `noopener,noreferrer` and only if
 * the URL passes `safeExternalUrl()`. Use this instead of `window.open(url, '_blank')`
 * whenever the URL comes from user input or API data.
 */
export function safeOpen(url: string | null | undefined, features = 'noopener,noreferrer'): void {
  const safe = safeExternalUrl(url);
  if (safe) {
    window.open(safe, '_blank', features);
  }
}
