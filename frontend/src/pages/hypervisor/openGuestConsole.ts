// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { hostUrl } from '@/lib/hostUrl';

export type GuestConsoleResult =
  | { kind: 'opened' }
  | { kind: 'blocked' }
  | { kind: 'no-ticket' }
  | { kind: 'failed'; error: unknown };

/**
 * Opens a guest's noVNC console in a new window. Call it straight from the click: the window opens before the ticket
 * request, because a window opened after it is a popup the browser blocks. Until 2026-12-08 the page opened it after
 * the request, so a blocked console still said "Console opened", and an answer without a ticket did nothing at all.
 * The window is pointed at the console once the ticket is in; its opener link is cut, and the app sends no referrer
 * (index.html). A failed or empty answer closes the window again.
 */
export async function openGuestConsole(
  host: string,
  getProxy: () => Promise<{ data?: { ticket?: string | null; port?: number | string | null } | null }>,
): Promise<GuestConsoleResult> {
  const child = window.open('about:blank', '_blank');
  if (!child) return { kind: 'blocked' };
  child.opener = null;
  try {
    const proxy = (await getProxy()).data;
    const base = proxy?.ticket ? hostUrl('https', host, proxy.port) : '';
    if (!proxy?.ticket || !base) {
      child.close();
      return { kind: 'no-ticket' };
    }
    child.location.replace(`${base}/vnc_auto.html?token=${encodeURIComponent(proxy.ticket)}`);
    return { kind: 'opened' };
  } catch (error) {
    child.close();
    return { kind: 'failed', error };
  }
}
