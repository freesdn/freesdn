// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Where to go after signing in.
 *
 * A session that ends mid-use sends the user to /login with the page they were on. Only its path was kept, so the
 * tab, filters and site picked in the address (`?tab=ports`, `?site=...`) were lost and the page opened at its
 * defaults. The SSO-then-MFA path hands the target over as `/login?next=...`, which the login page ignored.
 *
 * The target is used only when it is a path inside this app: it starts with one `/` (not `//` or `/\`, which a
 * browser reads as another host) and is not the login page itself.
 */
export function safeReturnPath(raw: unknown): string | null {
  if (typeof raw !== 'string' || !raw.startsWith('/')) return null;
  if (raw.startsWith('//') || raw.startsWith('/\\')) return null;
  // Control characters (a tab or newline inside "//") can also turn a path into another host.
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(raw)) return null;
  if (raw === '/login' || raw.startsWith('/login?') || raw.startsWith('/login#')) return null;
  return raw;
}

interface FromState {
  from?: { pathname?: unknown; search?: unknown; hash?: unknown };
}

/** The page to open after sign-in: the one the user was sent away from, else `?next=`, else the start page. */
export function returnPathAfterLogin(state: unknown, search: string): string {
  const from = (state as FromState | null | undefined)?.from;
  if (from && typeof from.pathname === 'string') {
    const full = `${from.pathname}${typeof from.search === 'string' ? from.search : ''}${typeof from.hash === 'string' ? from.hash : ''}`;
    const ok = safeReturnPath(full);
    if (ok) return ok;
  }
  return safeReturnPath(new URLSearchParams(search).get('next')) ?? '/';
}
