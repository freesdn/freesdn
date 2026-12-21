// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The optional Tailscale control server (a self-hosted Headscale). The backend takes an http or https address with a
 * host and refuses a login, a query or a fragment (422); the form checks the same before sending, so the mistake shows
 * beside the field and not as a failed login.
 */

/** True when the text, if any, would be refused as a control server. Empty means Tailscale's own: not a problem. */
export function controlServerProblem(value: string): boolean {
  const text = value.trim();
  if (!text) return false;
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    return true;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return true;
  if (!url.hostname || url.username || url.password) return true;
  return text.includes('?') || text.includes('#');
}

/** What is sent: the trimmed address, or undefined for Tailscale's own. */
export function controlServerValue(value: string): string | undefined {
  return value.trim() || undefined;
}
