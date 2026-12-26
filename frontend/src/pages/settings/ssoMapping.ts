// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** What the sign-in provider form reads and sends for groups, attributes and the extra settings. */
import type { SSOProvider } from '@/lib/ssoApi';

/** The roles a group can give, the highest first: the server takes the first that matches (`_map_role`). */
export const MAPPED_ROLES = ['org_admin', 'site_admin', 'operator', 'viewer'] as const;

/** The three things of an account the server reads from the provider (`_map_attributes`). */
export const MAPPED_ATTRIBUTES = ['email', 'username', 'full_name'] as const;
export type MappedAttribute = (typeof MAPPED_ATTRIBUTES)[number];

/** The names in the token, or in the directory, for a new provider. */
export const DEFAULT_ATTRIBUTES: Record<string, Record<MappedAttribute, string>> = {
  oidc: { email: 'email', username: 'preferred_username', full_name: 'name' },
  saml: { email: 'email', username: 'preferred_username', full_name: 'name' },
  ldap: { email: 'mail', username: 'sAMAccountName', full_name: 'displayName' },
};

const same = (a: Record<string, unknown>, b: Record<string, unknown>) => {
  const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
  return [...keys].every((k) => JSON.stringify(a[k]) === JSON.stringify(b[k]));
};

/**
 * The stored map with the fields of the form in it. An emptied field leaves the map, a key the form does not know
 * stays. Undefined when nothing changed: the server checks a role map again at every save that brings one.
 */
export function changedMap(stored: Record<string, string> | undefined, fields: Record<string, string>): Record<string, string> | undefined {
  const next: Record<string, string> = { ...stored };
  for (const [key, text] of Object.entries(fields)) {
    if (text.trim()) next[key] = text.trim();
    else delete next[key];
  }
  return same(next, stored ?? {}) ? undefined : next;
}

/** The addresses of a text field, one on a line. */
export const addressLines = (text: string): string[] => text.split('\n').map((line) => line.trim()).filter(Boolean);

/** Whether every line is a whole web address: the server compares them letter by letter. */
export const addressesOk = (text: string): boolean =>
  addressLines(text).every((line) => {
    try {
      return /^https?:$/.test(new URL(line).protocol) && /^https?:\/\/[^\s/]/i.test(line);
    } catch {
      return false;
    }
  });

/** Without the person in it, a group filter finds the same groups for everybody (`_ldap_groups`). */
export const groupFilterOk = (filter: string): boolean =>
  !filter.trim() || (/\{(user_dn|dn|username)\}/.test(filter) && !/\{\{/.test(filter));

/** The extra settings with the two of the form in them, or undefined when neither changed. */
export function changedExtra(
  stored: SSOProvider['extra_settings'], addresses: string, trustMfa: boolean,
): Record<string, unknown> | undefined {
  const before = stored?.allowed_redirect_uris ?? [];
  const now = addressLines(addresses);
  if (JSON.stringify(before) === JSON.stringify(now) && (stored?.trust_idp_mfa ?? false) === trustMfa) return undefined;
  return { ...stored, allowed_redirect_uris: now, trust_idp_mfa: trustMfa };
}
