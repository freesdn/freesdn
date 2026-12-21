// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * An action is a verb: "Shut down VM 101", "Back up now", "Roll back to snapshot", "Set up VPN", "Log in via
 * browser". The English text used the nouns ("Shutdown VM 101", "Backup now", "Rollback to snapshot") on the
 * Hypervisor actions and confirmations, the firmware upgrade options, the site VPN button and the tailnet login.
 * Nouns stay where they are nouns ("Backup jobs", "Shutdown failed", "Rollback started").
 */
import { describe, expect, it } from 'vitest';

const bundles = import.meta.glob('/public/locales/en/*.json', { import: 'default', eager: true }) as Record<string, unknown>;

const NOUN_AS_VERB = [
  /^Shutdown (?:node|VM|CT|guest|\{\{)/,
  /^Backup (?:now|VM|CT|guest|before|\{\{)/,
  /^Rollback (?:to|on failure|now)/,
  /^Setup (?:VPN|the|your|a |an )/,
  /^(?:Login|Logout) (?:via|with|to|now)/,
];

function strings(node: unknown, path: string, out: [string, string][] = []): [string, string][] {
  if (typeof node === 'string') out.push([path, node]);
  else if (node && typeof node === 'object') Object.entries(node).forEach(([k, v]) => strings(v, `${path}.${k}`, out));
  return out;
}

describe('English actions use the verb, not the noun', () => {
  it('has no noun-as-verb action text', () => {
    const hits = Object.entries(bundles)
      .flatMap(([f, b]) => strings(b, f.replace(/^.*\//, '')))
      .filter(([, s]) => NOUN_AS_VERB.some((re) => re.test(s)))
      .map(([p, s]) => `${p}: ${s}`);
    expect(hits).toEqual([]);
  });
});
