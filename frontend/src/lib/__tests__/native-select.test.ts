// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Form controls on the gateway, Hypervisor, Storage, VoIP and camera pages come from components/ui: a dropdown is
 * `NativeSelect` or `Select`, a checkbox `Checkbox`, a multi-line field `Textarea`. The bare elements each carried
 * their own border, radius and padding ("block border rounded p-2"), with no focus ring and an untokenized border,
 * so a form row's controls did not match (2026-12-07). Other areas move over when their week comes.
 */
import { describe, expect, it } from 'vitest';

const sources = import.meta.glob(
  [
    '/src/pages/hypervisor/**/*.tsx',
    '/src/pages/storage/**/*.tsx',
    '/src/pages/voip/**/*.tsx',
    '/src/pages/cameras/**/*.tsx',
    '/src/components/cameras/**/*.tsx',
    '/src/pages/firewall/**/*.tsx',
    '/src/pages/gateway/**/*.tsx',
    '!**/__tests__/**',
  ],
  { query: '?raw', import: 'default', eager: true },
) as Record<string, string>;

const BARE: Array<[string, RegExp]> = [
  ['<select>', /<select\b/],
  ['<textarea>', /<textarea\b/],
  ['<input type="checkbox">', /<input\s[^>]*type="checkbox"/],
];

describe('form controls on the gateway, Hypervisor, Storage, VoIP and camera pages', () => {
  it.each(BARE)('use the shared component, not a bare %s', (_name, rx) => {
    const offenders = Object.entries(sources)
      .filter(([, src]) => rx.test(src))
      .map(([path]) => path);
    expect(offenders).toEqual([]);
  });
});
