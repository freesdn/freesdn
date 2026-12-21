// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Every dialog, alert dialog and sheet on the gateway, Hypervisor, Storage, VoIP and camera pages says what it
 * does: a `*Description` inside, or an explicit `aria-describedby` on the content. Without one Radix warns in the
 * console and a screen reader announces only the title (2026-12-07: eight dialogs, among them the OpenWrt staging
 * forms). The first version counted dialogs against descriptions per file, so a file with a spare
 * `aria-describedby` elsewhere hid an undescribed dialog: on 2026-12-08 the Firewall page's rule edit dialog had
 * none, and what it needed to say mattered (a save changes FreeSDN's record of the rule, not the gateway). Each
 * dialog is now checked on its own, and the gateway components are in scope.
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
    '/src/components/gateways/**/*.tsx',
    '!**/__tests__/**',
    '!**/*.test.tsx',
    '!**/*[Uu]ni[Ff]i*/**',
    '!**/*[Uu]ni[Ff]i*.tsx',
    '!**/*[Oo]mada*/**',
    '!**/*[Oo]mada*.tsx',
  ],
  { query: '?raw', import: 'default', eager: true },
) as Record<string, string>;

describe('dialog descriptions', () => {
  it('finds the sources', () => {
    expect(Object.keys(sources).length).toBeGreaterThan(50);
  });

  it('every dialog content has a description', () => {
    const missing: string[] = [];
    for (const [file, src] of Object.entries(sources)) {
      for (const kind of ['DialogContent', 'AlertDialogContent', 'SheetContent']) {
        for (const m of src.matchAll(new RegExp(`<${kind}\\b`, 'g'))) {
          const start = m.index ?? 0;
          const end = src.indexOf(`</${kind}>`, start);
          const body = src.slice(start, end > 0 ? end : undefined);
          const tag = body.slice(0, body.indexOf('>') + 1);
          if (tag.includes('aria-describedby')) continue;
          if (body.includes(`<${kind.replace('Content', 'Description')}`)) continue;
          missing.push(`${file}:${src.slice(0, start).split('\n').length} ${kind}`);
        }
      }
    }
    expect(missing).toEqual([]);
  });
});
