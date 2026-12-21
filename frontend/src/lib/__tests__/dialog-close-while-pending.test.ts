// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A dialog on the gateway, Hypervisor, Storage, VoIP and camera pages that runs a write does not close on Escape or
 * an outside click while that write is running: its `onOpenChange` checks the write's `isPending` first. Closed
 * mid-write, the operator lost the form and the error a failed write shows there (2026-12-07: 35 dialogs, among them
 * the MikroTik forms, phone reboot and factory reset, NVR reboot and delete, and the camera group and view forms).
 * The dialog still closes itself when the write succeeds. UniFi and Omada pages wait for their own week.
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
    '!**/*[Uu]ni[Ff]i*/**',
    '!**/*[Uu]ni[Ff]i*.tsx',
    '!**/*[Oo]mada*/**',
    '!**/*[Oo]mada*.tsx',
  ],
  { query: '?raw', import: 'default', eager: true },
) as Record<string, string>;

describe('dialogs that run a write on the gateway, Hypervisor, Storage, VoIP and camera pages', () => {
  it('do not close while the write is running', () => {
    const offenders = Object.entries(sources).flatMap(([path, src]) =>
      [...src.matchAll(/<(Dialog|AlertDialog) open=\{[^{}]+\} onOpenChange=\{\w+\}>/g)]
        .filter((match) => {
          const end = src.indexOf(`</${match[1]}>`, match.index);
          const body = src.slice(match.index + match[0].length, end === -1 ? undefined : end);
          return /\w+\.(?:isPending|mutate(?:Async)?\()/.test(body);
        })
        .map((match) => `${path}:${src.slice(0, match.index).split('\n').length}`),
    );
    expect(offenders).toEqual([]);
  });
});
