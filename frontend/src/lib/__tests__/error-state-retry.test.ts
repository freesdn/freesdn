// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A read that failed on the gateway, Hypervisor, Storage, VoIP and camera pages offers "Try again": every
 * `<ErrorState>` there has an `onRetry`. On 2026-12-08, 31 did not, so a device that answered late or a lost
 * connection left the panel on the error until the whole page was reloaded (the Hypervisor tabs for certificates,
 * cluster log, monitoring, replication, SDN, subscriptions, templates and updates, the node detail tabs, and the
 * camera and VoIP panels). UniFi and Omada pages wait for their own week.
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
    '!**/*.test.tsx',
    '!**/*[Uu]ni[Ff]i*/**',
    '!**/*[Uu]ni[Ff]i*.tsx',
    '!**/*[Oo]mada*/**',
    '!**/*[Oo]mada*.tsx',
  ],
  { query: '?raw', import: 'default', eager: true },
) as Record<string, string>;

/** The `<ErrorState ...>` element's attributes, braces balanced (an `onRetry` arrow holds `=>` and `}`). */
function tagAt(src: string, start: number): string {
  let depth = 0;
  for (let i = start; i < src.length; i += 1) {
    const c = src[i];
    if (c === '{') depth += 1;
    else if (c === '}') depth -= 1;
    else if (c === '>' && depth === 0) return src.slice(start, i);
  }
  return src.slice(start);
}

describe('error states on the gateway, Hypervisor, Storage, VoIP and camera pages', () => {
  it('offer to try again', () => {
    const offenders = Object.entries(sources).flatMap(([path, src]) =>
      [...src.matchAll(/<ErrorState\b(?!>`)/g)]
        .filter((match) => !tagAt(src, match.index).includes('onRetry'))
        .map((match) => `${path}:${src.slice(0, match.index).split('\n').length}`),
    );
    expect(offenders).toEqual([]);
  });
});
