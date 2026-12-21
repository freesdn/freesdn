// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A write on the gateway, Hypervisor, Storage, VoIP and camera pages that defines its own `onError` turns off the
 * global error toast (which shows the server's message), so its own toast must say why: it reads the error, through
 * `getApiErrorMessage`. On 2026-12-07, 34 handlers showed only "Save failed" or "Delete failed" and dropped the
 * server's reason. The bulk action bar keeps its "response lost" wording on purpose (the request may have landed).
 * UniFi and Omada pages wait for their own week.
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

describe('error toasts of writes on the gateway, Hypervisor, Storage, VoIP and camera pages', () => {
  it('say why the write failed', () => {
    const offenders = Object.entries(sources).flatMap(([path, src]) =>
      [...src.matchAll(/onError:\s*\(([^)]*)\)\s*=>\s*/g)]
        .filter((match) => {
          let body = src.slice(match.index + match[0].length, match.index + match[0].length + 1000);
          const cut = body.search(/\n\s*(?:onSuccess|onSettled|onMutate|mutationFn)\b|\n\s*\}\);/);
          if (cut !== -1) body = body.slice(0, cut);
          if (!/toast\(\{/.test(body) || body.includes('operationResponseLost')) return false;
          return !body.includes('getApiErrorMessage');
        })
        .map((match) => `${path}:${src.slice(0, match.index).split('\n').length}`),
    );
    expect(offenders).toEqual([]);
  });
});
