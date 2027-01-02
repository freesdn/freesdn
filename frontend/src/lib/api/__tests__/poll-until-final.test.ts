// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Retries already stopped after an answer that asking again cannot change (a 501 "not offered", or a final 4xx), but
 * polling did not: a gateway read the device does not offer was asked again every 15-60 s for as long as the page
 * stayed open. The priority pages poll through `pollUntilFinal`, which stops on such an answer.
 */
import { describe, expect, it } from 'vitest';
import { pollUntilFinal } from '../liveRead';

const sources = import.meta.glob(
  [
    '/src/pages/{firewall,storage,hypervisor,voip,cameras}/**/*.{ts,tsx}',
    '/src/components/cameras/**/*.{ts,tsx}',
    '!**/__tests__/**',
  ],
  { query: '?raw', import: 'default', eager: true },
) as Record<string, string>;

const answer = (status: number) => ({ response: { status, data: { detail: 'x' } } });
const after = (error: unknown) => pollUntilFinal(30_000)({ state: { error } });

describe('pollUntilFinal', () => {
  it('goes on after a refusal when the read had worked before: a right can come back', () => {
    const refused = { isAxiosError: true, response: { status: 403, data: {} } };
    expect(after(refused)).toBe(false);
    expect(pollUntilFinal(30_000)({ state: { error: refused, data: { items: [] } } } as never)).toBe(30_000);
  });

  it('keeps polling while the reads succeed or fail in a way that can change', () => {
    expect(after(null)).toBe(30_000);
    expect(after(answer(502))).toBe(30_000);
    expect(after(answer(503))).toBe(30_000);
    expect(after(answer(429))).toBe(30_000);
    expect(after(new Error('Network Error'))).toBe(30_000);
  });

  it('stops after an answer that cannot change', () => {
    expect(after(answer(501))).toBe(false);
    expect(after(answer(404))).toBe(false);
    expect(after(answer(403))).toBe(false);
  });

  it('is how every priority page polls', () => {
    const bare = Object.entries(sources).flatMap(([f, s]) =>
      (s.match(/refetchInterval:\s*\d[\d_]*\s*[,\n}]/g) ?? []).map((m) => `${f}: ${m.trim()}`));
    expect(bare).toEqual([]);
    expect(Object.values(sources).filter((s) => s.includes('pollUntilFinal(')).length).toBeGreaterThan(50);
  });
});
