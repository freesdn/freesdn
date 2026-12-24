// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Reads are cached for 5 minutes. Until 2026-12-08 adding, deleting, onboarding or decommissioning a phone refreshed
 * the phone lists but not the phone counts on the VoIP overview, which kept the old totals. Every phone refresh now
 * goes through refreshPhones(), which refreshes both.
 */
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { QueryClient } from '@tanstack/react-query';
import { expect, it, vi } from 'vitest';
import { refreshPhones } from '../refreshPhones';

it('refreshes the phone lists and the phone counts', async () => {
  const qc = new QueryClient();
  const spy = vi.spyOn(qc, 'invalidateQueries');
  await refreshPhones(qc);
  expect(spy.mock.calls.map(([f]) => f?.queryKey)).toEqual([['voip-phones'], ['voip-fleet-dashboard']]);
});

it('no VoIP page refreshes the phone list alone again', () => {
  const dir = join(__dirname, '..');
  const offenders = readdirSync(dir)
    .filter((f) => f.endsWith('.tsx'))
    .filter((f) => readFileSync(join(dir, f), 'utf8').includes("invalidateQueries({ queryKey: ['voip-phones'] })"));
  expect(offenders).toEqual([]);
});
