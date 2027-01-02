// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A write whose answer was lost (502, error.type "outcome_unknown": gateway writes since the backend's 658633733,
 * VLAN/WiFi saves) may or may not have changed the device. The shared MutationCache refetches what is on screen for
 * every such failure, whichever page made it, so no page goes on showing a state the device may no longer have.
 * Other failures refetch nothing.
 */
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { isOutcomeUnknownError, queryClient } from '../queryClient';

const fail = (type: string, status = 502) => ({ response: { status, data: { error: { code: status, type, message: 'x' } } } });

let spy: ReturnType<typeof vi.spyOn>;
beforeEach(() => {
  spy = vi.spyOn(queryClient, 'invalidateQueries').mockResolvedValue(undefined);
});
afterEach(() => {
  spy.mockRestore();
  queryClient.getMutationCache().clear();
});

async function run(err: unknown, withOwnOnError: boolean) {
  const m = queryClient.getMutationCache().build(queryClient, {
    mutationFn: () => Promise.reject(err),
    retry: false,
    ...(withOwnOnError ? { onError: () => {} } : {}),
  });
  await m.execute(undefined).catch(() => {});
}

it.each([true, false])('refetches on screen after an outcome_unknown failure (own onError: %s)', async (own) => {
  await run(fail('outcome_unknown'), own);
  expect(spy).toHaveBeenCalledTimes(1);
});

it('refetches after a change that the web server answered in place of the API: the person is told to look', async () => {
  const gone = (method: string) => Object.assign(new Error('failed'), { isAxiosError: true, config: { method, url: '/webhooks' }, response: { status: 502, data: '<html></html>' } });
  await run(gone('post'), true);
  expect(spy).toHaveBeenCalledTimes(1);
  await run(gone('get'), true);
  expect(spy).toHaveBeenCalledTimes(1);
});

it('refetches nothing after another failure', async () => {
  await run(fail('adapter_error'), true);
  await run(fail('validation_error', 422), true);
  await run(new Error('network down'), true);
  expect(spy).not.toHaveBeenCalled();
});

it('reads the type from the reply body only', () => {
  expect(isOutcomeUnknownError(fail('outcome_unknown'))).toBe(true);
  expect(isOutcomeUnknownError(fail('adapter_error'))).toBe(false);
  expect(isOutcomeUnknownError(null)).toBe(false);
  expect(isOutcomeUnknownError({ response: { data: 'outcome_unknown' } })).toBe(false);
});
