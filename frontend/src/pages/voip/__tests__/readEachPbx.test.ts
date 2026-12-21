// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The VoIP overview reads queues and SIP trunks from every PBX. Until 2026-12-08 one PBX that did not answer failed
 * the whole read and hid every other PBX's queues and trunks behind one error card. Now the ones that answered show,
 * a banner names the rest, and the read fails only when no PBX answered.
 */
import { expect, it } from 'vitest';
import { readEachPbx } from '../readEachPbx';

const answer = (items: string[]) => Promise.resolve({ data: { items } });
const down = () => Promise.reject(new Error('PBX did not answer'));

it('keeps what answered and names the PBX that did not', async () => {
  const out = await readEachPbx<string>(['a', 'b', 'c'], (id) => (id === 'b' ? down() : answer([`${id}-q1`])));
  expect(out).toEqual({ items: ['a-q1', 'c-q1'], failed: ['b'] });
});

it('reads a bare array answer too', async () => {
  const out = await readEachPbx<string>(['a'], () => Promise.resolve({ data: ['x', 'y'] }));
  expect(out).toEqual({ items: ['x', 'y'], failed: [] });
});

it('fails when no PBX answered', async () => {
  await expect(readEachPbx<string>(['a', 'b'], () => down())).rejects.toThrow('PBX did not answer');
});

it('no PBX is an empty answer, not a failure', async () => {
  await expect(readEachPbx<string>([], () => down())).resolves.toEqual({ items: [], failed: [] });
});
