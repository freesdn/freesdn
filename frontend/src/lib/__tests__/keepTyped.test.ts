// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { expect, it } from 'vitest';
import { keepTyped, keepTypedEntries } from '../keepTyped';

const read = { contact: 'noc', location: 'rack 4' };

it('fills an empty form', () => expect(keepTyped({ contact: '', location: '' }, null, read)).toEqual(read));

it('keeps the field that was typed in and takes what a colleague changed in the other one', () => {
  expect(keepTyped({ contact: 'typed', location: 'rack 4' }, read, { contact: 'new', location: 'rack 9' })).toEqual({ contact: 'typed', location: 'rack 9' });
});

it('keeps a field that was emptied, and follows again once it holds what the server has', () => {
  expect(keepTyped({ contact: '', location: 'rack 4' }, read, read)).toEqual({ contact: '', location: 'rack 4' });
  const saved = { contact: 'typed', location: 'rack 4' };
  expect(keepTyped(keepTyped(saved, read, saved), saved, read)).toEqual(read);
});

it('knows an unchanged list in a form again, which gives it back as a copy', () => {
  const filled = { name: 'Round', actions: [{ id: 1, dwell: 5 }] };
  const form = { name: 'typed', actions: [{ id: 1, dwell: 5 }] };
  const now = { name: 'Round', actions: [{ id: 1, dwell: 9 }] };
  expect(keepTyped(form, filled, now)).toEqual({ name: 'typed', actions: [{ id: 1, dwell: 9 }] });
  expect(keepTyped({ ...form, actions: [{ id: 1, dwell: 7 }] }, filled, now).actions).toEqual([{ id: 1, dwell: 7 }]);
});

it('goes by the entry in a list: only the touched field of the touched one stays', () => {
  const filled = [{ id: 1, name: 'A', on: true }, { id: 2, name: 'B', on: true }, { id: 3, name: 'C', on: true }];
  const form = [{ id: 1, name: 'typed', on: true }, { id: 2, name: 'B', on: true }, { id: 3, name: 'C', on: true }];
  // A colleague turned 1 off, renamed 2, and 4 came in the place of 3.
  const now = [{ id: 1, name: 'A', on: false }, { id: 2, name: 'B2', on: true }, { id: 4, name: 'D', on: true }];
  expect(keepTypedEntries(form, filled, now)).toEqual([{ id: 1, name: 'typed', on: false }, now[1], now[2]]);
  expect(keepTypedEntries([], null, now)).toEqual(now);
});
