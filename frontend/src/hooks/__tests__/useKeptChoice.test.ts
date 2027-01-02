// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { renderHook } from '@testing-library/react';
import { expect, it } from 'vitest';
import { useKeptChoice } from '../useKeptChoice';

const show = (ids: string[], picked = '') =>
  renderHook((props: { ids: string[]; picked: string }) => useKeptChoice(props.ids, props.picked), { initialProps: { ids, picked } });

it('shows the first entry, and stays with it when another one comes before it', () => {
  const { result, rerender } = show(['b', 'c']);
  expect(result.current).toBe('b');
  rerender({ ids: ['a', 'c', 'b'], picked: '' });
  expect(result.current).toBe('b');
});

it('goes to the picked entry, and stays there when the list comes in another order', () => {
  const { result, rerender } = show(['a', 'b']);
  rerender({ ids: ['a', 'b'], picked: 'b' });
  expect(result.current).toBe('b');
  rerender({ ids: ['b', 'a'], picked: 'b' });
  expect(result.current).toBe('b');
});

it('takes another entry only when the kept one has left the list', () => {
  const { result, rerender } = show(['a', 'b', 'c'], 'b');
  rerender({ ids: ['a', 'c'], picked: 'b' });
  expect(result.current).toBe('a');
  // What was picked before is the choice again once it is back
  rerender({ ids: ['a', 'b', 'c'], picked: 'b' });
  expect(result.current).toBe('b');
});

it('is empty while the list is, and has the same entry when it is read again', () => {
  const { result, rerender } = show([]);
  expect(result.current).toBe('');
  rerender({ ids: ['b'], picked: '' });
  rerender({ ids: [], picked: '' });
  expect(result.current).toBe('');
  rerender({ ids: ['a', 'b'], picked: '' });
  expect(result.current).toBe('b');
});
