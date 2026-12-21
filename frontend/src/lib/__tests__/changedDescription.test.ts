// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { expect, it } from 'vitest';
import { changedChoice, changedDescription } from '../changedDescription';

it('sends an emptied description as empty, so the server clears it', () => {
  expect(changedDescription('', 'Offsite copies')).toBe('');
  expect(changedDescription('   ', 'Offsite copies')).toBe('');
});

it('sends a changed description and leaves an unchanged one out', () => {
  expect(changedDescription('Offsite, weekly', 'Offsite copies')).toBe('Offsite, weekly');
  expect(changedDescription('Offsite copies', 'Offsite copies')).toBeUndefined();
  expect(changedDescription('', null)).toBeUndefined();
});

it('sends a cleared choice as null and leaves an unchanged one out', () => {
  expect(changedChoice('', 'sg-1')).toBeNull();
  expect(changedChoice('sg-2', 'sg-1')).toBe('sg-2');
  expect(changedChoice('sg-1', 'sg-1')).toBeUndefined();
  expect(changedChoice('', null)).toBeUndefined();
});
