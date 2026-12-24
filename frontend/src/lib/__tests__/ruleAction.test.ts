// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { expect, it } from 'vitest';
import { ruleActionVariant, ruleVerdict } from '../ruleAction';

it('knows the words of each vendor, in any case', () => {
  for (const word of ['pass', 'ACCEPT', 'allow', 'permit']) expect(ruleVerdict(word)).toBe('allow');
  for (const word of ['block', 'DROP', 'reject', 'deny']) expect(ruleVerdict(word)).toBe('deny');
});

it('does not call an action it does not know a block', () => {
  for (const word of ['match', 'log', '', null, undefined, 1]) expect(ruleActionVariant(word)).toBe('secondary');
});
