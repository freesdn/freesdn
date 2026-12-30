// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { keepPhrases } from '../phrases';

describe('keepPhrases', () => {
  it('lets a line end only after a comma', () => {
    expect(keepPhrases('27 en línea, 1 no en línea').split(' ')).toEqual(['27\u00a0en\u00a0línea,', '1\u00a0no\u00a0en\u00a0línea']);
  });
  it('leaves a text without spaces as it is', () => expect(keepPhrases('在线')).toBe('在线'));
});
