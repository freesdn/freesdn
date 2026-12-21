// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { distinctLabel } from '../distinctLabel';

describe('distinctLabel', () => {
  it('drops a secondary label that only repeats the name', () => {
    expect(distinctLabel('HQ-Lobby-AP-01', 'HQ-Lobby-AP-01')).toBeNull();
    expect(distinctLabel('Default', 'default')).toBeNull();
    expect(distinctLabel('Port 1', 'port1')).toBeNull();
  });

  it('keeps one that adds something', () => {
    expect(distinctLabel('Port 3', 'Lobby AP')).toBe('Lobby AP');
    expect(distinctLabel(null, 'Lobby AP')).toBe('Lobby AP');
  });

  it('drops an empty one', () => {
    expect(distinctLabel('Port 3', '  ')).toBeNull();
    expect(distinctLabel('Port 3', undefined)).toBeNull();
  });
});
