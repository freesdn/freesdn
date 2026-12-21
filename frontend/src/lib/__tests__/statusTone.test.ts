// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { statusTone } from '../statusText';

describe('statusTone', () => {
  it('keeps a third state apart from online and offline', () => {
    expect(statusTone('online')).toBe('success');
    expect(statusTone('offline')).toBe('destructive');
    expect(statusTone('degraded')).toBe('warning');
    expect(statusTone('adopting')).toBe('warning');
    expect(statusTone('pending')).toBe('warning');
  });

  it('mutes what it does not know', () => {
    expect(statusTone('something_new')).toBe('muted');
    expect(statusTone(null)).toBe('muted');
    expect(statusTone('ONLINE')).toBe('success');
  });
});
