// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { summaryForDisplay } from '../configSummary';

describe('summaryForDisplay', () => {
  it('masks the start of an encrypted webhook URL and keeps everything else', () => {
    const summary = {
      webhook_url: 'gAAAAABnZ3k1Yd0tQx9r8VbL2…',
      url: 'https://hooks.example.com…',
      channel: '#netops-alerts',
      port: 587,
      password: '••••••••',
      api_key: null,
    };
    expect(summaryForDisplay(summary)).toEqual({
      webhook_url: '••••••••',
      url: 'https://hooks.example.com…',
      channel: '#netops-alerts',
      port: 587,
      password: '••••••••',
      api_key: null,
    });
  });

  it('is empty for no summary', () => {
    expect(summaryForDisplay(undefined)).toEqual({});
    expect(summaryForDisplay(null)).toEqual({});
  });
});
