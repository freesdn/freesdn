// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The bell of the demo shows only the categories and severities the server sends; others stayed in English. */
import { describe, expect, it } from 'vitest';
import en from '../../../public/locales/en/common.json';
import { inAppNotifications } from '../fixtures';

describe('demo notifications', () => {
  it('have a category and a severity of the server (services/notification.py)', () => {
    expect(inAppNotifications.length).toBeGreaterThan(0);
    for (const n of inAppNotifications) {
      expect(Object.keys(en.notificationCategories)).toContain(n.category);
      expect(['info', 'warning', 'error', 'critical']).toContain(n.severity);
    }
  });
});
