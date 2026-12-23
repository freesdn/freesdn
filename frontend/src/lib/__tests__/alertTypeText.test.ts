// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Alert types and notification categories come from the API as ids. The ones FreeSDN writes read in the page's
 * language; any other stays readable, with WAN, CPU and VPN in capitals ("network.wan.latency" read "Wan latency").
 */
import { createInstance, type TFunction } from 'i18next';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { alertTypeText, notificationCategoryText } from '@/lib/statusText';
import { alerts } from '@/demo/fixtures';

const t: Record<string, TFunction> = {};
beforeAll(async () => {
  for (const lng of ['en', 'es', 'zh']) {
    const common = JSON.parse(readFileSync(resolve(process.cwd(), `public/locales/${lng}/common.json`), 'utf8'));
    t[lng] = await createInstance().init({ lng, ns: ['common'], resources: { [lng]: { common } } });
  }
});

describe('alertTypeText', () => {
  it('translates the type the threshold check writes (tasks/analytics.py)', () => {
    expect(alertTypeText(t.en, 'threshold')).toBe('Threshold');
    expect(alertTypeText(t.es, 'threshold')).toBe('Umbral');
    expect(alertTypeText(t.zh, 'threshold')).toBe('阈值');
  });

  it('translates every type the demo shows', () => {
    for (const { alert_type } of alerts) {
      const [en, es, zh] = ['en', 'es', 'zh'].map((lng) => alertTypeText(t[lng], alert_type));
      expect(es, alert_type).not.toBe(en);
      expect(zh, alert_type).toMatch(/[一-鿿]/);
    }
    expect(alertTypeText(t.en, 'network.wan.latency')).toBe('WAN latency');
  });

  it('keeps an unknown type readable, acronyms in capitals', () => {
    expect(alertTypeText(t.es, 'gateway.vpn.down')).toBe('VPN down');
    expect(alertTypeText(t.es, 'host.cpu_load')).toBe('Host CPU load');
    expect(alertTypeText(t.en, null)).toBe('-');
  });
});

describe('notificationCategoryText', () => {
  it('names the categories the server uses (services/notification.py NotificationCategory)', () => {
    for (const category of ['system', 'security', 'device', 'network', 'alert', 'user', 'billing']) {
      expect(notificationCategoryText(t.zh, category), category).toMatch(/[一-鿿]/);
    }
    expect(notificationCategoryText(t.es, 'network')).toBe('Red');
    expect(notificationCategoryText(t.es, 'vpn_tunnel')).toBe('VPN tunnel');
  });
});
