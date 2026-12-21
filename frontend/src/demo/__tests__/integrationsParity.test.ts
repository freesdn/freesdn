// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The integration catalogue is a list of promises: which types work through a
 * webhook, which need a plugin, and which events the platform publishes. The
 * demo copies the backend's lists, so it must not drift from them, and its own
 * webhooks and integrations may only subscribe to published events.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { demoIntegrations, demoWebhooks, eventCategories, integrationTypes } from '../adminFixtures';

const src = readFileSync(resolve(process.cwd(), '../backend/app/api/v1/endpoints/integrations.py'), 'utf8')
  .replace(/\r\n/g, '\n');

function block(head: string): string {
  const start = src.indexOf(head);
  expect(start, head).toBeGreaterThan(-1);
  return src.slice(start, src.indexOf('\n}\n', start));
}

const backendTypes: Record<string, { requires_plugin?: string; use_instead?: string }> = {};
for (const m of block('INTEGRATION_TYPES = {').matchAll(/^ {4}"([a-z0-9_]+)": \{\n([\s\S]*?)^ {4}\},$/gm)) {
  backendTypes[m[1]] = {
    requires_plugin: m[2].match(/"requires_plugin": "([^"]+)"/)?.[1],
    use_instead: m[2].match(/"use_instead": "([^"]+)"/)?.[1],
  };
}

const backendCategories: Record<string, string[]> = {};
for (const m of block('EVENT_CATEGORIES = {').matchAll(/^ {4}"([^"]+)": \[([\s\S]*?)\]/gm)) {
  backendCategories[m[1]] = [...m[2].replace(/#.*$/gm, '').matchAll(/"([^"]+)"/g)].map((x) => x[1]);
}

describe('demo integration catalogue matches the backend', () => {
  it('offers the same integration types, with the same plugin and use-instead flags', () => {
    expect(integrationTypes.map((t) => t.id)).toEqual(Object.keys(backendTypes));
    for (const t of integrationTypes) {
      expect(t.requires_plugin, t.id).toBe(backendTypes[t.id].requires_plugin);
      expect(t.use_instead, t.id).toBe(backendTypes[t.id].use_instead);
    }
  });

  it('offers the same event categories', () => {
    expect(Object.fromEntries(eventCategories.map((c) => [c.name, c.events]))).toEqual(backendCategories);
  });

  it('demo webhooks and integrations only subscribe to published events', () => {
    const published = new Set(Object.values(backendCategories).flat());
    const used = [...demoWebhooks.flatMap((w) => w.event_types ?? []), ...demoIntegrations.flatMap((i) => i.event_subscriptions)];
    expect(used.filter((e) => !published.has(e))).toEqual([]);
  });

  it('demo integrations only use types that work through a webhook', () => {
    for (const i of demoIntegrations) {
      const t = backendTypes[i.integration_type];
      expect(t, i.integration_type).toBeDefined();
      expect(t.requires_plugin ?? t.use_instead, i.name).toBeUndefined();
    }
  });
});
