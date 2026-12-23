// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The demo shows the plugins FreeSDN publishes, and no rating, download or review that nobody gave. */
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, it } from 'vitest';
import catalog from '../pluginCatalog.json';
import { demoPluginCapabilities, demoPluginManifest, pluginRead } from '../pluginFixtures';

const read = (path: string) => readFileSync(resolve(process.cwd(), '..', path), 'utf8').replace(/\r\n/g, '\n');
type Row = Record<string, unknown>;
// The public server repository does not hold the plugin registry: there is nothing to compare with there.
const noRegistry = !existsSync(resolve(process.cwd(), '../registry/public/plugins.json'));

it.skipIf(noRegistry)('has the entries of the published registry', () => {
  const published = JSON.parse(read('registry/public/plugins.json')).plugins as Row[];
  const fields = Object.keys(catalog[0]);
  expect(catalog).toEqual(published.map((p) => Object.fromEntries(fields.map((k) => [k, p[k]]))));
});

it('counts no installs, ratings or reviews', () => {
  const { plugins, total } = pluginRead('/marketplace/plugins/', { per_page: '100' }) as { plugins: Row[]; total: number };
  expect(total).toBe(catalog.length);
  for (const p of plugins) {
    expect(p).toMatchObject({ download_count: 0, rating: 0, rating_count: 0, is_verified: false, is_featured: false });
    expect(pluginRead(`/marketplace/plugins/${p.slug}/reviews`, {})).toMatchObject({ reviews: [] });
  }
});

it('filters by category and text as the server does', () => {
  const { categories } = pluginRead('/marketplace/plugins/categories', {}) as { categories: { category: string; count: number }[] };
  for (const c of categories) {
    expect((pluginRead('/marketplace/plugins', { category: c.category }) as { total: number }).total, c.category).toBe(c.count);
  }
  expect((pluginRead('/marketplace/plugins', { q: 'zabbix' }) as { plugins: Row[] }).plugins.map((p) => p.slug)).toEqual(['zabbix-sync']);
});

it('installed the published version of a plugin', () => {
  const [installed] = pluginRead('/plugins', {}) as Row[];
  expect(installed.version).toBe(catalog.find((p) => p.plugin_id === installed.plugin_id)?.latest_version);
});

it.skipIf(noRegistry)('shows the real manifest of that plugin', () => {
  const yaml = read('registry/plugins/new-device-watch/plugin.yaml');
  expect(yaml).toContain(`\nversion: ${demoPluginManifest.version}\n`);
  expect([...yaml.matchAll(/^ {2}- code: (\S+)/gm)].map((m) => m[1])).toEqual(demoPluginManifest.permissions.map((p) => p.code));
  const settings = yaml.slice(yaml.indexOf('settings_schema:'), yaml.indexOf('python_dependencies:'));
  expect([...settings.matchAll(/^ {4}(\w+):$/gm)].map((m) => m[1])).toEqual(Object.keys(demoPluginManifest.settings_schema.properties));
});

it('describes each right with the words of the server', () => {
  const vocabulary = read('backend/app/plugins/capabilities.py').replace(/"\s*\n\s*"/g, '');
  for (const c of demoPluginCapabilities) {
    expect(vocabulary, c.code).toContain(`"${c.code}"`);
    expect(vocabulary, c.code).toContain(c.summary);
  }
});
