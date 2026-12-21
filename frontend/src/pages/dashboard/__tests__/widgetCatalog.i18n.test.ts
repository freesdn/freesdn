// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Every dashboard widget's title, picker description and category reads in the reader's language. The registry
 * held English only and the page printed it as is ("Active alerts", "Quick actions" on a Spanish dashboard).
 */
import { describe, expect, it } from 'vitest';
import { DASHBOARD_WIDGETS } from '../widgets';

const bundles = import.meta.glob('/public/locales/*/dashboard.json', { import: 'default', eager: true }) as Record<
  string,
  { DashboardPage: { widgetCatalog: Record<string, { label?: string; description?: string }>; widgetCategories: Record<string, string> } }
>;

describe('dashboard widget catalog', () => {
  it('has a label and description for every widget, and every category, in en, es and zh', () => {
    const langs = Object.keys(bundles).map((p) => p.split('/')[3]).sort();
    expect(langs).toEqual(['en', 'es', 'zh']);
    const missing: string[] = [];
    for (const [file, json] of Object.entries(bundles)) {
      const { widgetCatalog, widgetCategories } = json.DashboardPage;
      for (const w of DASHBOARD_WIDGETS) {
        if (!widgetCatalog[w.id]?.label) missing.push(`${file}: ${w.id}.label`);
        if (!widgetCatalog[w.id]?.description) missing.push(`${file}: ${w.id}.description`);
        if (!widgetCategories[w.category]) missing.push(`${file}: category ${w.category}`);
      }
    }
    expect(missing).toEqual([]);
  });

  it('keeps the English strings equal to the registry fallback', () => {
    const en = Object.entries(bundles).find(([p]) => p.includes('/en/'))![1].DashboardPage.widgetCatalog;
    for (const w of DASHBOARD_WIDGETS) expect(en[w.id]).toEqual({ label: w.label, description: w.description });
  });
});
