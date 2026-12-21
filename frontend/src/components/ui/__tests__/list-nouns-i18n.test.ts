// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * List nouns go through i18n. DataTable's default noun was the English word "items" in every language ("No se
 * encontraron items"), five tables passed English nouns ("sites", "ring groups"), and the bulk bar appended an English
 * "s" to a translated noun ("已选择 3 个设备s"). No page may pass a literal itemName any more, and every language has
 * the default noun and the bulk bar's count.
 */
import { describe, expect, it } from 'vitest';
import en from '../../../../public/locales/en/common.json';
import es from '../../../../public/locales/es/common.json';
import zh from '../../../../public/locales/zh/common.json';

const sources = import.meta.glob(['/src/pages/**/*.tsx', '/src/components/**/*.tsx', '!**/__tests__/**', '!**/*.stories.tsx'], {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

describe('list nouns', () => {
  it('are never literal English in a page', () => {
    const literal = Object.entries(sources).filter(([, src]) => /\bitemName="[^"]+"/.test(src)).map(([path]) => path);
    expect(literal).toEqual([]);
  });

  it.each([['en', en], ['es', es], ['zh', zh]] as const)('%s has the default noun and the bulk count', (_lng, json) => {
    const common = json as unknown as { DataTable: Record<string, unknown>; BulkActionsBar: Record<string, string> };
    expect(typeof common.DataTable.items).toBe('string');
    const bulk = common.BulkActionsBar;
    expect(bulk.selectedCount ?? bulk.selectedCount_other).toMatch(/\{\{count\}\}/);
    expect(JSON.stringify(bulk)).not.toMatch(/\{\{item\}\}/);
  });
});
