// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Every DataTable says what it lists when it is empty. Without `itemName` or an `emptyState`, the table read "No items
 * found. No items available. Items will appear here once added.", which names nothing (11 tables: the orchestration
 * page's nine, the gateway list, the storage disks). The gateway list also said "once added" when only its platform
 * filter emptied it; it now names the platform. Gateway tab tables have their own ratchet (gateway-table-empty).
 */
import { describe, expect, it } from 'vitest';

const files = import.meta.glob(['/src/**/*.tsx', '!/src/**/__tests__/**', '!/src/**/*.test.tsx', '!/src/**/*.stories.tsx'], {
  query: '?raw', import: 'default', eager: true,
}) as Record<string, string>;

/** The `<DataTable ...>` opening tags, a type argument (`<DataTable<Row>`) included. */
function dataTableTags(src: string): string[] {
  const tags: string[] = [];
  for (const m of src.matchAll(/<DataTable\b(<[A-Za-z0-9_.[\]]+>)?/g)) {
    let i = m.index! + m[0].length;
    let depth = 0;
    for (; i < src.length; i++) {
      const c = src[i];
      if (c === '{') depth++;
      else if (c === '}') depth--;
      else if (c === '>' && depth === 0 && src[i - 1] !== '=') break;
    }
    tags.push(src.slice(m.index, i));
  }
  return tags;
}

describe('DataTable empty states name what is missing', () => {
  it('every DataTable passes itemName or emptyState', () => {
    const bare: string[] = [];
    let count = 0;
    for (const [file, src] of Object.entries(files)) {
      if (file.endsWith('/data-table.tsx')) continue;
      for (const tag of dataTableTags(src)) {
        // A tag with no attribute is prose (a doc comment naming the component), not a table.
        if (!/^<DataTable\b/.test(tag) || /^<DataTable[A-Za-z]/.test(tag) || !tag.includes('=')) continue;
        count++;
        if (!/\b(itemName|emptyState)=/.test(tag)) bare.push(`${file}: ${tag.slice(0, 80).replace(/\s+/g, ' ')}`);
      }
    }
    expect(count).toBeGreaterThan(100);
    expect(bare).toEqual([]);
  });
});
