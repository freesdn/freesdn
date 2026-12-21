// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Every gateway tab table says what an empty answer means. Without an emptyState, or with a read notice alone (which
 * is undefined once the read succeeded), DataTable fell back to "No items found. No items available. Items will
 * appear here once added." on 35 tables: neither what was empty nor that FreeSDN had asked the gateway. A table takes
 * `tableEmpty(...)` ("The gateway returned none.") or a notice with its own `??` fallback.
 */
import { describe, expect, it } from 'vitest';

const tabs = import.meta.glob('../Gateway*Tab.tsx', { query: '?raw', import: 'default', eager: true }) as Record<string, string>;

function dataTableTags(src: string): string[] {
  const tags: string[] = [];
  for (const m of src.matchAll(/<DataTable\b/g)) {
    let i = m.index! + m[0].length;
    let depth = 0;
    for (; i < src.length; i++) {
      const c = src[i];
      if (c === '{') depth++;
      else if (c === '}') depth--;
      else if (c === '>' && depth === 0) break;
    }
    tags.push(src.slice(m.index, i));
  }
  return tags;
}

describe('gateway tables say what an empty answer means', () => {
  it('every DataTable has an emptyState that is never undefined', () => {
    const bare: string[] = [];
    let count = 0;
    for (const [file, src] of Object.entries(tabs)) {
      for (const tag of dataTableTags(src)) {
        count++;
        const empty = tag.match(/emptyState=\{([\s\S]*?)\}\s*(?:columns|data|isLoading|searchable|embedded|\/)/)?.[1] ?? '';
        const notice = /^(readNotice|notSupported)\([^)]*\)$/.test(empty.trim());
        if (!tag.includes('emptyState=') || notice) bare.push(`${file}: ${tag.slice(0, 90)}`);
      }
    }
    expect(count).toBeGreaterThan(30);
    expect(bare).toEqual([]);
  });
});
