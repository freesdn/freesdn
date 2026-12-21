// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A value cut off with `truncate` (or `line-clamp-*`) on the gateway, Hypervisor, Storage, VoIP and camera pages
 * carries a `title` with the whole value, so a long certificate subject, fingerprint, cluster log line, snapshot
 * description, camera name or ring-group member list can still be read. On 2026-12-08, 15 did not. A truncated
 * element holding only translated text (a label) is exempt, and so is an element with child elements (a child
 * carries its own).
 */
import { describe, expect, it } from 'vitest';

const sources = import.meta.glob(
  [
    '/src/pages/hypervisor/**/*.tsx',
    '/src/pages/storage/**/*.tsx',
    '/src/pages/voip/**/*.tsx',
    '/src/pages/cameras/**/*.tsx',
    '/src/components/cameras/**/*.tsx',
    '/src/pages/firewall/**/*.tsx',
    '/src/pages/gateway/**/*.tsx',
    '!**/__tests__/**',
    '!**/*.test.tsx',
    '!**/*[Uu]ni[Ff]i*/**',
    '!**/*[Uu]ni[Ff]i*.tsx',
    '!**/*[Oo]mada*/**',
    '!**/*[Oo]mada*.tsx',
  ],
  { query: '?raw', import: 'default', eager: true },
) as Record<string, string>;

// A sync stage's own short label ("Extensions", "Trunks"), from a fixed list.
const EXEMPT = new Set(['/src/pages/voip/PBXDetailPage.tsx: {s.label}']);

/** The opening tag starting at `start`, braces balanced. */
function tagEnd(src: string, start: number): number {
  let depth = 0;
  for (let i = start; i < src.length; i += 1) {
    const c = src[i];
    if (c === '{') depth += 1;
    else if (c === '}') depth -= 1;
    else if (c === '>' && depth === 0) return i;
  }
  return src.length;
}

describe('truncated values', () => {
  it('finds the sources', () => {
    expect(Object.keys(sources).length).toBeGreaterThan(50);
  });

  it('carry a title with the whole value', () => {
    const missing: string[] = [];
    for (const [file, src] of Object.entries(sources)) {
      for (const m of src.matchAll(/<[A-Za-z][\w.]*\b/g)) {
        const start = m.index ?? 0;
        const end = tagEnd(src, start);
        const tag = src.slice(start, end + 1);
        if (!/\b(truncate|line-clamp-\d)\b/.test(tag) || tag.endsWith('/>') || /\btitle=/.test(tag)) continue;
        const body = src.slice(end + 1, src.indexOf('</', end));
        if (body.includes('<')) continue;
        const values = [...body.matchAll(/\{[^}]*\}/g)].map((v) => v[0]);
        if (!values.length || values.every((v) => /^\{\s*t\(/.test(v))) continue;
        const key = `${file}: ${body.trim().replace(/\s+/g, ' ')}`;
        if (!EXEMPT.has(key)) missing.push(key);
      }
    }
    expect(missing).toEqual([]);
  });
});
