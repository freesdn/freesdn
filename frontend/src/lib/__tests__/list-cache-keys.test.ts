// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A page that adds, renames or removes a controller, a site or another main object marks the lists under that object's
 * key as out of date. A picker that keeps the same list under a key of its own is not reached, and offered the old list
 * for 5 minutes: "Gateway VPN" said there was no controller right after one was added (2026-12-22). So a read of such a
 * list starts its key with the shared word, unless it repeats itself on a timer.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { expect, it } from 'vitest';

const SRC = join(process.cwd(), 'src');
const LISTS: Record<string, RegExp> = {
  sites: /\beverySite\b|\bsitesApi\.getAll\(|api\.get\('\/sites\/?'/,
  controllers: /\beveryController\b|\bcontrollersApi\.getAll\(/,
  credentials: /\bcredentialsApi\.list\(/,
  'fw-gateways': /\bgatewayApi\.getAll\(/,
  'voip-templates': /\beveryPhoneTemplate\b/,
  organizations: /api\.get\('\/organizations\/?'/,
  users: /\busersApi\.list\(|api\.get\('\/users\/?'/,
  'storage-locations': /\bstorageLocationsApi\.list\(|api\.get\('\/backups\/storage-locations'/,
};

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    if (entry.isDirectory()) return ['__tests__', 'demo', 'generated', 'test-utils'].includes(entry.name) ? [] : sources(join(dir, entry.name));
    return /\.tsx?$/.test(entry.name) ? [join(dir, entry.name)] : [];
  });
}

/** Each `useQuery({ ... })` of a file, up to the bracket that closes it. */
function queries(text: string): string[] {
  return [...text.matchAll(/\buseQuery(?:<[^(]*>)?\(\{/g)].map((match) => {
    const start = match.index + match[0].length;
    let depth = 1;
    let end = start;
    while (depth > 0 && end < text.length) {
      if (text[end] === '{') depth += 1;
      if (text[end] === '}') depth -= 1;
      end += 1;
    }
    return text.slice(start, end);
  });
}

it('every kept list of a main object is under the key its changes clear', () => {
  let seen = 0;
  const outside: string[] = [];
  for (const file of sources(SRC)) {
    for (const query of queries(readFileSync(file, 'utf8'))) {
      const read = query.slice(query.indexOf('queryFn'));
      const word = query.match(/queryKey:\s*\[\s*'([^']+)'/)?.[1];
      for (const [name, reads] of Object.entries(LISTS)) {
        if (!word || !reads.test(read)) continue;
        seen += 1;
        if (word !== name && !/refetchInterval:/.test(query)) outside.push(`${relative(SRC, file)}: ['${word}'] holds a list of ${name}`);
      }
    }
  }
  expect(outside).toEqual([]);
  expect(seen).toBeGreaterThan(30); // the search itself still finds the reads
});

it('every refresh names a list that something reads', () => {
  const texts = sources(SRC).map((file) => [relative(SRC, file), readFileSync(file, 'utf8')] as const);
  const refreshes = /(?:invalidate|remove|refetch|cancel|reset)Queries\(\{\s*queryKey:\s*\[\s*'([\w-]+)'/g;
  const live = /\binvalidate\(([^)]*)\)/g; // hooks/useWebSocket.ts
  const read = new Set<string>();
  const named: [string, string][] = [];
  for (const [file, text] of texts) {
    for (const match of text.matchAll(refreshes)) named.push([match[1], file]);
    if (file.endsWith('useWebSocket.ts')) {
      for (const match of text.matchAll(live)) for (const [, key] of match[1].matchAll(/'([\w-]+)'/g)) named.push([key, file]);
    }
    for (const match of text.replace(refreshes, '').matchAll(/\[\s*'([\w-]+)'/g)) read.add(match[1]);
  }
  expect(named.length).toBeGreaterThan(300);
  expect([...new Set(named.filter(([key]) => !read.has(key)).map(([key, file]) => `${key} (${file})`))]).toEqual([]);
});

// Every live event has the lists read again. The site menu and the page under it asked for all sites at the same moment,
// each under a key of its own.
it('reads the list of all sites under one key', () => {
  const others = sources(SRC).flatMap((file) =>
    queries(readFileSync(file, 'utf8'))
      .filter((query) => /queryFn: everySite\b/.test(query) && !query.includes("queryKey: ['sites', 'selector']"))
      .map(() => relative(SRC, file)));
  expect(others).toEqual([]);
});
