// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The public demo keeps no wrong answer under a script's name. On 26 December 2026 the start
 * page was kept for a year under two of them, because a script that is not there was answered
 * with the start page and the folder of the scripts had a long life in _headers.
 */
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
// @ts-expect-error -- plain .mjs script, no type declarations
import { cacheProblems, scriptsFolder } from '../../../scripts/demo-cache-rules.mjs';

const pub = (file: string) => resolve(process.cwd(), 'public', file);
const { scripts } = JSON.parse(readFileSync(resolve(process.cwd(), 'package.json'), 'utf8'));
const folder: string = scriptsFolder(scripts['build:demo']);
const site = {
  folder,
  headers: readFileSync(pub('_headers'), 'utf8'),
  worker: readFileSync(pub('sw.js'), 'utf8'),
  has: (file: string) => existsSync(pub(file)),
};
const problems = (change: Partial<typeof site>): string[] => cacheProblems({ ...site, ...change });

describe('what the demo may keep under the name of a script', () => {
  it('has no way to keep a wrong answer', () => {
    expect(problems({})).toEqual([]);
  });

  it('fails for the rules of the demo that was rolled back', () => {
    const found = problems({
      folder: 'assets',
      headers: '/assets/*\n  Cache-Control: public, max-age=31536000, immutable\n',
      has: () => false,
    }).join('\n');
    expect(found).toContain('"/assets/*" gives /assets/ "cache-control: public, max-age=31536000, immutable"');
    expect(found).toContain('assets/404.html is missing');
    expect(found).toContain('--assetsDir');
  });

  it.each([
    [`/${folder}/*`, 'Cache-Control: public, max-age=31536000'],
    ['/*', 'Cache-Control: immutable'],
    ['/*.js', 'Cache-Control: max-age=60'],
    ['/:any/*', 'CDN-Cache-Control: s-maxage=600'],
    [`https://demo.freesdn.org/${folder}/*`, 'Expires: Sat, 25 Dec 2027 08:00:00 GMT'],
  ])('refuses a life for the scripts: %s %s', (path, header) => {
    expect(problems({ headers: `${site.headers}\n${path}\n  ${header}\n` })).toHaveLength(1);
  });

  it.each([
    ['/locales/*', 'Cache-Control: public, max-age=600'],
    [`/${folder}/*`, 'Cache-Control: no-cache, max-age=0'],
    ['/*', 'Strict-Transport-Security: max-age=31536000'],
  ])('leaves other rules alone: %s %s', (path, header) => {
    expect(problems({ headers: `${path}\n  ${header}\n` })).toEqual([]);
  });

  it('wants a 404 page in the folder of the scripts and none at the top', () => {
    expect(problems({ has: () => false })).toEqual([expect.stringContaining(`${folder}/404.html is missing`)]);
    expect(problems({ has: () => true })).toEqual([expect.stringContaining('404.html at the top')]);
  });

  it('wants the service worker to know the folder', () => {
    expect(problems({ worker: "startsWith('/assets/')" })).toEqual([expect.stringContaining('sw.js')]);
  });
});
