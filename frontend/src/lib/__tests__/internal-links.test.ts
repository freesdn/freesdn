// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';

/**
 * Every in-app link (`to=`, `navigate()`, `href=`, nav entries) points at a route that exists in App.tsx or a
 * module manifest. A link to a missing route falls through to the catch-all and shows the dashboard, which reads
 * as "the button did nothing". Ids in template strings count as one path segment. A wildcard route (`/firewall/*`)
 * covers the tabs its page resolves itself.
 */
const files = import.meta.glob(['/src/**/*.{ts,tsx}', '!/src/**/__tests__/**', '!/src/**/*.test.*', '!/src/**/*.stories.*', '!/src/demo/**'], {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

const routes: string[] = [];
for (const [file, text] of Object.entries(files)) {
  if (file === '/src/App.tsx') for (const m of text.matchAll(/path="([^"]+)"/g)) routes.push(m[1]);
  if (/\/src\/modules\/[^/]+\/manifest\.ts$/.test(file)) for (const m of text.matchAll(/path:\s*'([^']+)'/g)) routes.push(m[1]);
}
const routeRes = routes
  .filter((r) => r !== '*' && r !== '/*')
  .map((r) => new RegExp('^' + r.replace(/\/\*$/, '(/.*)?').replace(/\/:\w+\?/g, '(/[^/]+)?').replace(/:\w+/g, '[^/]+') + '/?$'));

describe('internal links', () => {
  it('finds the routes', () => {
    expect(routeRes.length).toBeGreaterThan(150);
  });

  it('every in-app link has a route', () => {
    const link = /(?:\bto=\{?|navigate\(|href=\{?|href:\s*|to:\s*|Navigate to=)\s*[`'"](\/[^`'"?#\s]*)/g;
    const dead = Object.entries(files)
      .filter(([file]) => !/manifest\.ts$/.test(file))
      .flatMap(([file, text]) =>
        text.split('\n').flatMap((line, i) => {
          if (/^\s*(\*|\/\/)/.test(line)) return [];
          return [...line.matchAll(link)]
            .map((m) => m[1].replace(/\$\{[^}]*\}/g, 'x').replace(/(.)\/$/, '$1'))
            .filter((target) => !/^\/(api|docs|auth|static|assets|ws)\b/.test(target) && !target.startsWith('//'))
            .filter((target) => !routeRes.some((r) => r.test(target)))
            .map((target) => `${file}:${i + 1} ${target}`);
        }),
      );
    expect(dead).toEqual([]);
  });
});
