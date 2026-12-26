// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The web server gave every API answer 60 seconds. Installing or updating a plugin can take longer: the page would show
 * an error while the install goes on. The two plugin prefixes get 300 seconds in each of the three server files.
 * A package of evidence is built before its first byte is sent, and gets an hour (E1204). The assistant gets what its
 * model may take for five calls (E1458).
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, it } from 'vitest';

it.each(['nginx.conf', 'nginx/http-only.conf', 'nginx/ssl.conf'])('%s waits long enough for a plugin install and an evidence package', (file) => {
  const text = readFileSync(resolve(process.cwd(), file), 'utf8').replace(/\r\n/g, '\n');
  const api = text.match(/\n {4}location \/api \{\n([\s\S]*?)\n {4}\}\n/)?.[1] ?? '';
  expect(api).toMatch(/^ {8}proxy_read_timeout 60s;$/m);
  for (const [path, seconds] of [
    ['/api/v1/plugins/', 300],
    ['/api/v1/marketplace/', 300],
    ['/api/v1/ai/', 1500],
    ['= /api/v1/cameras/evidence/bundle', 3600],
  ] as const) {
    const block = api.match(new RegExp(`location ${path} \\{([^}]*)\\}`))?.[1] ?? '';
    expect(block, path).toContain(`proxy_read_timeout ${seconds}s;`);
    // Neither is inherited from the location around it.
    expect(block, path).toContain('set $upstream_api http://api:8000;');
    expect(block, path).toContain('proxy_pass $upstream_api;');
  }
});
